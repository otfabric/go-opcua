// SPDX-License-Identifier: MIT

package remote_test

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/internal/testutil/testport"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/pubsub/remote"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/server/attrs"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

func udpURL(t *testing.T) string {
	t.Helper()
	return fmt.Sprintf("opc.udp://127.0.0.1:%d", testport.UDP(t))
}

// TestRemoteConfiguration configures a publisher and a subscriber of a
// go-opcua server through the PubSub methods and checks that the subscriber
// writes the published variable to its target variable.
func TestRemoteConfiguration(t *testing.T) {
	t.Parallel()
	srv, url := testutil.NewTestServer(t, testutil.AdminRoles(), server.WithPubSub(nil))
	ns := server.NewNodeNameSpace(srv, "test")
	src := ns.AddNewVariableStringNode("source", int32(7))
	dst := ns.AddNewVariableStringNode("target", int32(0))
	c := testutil.NewTestClient(t, url)
	r := remote.New(c)
	ctx := context.Background()

	state, err := r.State(ctx, nil)
	require.NoError(t, err)
	require.Equal(t, ua.PubSubStateOperational, state)

	// Published data set.
	res, err := r.AddPublishedDataItems(ctx, "pds", []string{"value", "missing"}, nil, []*ua.PublishedVariableDataType{
		{PublishedVariable: src.ID(), AttributeID: ua.AttributeIDValue},
		{PublishedVariable: ua.NewStringNodeID(ns.ID(), "nosuch"), AttributeID: ua.AttributeIDValue},
	})
	require.NoError(t, err)
	require.Equal(t, []ua.StatusCode{ua.StatusOK, ua.StatusBadNodeIDUnknown}, res.AddResults)
	require.NotZero(t, res.ConfigurationVersion.MajorVersion)
	pdsList, err := r.PublishedDataSets(ctx)
	require.NoError(t, err)
	require.Len(t, pdsList, 1)
	require.Equal(t, "pds", pdsList[0].Name)
	mdv, err := r.Property(ctx, res.DataSetNodeID, "DataSetMetaData")
	require.NoError(t, err)
	md := mdv.Value().(*ua.ExtensionObject).Value.(*ua.DataSetMetaDataType)
	require.Len(t, md.Fields, 1)
	require.Equal(t, "value", md.Fields[0].Name)
	require.Equal(t, uint8(ua.TypeIDInt32), md.Fields[0].BuiltInType)

	tmpl, results, err := r.AddPublishedDataItemsTemplate(ctx, "tmpl", pubsub.MetaData("tmpl", pubsub.Field{Name: "x", Type: ua.TypeIDInt32}),
		[]*ua.PublishedVariableDataType{{PublishedVariable: src.ID(), AttributeID: ua.AttributeIDValue}})
	require.NoError(t, err)
	require.Equal(t, []ua.StatusCode{ua.StatusOK}, results)
	require.NoError(t, r.RemovePublishedDataSet(ctx, tmpl))
	require.ErrorIs(t, r.RemovePublishedDataSet(ctx, tmpl), ua.StatusBadNodeIDUnknown)

	// Publisher connection, built step by step.
	addr := udpURL(t)
	conn, err := r.AddConnection(ctx, pubsub.UDPConnection("pub", addr, uint16(9)))
	require.NoError(t, err)
	conns, err := r.Connections(ctx)
	require.NoError(t, err)
	require.Equal(t, []remote.Component{{NodeID: conn, Name: "pub"}}, conns)
	pid, err := r.Property(ctx, conn, "PublisherId")
	require.NoError(t, err)
	require.Equal(t, uint16(9), pid.Value())
	wg, err := r.AddWriterGroup(ctx, conn, pubsub.WriterGroup("wg", 1, 20*time.Millisecond))
	require.NoError(t, err)
	w, err := r.AddDataSetWriter(ctx, wg, pubsub.DataSetWriter("w", 1, "pds"))
	require.NoError(t, err)
	wgs, err := r.WriterGroups(ctx, conn)
	require.NoError(t, err)
	require.Len(t, wgs, 1)
	ws, err := r.DataSetWriters(ctx, wg)
	require.NoError(t, err)
	require.Equal(t, w, ws[0].NodeID)

	// Subscriber connection with a reader that writes the target variable.
	sconn, err := r.AddConnection(ctx, pubsub.UDPConnection("sub", addr, nil))
	require.NoError(t, err)
	rg, err := r.AddReaderGroup(ctx, sconn, pubsub.ReaderGroup("rg"))
	require.NoError(t, err)
	reader := pubsub.SetTargetVariables(pubsub.DataSetReader("r", uint16(9), 1, 1, md), pubsub.Target(dst.ID()))
	reader.MessageReceiveTimeout = 200
	rd, err := r.AddDataSetReader(ctx, rg, reader)
	require.NoError(t, err)
	rgs, err := r.ReaderGroups(ctx, sconn)
	require.NoError(t, err)
	require.Len(t, rgs, 1)
	rds, err := r.DataSetReaders(ctx, rg)
	require.NoError(t, err)
	require.Equal(t, rd, rds[0].NodeID)

	require.Eventually(t, func() bool {
		v, err := c.Node(dst.ID()).Value(ctx)
		return err == nil && v.Value() == int32(7)
	}, 5*time.Second, 5*time.Millisecond)
	// Polled: the messages held up past the 200 ms MessageReceiveTimeout
	// put the reader in Error until the next one.
	require.Eventually(t, func() bool {
		st, err := r.State(ctx, rd)
		return err == nil && st == ua.PubSubStateOperational
	}, 10*time.Second, 5*time.Millisecond)

	// Disabling the writer group makes the reader time out.
	require.NoError(t, r.Disable(ctx, wg))
	require.ErrorIs(t, r.Disable(ctx, wg), ua.StatusBadInvalidState)
	require.Eventually(t, func() bool {
		st, err := r.State(ctx, rd)
		return err == nil && st == ua.PubSubStateError
	}, 5*time.Second, 5*time.Millisecond)
	st, err := r.State(ctx, w)
	require.NoError(t, err)
	require.Equal(t, ua.PubSubStatePaused, st)
	require.NoError(t, r.Enable(ctx, wg))
	require.ErrorIs(t, r.Enable(ctx, wg), ua.StatusBadInvalidState)
	require.Eventually(t, func() bool {
		st, err := r.State(ctx, rd)
		return err == nil && st == ua.PubSubStateOperational
	}, 5*time.Second, 5*time.Millisecond)

	// The whole runtime.
	require.NoError(t, r.Disable(ctx, nil))
	st, err = r.State(ctx, conn)
	require.NoError(t, err)
	require.Equal(t, ua.PubSubStatePaused, st)
	require.NoError(t, r.Enable(ctx, nil))

	// Errors.
	_, err = r.AddWriterGroup(ctx, conn, pubsub.WriterGroup("wg", 2, time.Second))
	require.ErrorIs(t, err, ua.StatusBadBrowseNameDuplicated)
	_, err = r.AddDataSetWriter(ctx, wg, pubsub.DataSetWriter("w2", 2, "nosuch"))
	require.ErrorIs(t, err, ua.StatusBadConfigurationError)
	var re *remote.Error
	require.ErrorAs(t, err, &re)
	require.Equal(t, "AddDataSetWriter", re.Method)
	require.Contains(t, re.Error(), "AddDataSetWriter")
	require.ErrorIs(t, r.RemoveGroup(ctx, sconn, wg), ua.StatusBadNodeIDUnknown, "wg is not a group of sconn")
	require.ErrorIs(t, r.RemoveDataSetWriter(ctx, wg, rd), ua.StatusBadNodeIDInvalid, "not a DataSetWriter (OPC 10000-14 §9.1.6.5)")
	require.ErrorIs(t, r.RemoveDataSetReader(ctx, rg, w), ua.StatusBadNodeIDInvalid, "not a DataSetReader (§9.1.6.11)")
	require.ErrorIs(t, r.RemoveConnection(ctx, wg), ua.StatusBadNodeIDUnknown)
	_, err = r.State(ctx, src.ID())
	require.ErrorIs(t, err, ua.StatusBadNotFound)

	// Removal.
	require.NoError(t, r.RemoveDataSetReader(ctx, rg, rd))
	require.NoError(t, r.RemoveDataSetWriter(ctx, wg, w))
	require.NoError(t, r.RemoveGroup(ctx, sconn, rg))
	require.NoError(t, r.RemoveGroup(ctx, conn, wg))
	require.NoError(t, r.RemoveConnection(ctx, sconn))
	require.NoError(t, r.RemoveConnection(ctx, conn))
	require.NoError(t, r.RemovePublishedDataSet(ctx, res.DataSetNodeID))
	conns, err = r.Connections(ctx)
	require.NoError(t, err)
	require.Empty(t, conns)
	require.Empty(t, srv.PubSub().Components())
	_, err = c.Node(conn).Value(ctx)
	require.Error(t, err)
}

// TestRemoteAddConnectionNested adds a connection with its groups in one
// call, as open62541's AddConnection does.
func TestRemoteAddConnectionNested(t *testing.T) {
	t.Parallel()
	srv, url := testutil.NewTestServer(t, testutil.AdminRoles(), server.WithPubSub(pubsub.NewConfiguration(
		[]*ua.PublishedDataSetDataType{pubsub.PublishedDataItems("pds", pubsub.Var("t", ua.NewNumericNodeID(0, id.ServerServerStatusCurrentTime), ua.TypeIDDateTime))})))
	c := testutil.NewTestClient(t, url)
	r := remote.New(c)
	ctx := context.Background()
	cfg := pubsub.AttachReaderGroups(
		pubsub.AttachWriterGroups(pubsub.UDPConnection("c", udpURL(t), "pub"),
			pubsub.WriterGroup("wg", 1, time.Second, pubsub.DataSetWriter("w", 1, "pds"))),
		pubsub.ReaderGroup("rg", pubsub.DataSetReader("r", "pub", 1, 1, nil)))
	conn, err := r.AddConnection(ctx, cfg)
	require.NoError(t, err)
	wgs, err := r.WriterGroups(ctx, conn)
	require.NoError(t, err)
	require.Len(t, wgs, 1)
	ws, err := r.DataSetWriters(ctx, wgs[0].NodeID)
	require.NoError(t, err)
	require.Len(t, ws, 1)
	_, err = r.AddConnection(ctx, cfg)
	require.ErrorIs(t, err, ua.StatusBadBrowseNameDuplicated)
	require.Len(t, srv.PubSub().Components(), 6)
}

func TestRemoteErrors(t *testing.T) {
	t.Parallel()
	srv, url := testutil.NewTestServer(t, testutil.AdminRoles(), server.WithPubSub(nil))
	ns := server.NewNodeNameSpace(srv, "test")
	v := ns.AddNewVariableStringNode("v", int32(1))
	c := testutil.NewTestClient(t, url)
	r := remote.New(c)
	ctx := context.Background()

	res, err := r.AddPublishedDataItems(ctx, "p", nil, nil, nil)
	require.NoError(t, err)
	require.Empty(t, res.AddResults)
	_, err = r.AddPublishedDataItems(ctx, "q", []string{"a"}, []ua.DataSetFieldFlags{ua.DataSetFieldFlagsPromotedField},
		[]*ua.PublishedVariableDataType{{PublishedVariable: v.ID(), AttributeID: ua.AttributeIDValue}})
	require.NoError(t, err)
	_, err = r.AddPublishedDataItems(ctx, "q", []string{"a", "b"}, nil, []*ua.PublishedVariableDataType{{PublishedVariable: v.ID()}})
	require.ErrorIs(t, err, ua.StatusBadInvalidArgument)
	_, _, err = r.AddPublishedDataItemsTemplate(ctx, "t", pubsub.MetaData("t"), []*ua.PublishedVariableDataType{{PublishedVariable: v.ID()}})
	require.ErrorIs(t, err, ua.StatusBadInvalidArgument)
	_, err = r.AddConnection(ctx, &ua.PubSubConnectionDataType{Name: "x"})
	require.ErrorIs(t, err, ua.StatusBadConfigurationError)

	_, err = r.Property(ctx, remote.PublishSubscribe, "nosuch")
	require.ErrorIs(t, err, ua.StatusBadNotFound)
	require.ErrorIs(t, r.Enable(ctx, v.ID()), ua.StatusBadNotFound)
	require.ErrorIs(t, r.Disable(ctx, v.ID()), ua.StatusBadNotFound)
	_, err = r.State(ctx, remote.PublishedDataSets)
	require.ErrorIs(t, err, ua.StatusBadNotFound)
	wgs, _ := r.WriterGroups(ctx, ua.NewStringNodeID(ns.ID(), "nosuch"))
	require.Empty(t, wgs)
	_, err = r.AddWriterGroup(ctx, v.ID(), pubsub.WriterGroup("wg", 1, time.Second))
	require.Error(t, err)
}

// TestRemoteMalformedServer checks the helpers against a server whose
// PubSub methods answer with too few or wrongly typed outputs, and against a
// closed connection.
func TestRemoteMalformedServer(t *testing.T) {
	t.Parallel()
	srv, url := testutil.NewTestServer(t, testutil.AdminRoles())
	ns := server.NewNodeNameSpace(srv, "malformed")
	root, err := srv.Namespace(0)
	require.NoError(t, err)

	// AddConnection answers without output arguments, AddPublishedDataItems
	// with a string where a NodeId belongs.
	srv.RegisterMethod(remote.PublishSubscribe, ua.NewNumericNodeID(0, id.PublishSubscribeAddConnection),
		func(context.Context, *ua.NodeID, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
			return nil, ua.StatusOK
		})
	notNode := func(n int) server.MethodHandler {
		return func(context.Context, *ua.NodeID, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
			out := make([]*ua.Variant, n)
			for i := range out {
				out[i] = ua.MustVariant("not a node id")
			}
			return out, ua.StatusOK
		}
	}
	srv.RegisterMethod(remote.PublishedDataSets, ua.NewNumericNodeID(0, id.DataSetFolderTypeAddPublishedDataItems), notNode(3))
	srv.RegisterMethod(remote.PublishedDataSets, ua.NewNumericNodeID(0, id.DataSetFolderTypeAddPublishedDataItemsTemplate), notNode(2))

	// A component whose Status/State is not an integer.
	object := func(name string) *server.Node {
		return ns.AddNode(server.NewNode(ua.NewStringNodeID(ns.ID(), name), map[ua.AttributeID]*ua.DataValue{
			ua.AttributeIDNodeClass:   server.DataValueFromValue(uint32(ua.NodeClassObject)),
			ua.AttributeIDBrowseName:  server.DataValueFromValue(attrs.BrowseName(name)),
			ua.AttributeIDDisplayName: server.DataValueFromValue(attrs.DisplayName(name, name)),
		}, nil, nil))
	}
	comp := object("Weird")
	root.Objects().AddRef(comp, id.Organizes, true)
	status := object("Status")
	comp.AddRef(status, id.HasComponent, true)
	state := ns.AddNewVariableStringNode("State", "operational?")
	state.SetBrowseName("State")
	status.AddRef(state, id.HasComponent, true)

	c := testutil.NewTestClient(t, url)
	r := remote.New(c)
	ctx := context.Background()

	_, err = r.AddConnection(ctx, pubsub.UDPConnection("c", "opc.udp://127.0.0.1:4840", uint16(1)))
	require.ErrorContains(t, err, "output arguments")
	_, err = r.AddPublishedDataItems(ctx, "p", nil, nil, nil)
	require.ErrorIs(t, err, ua.StatusBadTypeMismatch)
	require.ErrorContains(t, err, "output argument 0 (DataSetNodeId): a String, want a NodeID")
	_, _, err = r.AddPublishedDataItemsTemplate(ctx, "p", pubsub.MetaData("p"), nil)
	require.ErrorIs(t, err, ua.StatusBadTypeMismatch)
	require.ErrorContains(t, err, "output argument 0 (DataSetNodeId): a String, want a NodeID")
	_, err = r.State(ctx, comp.ID())
	require.ErrorContains(t, err, "State is string")
	_, err = r.State(ctx, status.ID())
	require.ErrorIs(t, err, ua.StatusBadNotFound, "Status has no Status")

	// The connection is gone: every helper reports the service error.
	require.NoError(t, c.Close(ctx))
	_, err = r.AddWriterGroup(ctx, ua.NewStringNodeID(ns.ID(), "x"), pubsub.WriterGroup("wg", 1, time.Second))
	require.Error(t, err)
	_, err = r.State(ctx, comp.ID())
	require.Error(t, err)
	_, err = r.Connections(ctx)
	require.Error(t, err)
	_, err = r.AddConnection(ctx, pubsub.UDPConnection("c", "opc.udp://127.0.0.1:4840", uint16(1)))
	require.Error(t, err, "the method is cached, the call itself fails")
}

// TestRemoteOutputs: the outputs of the configuration Methods are unpacked
// with their contracts (OPC 10000-14 §9.1.3 to §9.1.6): a null Variant after
// the NodeId is the null value of the output (OPC 10000-6 §5.1.9), and an
// output of another type or one too many is an error (OPC 10000-4 §5.12.2.2).
func TestRemoteOutputs(t *testing.T) {
	t.Parallel()
	srv, url := testutil.NewTestServer(t, testutil.AdminRoles())
	ns := server.NewNodeNameSpace(srv, "outputs")
	root, err := srv.Namespace(0)
	require.NoError(t, err)
	obj := ns.AddNode(server.NewNode(ua.NewStringNodeID(ns.ID(), "obj"), map[ua.AttributeID]*ua.DataValue{
		ua.AttributeIDNodeClass:   server.DataValueFromValue(uint32(ua.NodeClassObject)),
		ua.AttributeIDBrowseName:  server.DataValueFromValue(attrs.BrowseName("obj")),
		ua.AttributeIDDisplayName: server.DataValueFromValue(attrs.DisplayName("obj", "obj")),
	}, nil, nil))
	root.Objects().AddRef(obj, id.Organizes, true)
	var (
		mu  sync.Mutex
		out []*ua.Variant
	)
	answer := func(vs ...*ua.Variant) {
		mu.Lock()
		defer mu.Unlock()
		out = vs
	}
	h := func(context.Context, *ua.NodeID, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		mu.Lock()
		defer mu.Unlock()
		return out, ua.StatusOK
	}
	srv.RegisterMethod(remote.PublishSubscribe, ua.NewNumericNodeID(0, id.PublishSubscribeAddConnection), h)
	for _, m := range []uint32{id.DataSetFolderTypeAddPublishedDataItems, id.DataSetFolderTypeAddPublishedDataItemsTemplate} {
		srv.RegisterMethod(remote.PublishedDataSets, ua.NewNumericNodeID(0, m), h)
	}
	for _, m := range []uint32{
		id.PubSubConnectionTypeAddWriterGroup, id.PubSubConnectionTypeAddReaderGroup,
		id.WriterGroupTypeAddDataSetWriter, id.ReaderGroupTypeAddDataSetReader,
	} {
		srv.RegisterMethod(obj.ID(), ua.NewNumericNodeID(0, m), h)
	}
	c := testutil.NewTestClient(t, url)
	r := remote.New(c)
	ctx := context.Background()
	n := ua.NewNumericNodeID(1, 7)

	adds := map[string]func() (*ua.NodeID, error){
		"AddConnection": func() (*ua.NodeID, error) { return r.AddConnection(ctx, &ua.PubSubConnectionDataType{}) },
		"AddWriterGroup": func() (*ua.NodeID, error) {
			return r.AddWriterGroup(ctx, obj.ID(), &ua.WriterGroupDataType{})
		},
		"AddReaderGroup": func() (*ua.NodeID, error) {
			return r.AddReaderGroup(ctx, obj.ID(), &ua.ReaderGroupDataType{})
		},
		"AddDataSetWriter": func() (*ua.NodeID, error) {
			return r.AddDataSetWriter(ctx, obj.ID(), &ua.DataSetWriterDataType{})
		},
		"AddDataSetReader": func() (*ua.NodeID, error) {
			return r.AddDataSetReader(ctx, obj.ID(), &ua.DataSetReaderDataType{})
		},
	}
	for name, add := range adds {
		answer(ua.MustVariant(n))
		got, err := add()
		require.NoError(t, err, name)
		require.Equal(t, n, got, name)
		answer(ua.MustVariant("x"))
		_, err = add()
		require.ErrorIs(t, err, ua.StatusBadTypeMismatch, name)
		answer(ua.MustVariant(nil))
		_, err = add()
		require.ErrorIs(t, err, ua.StatusBadTypeMismatch, name)
		answer(ua.MustVariant(n), ua.MustVariant(n))
		_, err = add()
		require.ErrorIs(t, err, ua.StatusBadTooManyArguments, name)
		answer()
		_, err = add()
		require.ErrorContains(t, err, name+": 0 output arguments, want 1")
	}

	// Null outputs after the DataSetNodeId.
	null := ua.MustVariant(nil)
	answer(ua.MustVariant(n), null, null)
	res, err := r.AddPublishedDataItems(ctx, "p", nil, nil, nil)
	require.NoError(t, err)
	require.Equal(t, &remote.PublishedDataItemsResult{DataSetNodeID: n}, res)
	answer(null, null, null)
	_, err = r.AddPublishedDataItems(ctx, "p", nil, nil, nil)
	require.ErrorIs(t, err, ua.StatusBadTypeMismatch)
	answer(ua.MustVariant(n), null, ua.MustVariant("x"))
	_, err = r.AddPublishedDataItems(ctx, "p", nil, nil, nil)
	require.ErrorContains(t, err, "AddResults")
	version := &ua.ConfigurationVersionDataType{MajorVersion: 1, MinorVersion: 2}
	answer(ua.MustVariant(n), ua.MustVariant(ua.NewExtensionObject(version)), ua.MustVariant([]ua.StatusCode{ua.StatusOK}))
	res, err = r.AddPublishedDataItems(ctx, "p", nil, nil, nil)
	require.NoError(t, err)
	require.Equal(t, version, res.ConfigurationVersion)

	answer(ua.MustVariant(n), null)
	node, results, err := r.AddPublishedDataItemsTemplate(ctx, "p", pubsub.MetaData("p"), nil)
	require.NoError(t, err)
	require.Equal(t, n, node)
	require.Empty(t, results)
}

// TestRemoteConfigFileOutputs: the outputs of ReserveIds and CloseAndUpdate
// are unpacked with the contracts of PubSubConfigurationType (Part 14
// §9.1.3.7.5, §9.1.3.7.6): CloseAndUpdate without ConfigurationObjects is
// taken, a null ConfigurationValue is left out, and outputs of another type
// are an error.
func TestRemoteConfigFileOutputs(t *testing.T) {
	t.Parallel()
	srv, url := testutil.NewTestServer(t, testutil.AdminRoles())
	reg := func(m uint32, h server.MethodHandler) {
		srv.RegisterMethod(remote.PubSubConfiguration, ua.NewNumericNodeID(0, m), h)
	}
	ret := func(out ...*ua.Variant) server.MethodHandler {
		return func(context.Context, *ua.NodeID, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
			return out, ua.StatusOK
		}
	}
	reg(id.PublishSubscribePubSubConfigurationOpen, ret(ua.MustVariant(uint32(1))))
	reg(id.PublishSubscribePubSubConfigurationWrite, ret())
	reg(id.PublishSubscribePubSubConfigurationClose, ret())
	reg(id.PublishSubscribePubSubConfigurationReserveIDs, ret(ua.MustVariant(uint16(1)), ua.MustVariant("x"), ua.MustVariant([]uint16{})))
	value := &ua.PubSubConfigurationValueDataType{
		ConfigurationElement: remote.Ref(ua.PubSubConfigurationRefMaskElementAdd, ua.PubSubConfigurationRefMaskReferenceConnection, 0, 0, 0),
		Name:                 "c",
		Identifier:           ua.MustVariant(uint16(1)),
	}
	var (
		mu    sync.Mutex
		calls int
		refs  []*ua.Variant
	)
	reg(id.PublishSubscribePubSubConfigurationCloseAndUpdate, func(_ context.Context, _, _ *ua.NodeID, in []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		mu.Lock()
		defer mu.Unlock()
		calls++
		refs = in
		if calls == 1 {
			return []*ua.Variant{
				ua.MustVariant(true),
				ua.MustVariant([]ua.StatusCode{ua.StatusOK}),
				ua.MustVariant([]*ua.ExtensionObject{ua.NewExtensionObject(nil), ua.NewExtensionObject(value)}),
			}, ua.StatusOK
		}
		return []*ua.Variant{ua.MustVariant("yes"), ua.MustVariant([]ua.StatusCode{}), ua.MustVariant([]*ua.ExtensionObject{}), ua.MustVariant([]*ua.NodeID{})}, ua.StatusOK
	})

	c := testutil.NewTestClient(t, url)
	r := remote.New(c)
	ctx := context.Background()

	_, err := r.ReserveIDs(ctx, "http://opcfoundation.org/UA-Profile/Transport/pubsub-udp-uadp", 1, 0)
	require.ErrorIs(t, err, ua.StatusBadTypeMismatch)
	require.ErrorContains(t, err, "WriterGroupIds")

	res, err := r.UpdateConfiguration(ctx, &ua.PubSubConfiguration2DataType{}, nil, false)
	require.NoError(t, err)
	require.True(t, res.ChangesApplied)
	require.Equal(t, []ua.StatusCode{ua.StatusOK}, res.Results)
	require.Len(t, res.Values, 1)
	require.Equal(t, "c", res.Values[0].Name)
	require.Nil(t, res.Objects)
	mu.Lock()
	eos, ok := refs[2].Value().([]*ua.ExtensionObject)
	mu.Unlock()
	require.True(t, ok)
	require.NotNil(t, eos, "no references are an empty array")
	require.Empty(t, eos)

	_, err = r.UpdateConfiguration(ctx, &ua.PubSubConfiguration2DataType{}, nil, false)
	require.ErrorIs(t, err, ua.StatusBadTypeMismatch)
	require.ErrorContains(t, err, "ChangesApplied")
}
