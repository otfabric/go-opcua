// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/pubsub/remote"
	"github.com/otfabric/go-opcua/pubsub/transport"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/server/pubsubstore"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx/fxstore"
)

// The priority QosCategory as Part 14 §6.4.1.1.1 Table 118 prints it.
const qosPriority = "Opc.qos.cat://priority"

var qosHigh = ua.NewExtensionObject(&ua.TransmitQosPriorityDataType{PriorityLabel: "opc.qos.lbl://high"})

func withGroupQos(g *ua.WriterGroupDataType) *ua.WriterGroupDataType {
	g.TransportSettings = ua.NewExtensionObject(&ua.DatagramWriterGroupTransport2DataType{QosCategory: qosPriority, DatagramQos: []*ua.ExtensionObject{qosHigh}})
	return g
}

func withConnectionQos(c *ua.PubSubConnectionDataType) *ua.PubSubConnectionDataType {
	c.TransportSettings = ua.NewExtensionObject(&ua.DatagramConnectionTransport2DataType{QosCategory: qosPriority, DatagramQos: []*ua.ExtensionObject{qosHigh}})
	return c
}

var qosReceiveHigh = ua.NewExtensionObject(&ua.ReceiveQosPriorityDataType{PriorityLabel: "opc.qos.lbl://high"})

func withReaderQos(r *ua.DataSetReaderDataType) *ua.DataSetReaderDataType {
	r.TransportSettings = ua.NewExtensionObject(&ua.DatagramDataSetReaderTransportDataType{QosCategory: qosPriority, DatagramQos: []*ua.ExtensionObject{qosReceiveHigh}})
	return r
}

// flowServer is a server whose PubSub publishes and receives a DataSet.
type flowServer struct {
	srv  *server.Server
	url  string
	call func(t *testing.T, fn func(ctx context.Context) ua.StatusCode) ua.StatusCode

	mu  sync.Mutex
	got []*pubsub.ReceivedDataSet
}

func (f *flowServer) received() []*pubsub.ReceivedDataSet {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*pubsub.ReceivedDataSet(nil), f.got...)
}

// flows waits for more DataSets.
func (f *flowServer) flows(t *testing.T) {
	t.Helper()
	n := len(f.received())
	require.Eventually(t, func() bool { return len(f.received()) > n+2 }, 5*time.Second, 5*time.Millisecond)
}

func startFlow(t *testing.T, backend *fxstore.MemoryStore) *flowServer {
	t.Helper()
	f := &flowServer{}
	opt := server.WithPubSub(nil, pubsub.WithDataSetHandler(func(d *pubsub.ReceivedDataSet) {
		f.mu.Lock()
		f.got = append(f.got, d)
		f.mu.Unlock()
	}))
	if backend != nil {
		p := startPSStore(t, backend, nil, opt)
		f.srv, f.url, f.call = p.srv, p.url, p.call
	} else {
		b := newBridgeServer(t, opt, testutil.Encrypted())
		f.srv, f.url, f.call = b.srv, b.url, b.call
	}
	url := pubsubUDPURL(t)
	require.NoError(t, f.srv.ChangePubSubConfiguration(func(rt *pubsub.PubSub) error {
		pds := pubsub.PublishedDataItems("pds", pubsub.Var("now", nid(id.ServerServerStatusCurrentTime), ua.TypeIDDateTime))
		if _, err := rt.AddPublishedDataSet(pds); err != nil {
			return err
		}
		if _, err := rt.AddConnection(pubsub.AttachReaderGroups(pubsub.UDPConnection("sub", url, nil),
			pubsub.ReaderGroup("rg", pubsub.DataSetReader("r", uint16(1), 1, 1, pubsub.DataSetMetaDataOf(pds))))); err != nil {
			return err
		}
		_, err := rt.AddConnection(pubsub.AttachWriterGroups(pubsub.UDPConnection("pub", url, uint16(1)),
			pubsub.WriterGroup("wg", 1, 10*time.Millisecond, pubsub.DataSetWriter("w", 1, "pds"))))
		return err
	}))
	f.flows(t)
	return f
}

// TestPubSubQosRejected: an update of the PubSub configuration of a server
// with a datagram QoS that the runtime cannot provide (Part 14 §5.4.6.4) is
// refused through each entry point, with and without a store, and leaves the
// configuration, the components with their ids and states, the reserved ids
// and the store as they were; the DataSets of the configuration keep flowing
// during and after it, through the same WriterGroup.
func TestPubSubQosRejected(t *testing.T) {
	t.Parallel()
	for name, backend := range map[string]*fxstore.MemoryStore{"no store": nil, "store": {}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			testPubSubQosRejected(t, backend)
		})
	}
}

func testPubSubQosRejected(t *testing.T, backend *fxstore.MemoryStore) {
	ctx := context.Background()
	f := startFlow(t, backend)
	rt := f.srv.PubSub()
	r := remote.New(testutil.NewEncryptedClient(t, f.url))
	ids, err := r.ReserveIDs(ctx, transport.ProfileUDPUADP, 1, 1)
	require.NoError(t, err)
	components, before := rt.Components(), encodedConfig(t, rt.Configuration())
	var stored map[string][]byte
	if backend != nil {
		stored, err = backend.Load(ctx)
		require.NoError(t, err)
	}
	first := len(f.received())
	unchanged := func(what string) {
		t.Helper()
		require.Equal(t, components, rt.Components(), what)
		require.Equal(t, before, encodedConfig(t, rt.Configuration()), what)
		if backend != nil {
			now, err := backend.Load(ctx)
			require.NoError(t, err)
			require.Equal(t, stored, now, what)
		}
		f.flows(t)
	}

	// The Methods AddConnection, AddWriterGroup, AddReaderGroup and
	// AddDataSetReader.
	cid, ok := rt.Lookup(pubsub.KindConnection, pubsub.Root, "pub")
	require.True(t, ok)
	conn, ok := f.srv.PubSubNodeID(cid)
	require.True(t, ok)
	_, err = r.AddConnection(ctx, withConnectionQos(psConn("new", 9)))
	require.ErrorIs(t, err, ua.StatusBadConfigurationError)
	unchanged("AddConnection")
	_, err = r.AddConnection(ctx, pubsub.AttachWriterGroups(psConn("new", 9), withGroupQos(pubsub.WriterGroup("g", 9, time.Second))))
	require.ErrorIs(t, err, ua.StatusBadConfigurationError)
	unchanged("AddConnection with a WriterGroup")
	_, err = r.AddWriterGroup(ctx, conn, withGroupQos(pubsub.WriterGroup("g", ids.WriterGroupIDs[0], time.Second)))
	require.ErrorIs(t, err, ua.StatusBadConfigurationError)
	unchanged("AddWriterGroup")
	subID, ok := rt.Lookup(pubsub.KindConnection, pubsub.Root, "sub")
	require.True(t, ok)
	rgID, ok := rt.Lookup(pubsub.KindReaderGroup, subID, "rg")
	require.True(t, ok)
	subNode, ok := f.srv.PubSubNodeID(subID)
	require.True(t, ok)
	rgNode, ok := f.srv.PubSubNodeID(rgID)
	require.True(t, ok)
	reader := func(name string) *ua.DataSetReaderDataType {
		return pubsub.DataSetReader(name, uint16(1), 1, 1, nil)
	}
	_, err = r.AddConnection(ctx, pubsub.AttachReaderGroups(psConn("new", 9), pubsub.ReaderGroup("g", withReaderQos(reader("gr")))))
	require.ErrorIs(t, err, ua.StatusBadConfigurationError)
	unchanged("AddConnection with a DataSetReader")
	_, err = r.AddReaderGroup(ctx, subNode, pubsub.ReaderGroup("g", reader("ok"), withReaderQos(reader("gr"))))
	require.ErrorIs(t, err, ua.StatusBadConfigurationError)
	unchanged("AddReaderGroup")
	_, err = r.AddDataSetReader(ctx, rgNode, withReaderQos(reader("gr")))
	require.ErrorIs(t, err, ua.StatusBadConfigurationError)
	unchanged("AddDataSetReader")

	// A change on the runtime in the transaction.
	err = f.srv.ChangePubSubConfiguration(func(rt *pubsub.PubSub) error {
		_, err := rt.AddWriterGroup(cid, withGroupQos(pubsub.WriterGroup("g", 9, time.Second)))
		return err
	})
	require.ErrorIs(t, err, ua.StatusBadConfigurationError)
	require.ErrorContains(t, err, `connection "pub": writer group "g": TransportSettings.QosCategory`)
	unchanged("ChangePubSubConfiguration")
	err = f.srv.ChangePubSubConfiguration(func(rt *pubsub.PubSub) error {
		_, err := rt.AddDataSetReader(rgID, withReaderQos(reader("gr")))
		return err
	})
	require.ErrorIs(t, err, ua.StatusBadConfigurationError)
	require.ErrorContains(t, err, `connection "sub": reader group "rg": reader "gr": TransportSettings.QosCategory`)
	unchanged("ChangePubSubConfiguration with a DataSetReader")
	err = f.srv.ChangePubSubConfiguration(func(rt *pubsub.PubSub) error {
		_, err := rt.AddReaderGroup(subID, pubsub.ReaderGroup("g", withReaderQos(reader("gr"))))
		return err
	})
	require.ErrorContains(t, err, `connection "sub": reader group "g": reader "gr": TransportSettings.QosCategory`)
	unchanged("ChangePubSubConfiguration with a ReaderGroup")

	// CloseAndUpdate and UpdatePubSubConfiguration: add a group with
	// reserved ids, modify the group that publishes, modify its connection;
	// alone and after an element that is in order.
	connection := func() *ua.PubSubConnectionDataType {
		c, err := rt.ConnectionConfig(cid)
		require.NoError(t, err)
		return c
	}
	add := connection()
	add.WriterGroups = []*ua.WriterGroupDataType{withGroupQos(pubsub.WriterGroup("g", ids.WriterGroupIDs[0], time.Second,
		pubsub.DataSetWriter("gw", ids.DataSetWriterIDs[0], "pds")))}
	modify := connection()
	withGroupQos(modify.WriterGroups[0])
	modifyConn := withConnectionQos(connection())
	good := psConn("good", 10)
	receiving := func() *ua.PubSubConnectionDataType {
		c, err := rt.ConnectionConfig(subID)
		require.NoError(t, err)
		return c
	}
	addReader := receiving()
	addReader.ReaderGroups[0].DataSetReaders = []*ua.DataSetReaderDataType{withReaderQos(reader("gr"))}
	addReaderGroup := receiving()
	addReaderGroup.ReaderGroups = []*ua.ReaderGroupDataType{pubsub.ReaderGroup("g", reader("ok"), withReaderQos(reader("gr")))}
	modifyReader := receiving()
	withReaderQos(modifyReader.ReaderGroups[0].DataSetReaders[0])
	addReceiving := psConn("g", 11)
	addReceiving.ReaderGroups = addReaderGroup.ReaderGroups
	qosReaderGroup := receiving()
	qosReaderGroup.ReaderGroups[0].TransportSettings = withReaderQos(reader("gr")).TransportSettings
	for _, u := range []struct {
		name    string
		conns   []*ua.PubSubConnectionDataType
		refs    []*ua.PubSubConfigurationRefDataType
		results []ua.StatusCode
	}{
		{"add a group", []*ua.PubSubConnectionDataType{add}, []*ua.PubSubConfigurationRefDataType{remote.Ref(refAdd, refWG, 0, 0, 0)},
			[]ua.StatusCode{ua.StatusBadConfigurationError}},
		{"add a group and its writer", []*ua.PubSubConnectionDataType{add},
			[]*ua.PubSubConfigurationRefDataType{remote.Ref(refAdd, refWG, 0, 0, 0), remote.Ref(refAdd, refWriter, 0, 0, 0)},
			[]ua.StatusCode{ua.StatusBadConfigurationError, ua.StatusBadConfigurationError}},
		{"modify the group", []*ua.PubSubConnectionDataType{modify}, []*ua.PubSubConfigurationRefDataType{remote.Ref(refModify, refWG, 0, 0, 0)},
			[]ua.StatusCode{ua.StatusBadConfigurationError}},
		{"modify the connection", []*ua.PubSubConnectionDataType{modifyConn}, []*ua.PubSubConfigurationRefDataType{remote.Ref(refModify, refConn, 0, 0, 0)},
			[]ua.StatusCode{ua.StatusBadConfigurationError}},
		{"with an element in order", []*ua.PubSubConnectionDataType{good, modify},
			[]*ua.PubSubConfigurationRefDataType{remote.Ref(refAdd, refConn, 0, 0, 0), remote.Ref(refModify, refWG, 1, 0, 0)},
			[]ua.StatusCode{ua.StatusOK, ua.StatusBadConfigurationError}},
		{"add a reader", []*ua.PubSubConnectionDataType{addReader}, []*ua.PubSubConfigurationRefDataType{remote.Ref(refAdd, refReader, 0, 0, 0)},
			[]ua.StatusCode{ua.StatusBadConfigurationError}},
		{"add a reader group", []*ua.PubSubConnectionDataType{addReaderGroup}, []*ua.PubSubConfigurationRefDataType{remote.Ref(refAdd, refRG, 0, 0, 0), remote.Ref(refAdd, refReader, 0, 0, 1)},
			[]ua.StatusCode{ua.StatusOK, ua.StatusBadConfigurationError}},
		{"add a receiving connection", []*ua.PubSubConnectionDataType{addReceiving},
			[]*ua.PubSubConfigurationRefDataType{remote.Ref(refAdd, refConn, 0, 0, 0), remote.Ref(refAdd, refRG, 0, 0, 0), remote.Ref(refAdd, refReader, 0, 0, 1)},
			[]ua.StatusCode{ua.StatusOK, ua.StatusOK, ua.StatusBadConfigurationError}},
		{"modify the reader", []*ua.PubSubConnectionDataType{modifyReader}, []*ua.PubSubConfigurationRefDataType{remote.Ref(refModify, refReader, 0, 0, 0)},
			[]ua.StatusCode{ua.StatusBadConfigurationError}},
		{"a QoS in the reader group", []*ua.PubSubConnectionDataType{qosReaderGroup}, []*ua.PubSubConfigurationRefDataType{remote.Ref(refModify, refRG, 0, 0, 0)},
			[]ua.StatusCode{ua.StatusBadConfigurationError}},
		{"reader with an element in order", []*ua.PubSubConnectionDataType{good, modifyReader},
			[]*ua.PubSubConfigurationRefDataType{remote.Ref(refAdd, refConn, 0, 0, 0), remote.Ref(refModify, refReader, 1, 0, 0)},
			[]ua.StatusCode{ua.StatusOK, ua.StatusBadConfigurationError}},
	} {
		file := &ua.PubSubConfiguration2DataType{Connections: u.conns}
		for _, complete := range []bool{true, false} {
			if !complete && u.results[0] == ua.StatusOK {
				continue // Applies the element in order; see below.
			}
			res := updateResult(t, r, file, complete, u.refs...)
			require.False(t, res.ChangesApplied, u.name)
			require.Equal(t, u.results, res.Results, u.name)
			unchanged(u.name + ", CloseAndUpdate")
			require.Equal(t, ua.StatusOK, f.call(t, func(ctx context.Context) ua.StatusCode {
				up, sc := f.srv.UpdatePubSubConfiguration(ctx, file, complete, u.refs)
				if sc == ua.StatusOK && up.ChangesApplied {
					return ua.StatusBadUnexpectedError
				}
				return sc
			}), u.name)
			unchanged(u.name + ", UpdatePubSubConfiguration")
		}
	}

	// The ids are still reserved: another session gets others, and this one
	// can use them.
	other, err := remote.New(testutil.NewEncryptedClient(t, f.url)).ReserveIDs(ctx, transport.ProfileUDPUADP, 1, 1)
	require.NoError(t, err)
	require.NotEqual(t, ids.WriterGroupIDs, other.WriterGroupIDs)
	require.NotEqual(t, ids.DataSetWriterIDs, other.DataSetWriterIDs)

	// One WriterGroup sent all DataSets: one that was replaced starts its
	// sequence numbers again.
	var last uint32
	for _, d := range f.received()[first:] {
		require.Greater(t, d.SequenceNumber, last)
		last = d.SequenceNumber
	}

	// Without RequireCompleteUpdate the element in order applies, and the
	// group that publishes is left alone.
	res := updateResult(t, r, &ua.PubSubConfiguration2DataType{Connections: []*ua.PubSubConnectionDataType{good, modify}}, false,
		remote.Ref(refAdd, refConn, 0, 0, 0), remote.Ref(refModify, refWG, 1, 0, 0))
	require.True(t, res.ChangesApplied)
	require.Equal(t, []ua.StatusCode{ua.StatusOK, ua.StatusBadConfigurationError}, res.Results)
	for _, c := range components {
		now, err := rt.Component(c.ID)
		require.NoError(t, err)
		require.Equal(t, c, now)
	}
	f.flows(t)
	good = psConn("good reader", 10)
	res = updateResult(t, r, &ua.PubSubConfiguration2DataType{Connections: []*ua.PubSubConnectionDataType{good, modifyReader}}, false,
		remote.Ref(refAdd, refConn, 0, 0, 0), remote.Ref(refModify, refReader, 1, 0, 0))
	require.True(t, res.ChangesApplied)
	require.Equal(t, []ua.StatusCode{ua.StatusOK, ua.StatusBadConfigurationError}, res.Results)
	f.flows(t)
	// The same reader in best effort.
	ts := modifyReader.ReaderGroups[0].DataSetReaders[0].TransportSettings.Value.(*ua.DatagramDataSetReaderTransportDataType)
	ts.QosCategory, ts.DatagramQos = "", nil
	res = updateResult(t, r, &ua.PubSubConfiguration2DataType{Connections: []*ua.PubSubConnectionDataType{modifyReader}}, true, remote.Ref(refModify, refReader, 0, 0, 0))
	require.True(t, res.ChangesApplied)
	f.flows(t)
	// The same group in best effort, with the reserved ids.
	add.WriterGroups[0].TransportSettings = nil
	res = updateResult(t, r, &ua.PubSubConfiguration2DataType{Connections: []*ua.PubSubConnectionDataType{add}}, true, remote.Ref(refAdd, refWG, 0, 0, 0))
	require.True(t, res.ChangesApplied)
	f.flows(t)
}

// TestPubSubQosStartup: a server started with a configuration of an earlier
// version that asks for a datagram QoS fails with an error that names the
// element, and leaves the configuration as it is; the configuration can be
// checked with pubsub.Validate before, and corrected.
func TestPubSubQosStartup(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	uris := []string{"http://opcfoundation.org/UA/"}
	for name, tc := range map[string]struct {
		cfg  *ua.PubSubConfigurationDataType
		path string
		fix  func(*ua.PubSubConfigurationDataType)
	}{
		"group": {
			pubsub.NewConfiguration(nil, psConn("ok", 1), pubsub.AttachWriterGroups(psConn("c", 2),
				pubsub.WriterGroup("ok", 1, time.Second), withGroupQos(pubsub.WriterGroup("wg", 2, time.Second)))),
			`connection "c": writer group "wg": TransportSettings.QosCategory`,
			func(c *ua.PubSubConfigurationDataType) {
				ts := c.Connections[1].WriterGroups[1].TransportSettings.Value.(*ua.DatagramWriterGroupTransport2DataType)
				ts.QosCategory, ts.DatagramQos = "", nil
			},
		},
		"reader": {
			pubsub.NewConfiguration(nil, pubsub.AttachReaderGroups(psConn("c", 2), pubsub.ReaderGroup("ok"),
				pubsub.ReaderGroup("rg", pubsub.DataSetReader("ok", uint16(1), 1, 1, nil), withReaderQos(pubsub.DataSetReader("r", uint16(1), 1, 1, nil))))),
			`connection "c": reader group "rg": reader "r": TransportSettings.QosCategory`,
			func(c *ua.PubSubConfigurationDataType) {
				ts := c.Connections[0].ReaderGroups[1].DataSetReaders[1].TransportSettings.Value.(*ua.DatagramDataSetReaderTransportDataType)
				ts.QosCategory, ts.DatagramQos = "", nil
			},
		},
		"connection": {
			pubsub.NewConfiguration(nil, withConnectionQos(psConn("c", 2))),
			`connection "c": TransportSettings.QosCategory`,
			func(c *ua.PubSubConfigurationDataType) {
				ts := c.Connections[0].TransportSettings.Value.(*ua.DatagramConnectionTransport2DataType)
				ts.QosCategory, ts.DatagramQos = "", nil
			},
		},
	} {
		t.Run("WithPubSub "+name, func(t *testing.T) {
			t.Parallel()
			before := encodedConfig(t, tc.cfg)
			_, err := server.New(server.EndPoint("localhost", 0), server.InsecureNoSecurity(), server.WithPubSub(tc.cfg))
			require.ErrorIs(t, err, ua.StatusBadConfigurationError)
			require.ErrorContains(t, err, tc.path)
			var ce *pubsub.ConfigError
			require.ErrorAs(t, err, &ce)
			require.Equal(t, tc.path, ce.Path)
			require.Equal(t, before, encodedConfig(t, tc.cfg))
		})
		t.Run("WithPubSubStore "+name, func(t *testing.T) {
			t.Parallel()
			// What a version without the validation stored: the store
			// itself does not validate.
			backend := &fxstore.MemoryStore{}
			open := func() *pubsubstore.Store {
				st, err := pubsubstore.Open(ctx, backend, pubsubstore.Options{Owner: psOwner})
				require.NoError(t, err)
				return st
			}
			st := open()
			require.NoError(t, st.StorePubSubConfiguration(ctx, configuration2(tc.cfg), uris))
			require.NoError(t, st.Close())
			stored, err := backend.Load(ctx)
			require.NoError(t, err)

			st = open()
			srv, err := server.New(server.EndPoint("localhost", 0), server.InsecureNoSecurity(), server.WithPubSub(nil), server.WithPubSubStore(st))
			require.NoError(t, err)
			cleanup.Register(t, func() { _ = srv.Close() })
			for range 2 {
				err = srv.Start(ctx)
				require.ErrorIs(t, err, ua.StatusBadConfigurationError)
				var ce *pubsub.ConfigError
				require.ErrorAs(t, err, &ce)
				require.Equal(t, tc.path, ce.Path)
			}
			// Nothing writes over the configuration.
			require.ErrorIs(t, srv.PersistPubSubConfiguration(ctx), ua.StatusBadConfigurationError)
			require.ErrorIs(t, srv.ChangePubSubConfiguration(func(*pubsub.PubSub) error { return nil }), ua.StatusBadConfigurationError)
			require.Empty(t, srv.PubSub().Components())
			require.NoError(t, srv.Close())
			require.NoError(t, st.Close())
			now, err := backend.Load(ctx)
			require.NoError(t, err)
			require.Equal(t, stored, now)

			// The recovery of docs/pubsub.md: load, validate, correct,
			// store.
			st = open()
			loaded, err := st.LoadPubSubConfiguration(ctx, uris)
			require.NoError(t, err)
			cfg := configuration1(loaded)
			requireConfig(t, tc.cfg, cfg)
			require.ErrorIs(t, pubsub.Validate(cfg), ua.StatusBadConfigurationError)
			tc.fix(cfg)
			require.NoError(t, pubsub.Validate(cfg))
			require.NoError(t, st.StorePubSubConfiguration(ctx, configuration2(cfg), uris))
			require.NoError(t, st.Close())
			p := startPSStore(t, backend, nil)
			got := p.rt.Configuration()
			require.Len(t, got.Connections, len(cfg.Connections))
			require.NoError(t, pubsub.Validate(got))
		})
	}
}
