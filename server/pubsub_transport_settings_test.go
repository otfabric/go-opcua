// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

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

// vendorSettings is a vendor TransportSettings the server can decode and the
// runtime does not execute.
type vendorSettings struct{ Channel uint32 }

func init() { ua.RegisterExtensionObject(ua.NewNumericNodeID(62, 9001), new(vendorSettings)) }

// refusedSettings is TransportSettings that are refused, as a client sends
// them: the encoder writes a []byte as the body it is.
func refusedSettings() map[string]*ua.ExtensionObject {
	unknown := ua.NewNumericExpandedNodeID(61, 4711)
	known := ua.ExtensionObjectTypeID(&ua.DatagramWriterGroupTransport2DataType{})
	xml := ua.XMLElement("<a/>")
	return map[string]*ua.ExtensionObject{
		"unknown type, body":             {TypeID: unknown, EncodingMask: ua.ExtensionObjectBinary, Value: []byte{1, 2}},
		"unknown type, zero-length body": {TypeID: unknown, EncodingMask: ua.ExtensionObjectBinary, Value: []byte{}},
		"unknown type, no body":          {TypeID: unknown},
		"unknown type, XML":              {TypeID: unknown, EncodingMask: ua.ExtensionObjectXML, Value: &xml},
		"known type, no body":            {TypeID: known},
		"null type, body":                {TypeID: ua.NewTwoByteExpandedNodeID(0), EncodingMask: ua.ExtensionObjectBinary, Value: []byte{7}},
		"registered vendor type":         ua.NewExtensionObject(&vendorSettings{Channel: 1}),
		"misplaced":                      ua.NewExtensionObject(&ua.ReaderGroupTransportDataType{}),
	}
}

// decoded is a file as the server decodes it.
func decoded(t *testing.T, f *ua.PubSubConfiguration2DataType) *ua.PubSubConfiguration2DataType {
	t.Helper()
	b, err := ua.Encode(f)
	require.NoError(t, err)
	out := &ua.PubSubConfiguration2DataType{}
	_, err = ua.Decode(b, out)
	require.NoError(t, err)
	return out
}

// TestPubSubTransportSettingsRejected: a client that configures a component
// with TransportSettings the runtime does not execute, at any level and by
// each Method, CloseAndUpdate or UpdatePubSubConfiguration, gets
// Bad_ConfigurationError, and the configuration, the components, the reserved
// ids and the store are as they were; the DataSets keep flowing.
func TestPubSubTransportSettingsRejected(t *testing.T) {
	t.Parallel()
	for name, backend := range map[string]*fxstore.MemoryStore{"no store": nil, "store": {}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			testTransportSettingsRejected(t, backend)
		})
	}
}

func testTransportSettingsRejected(t *testing.T, backend *fxstore.MemoryStore) {
	ctx := context.Background()
	f := startFlow(t, backend)
	rt := f.srv.PubSub()
	r := remote.New(testutil.NewEncryptedClient(t, f.url))
	ids, err := r.ReserveIDs(ctx, transport.ProfileUDPUADP, 1, 1)
	require.NoError(t, err)
	components, before := rt.Components(), rt.Configuration()
	var stored map[string][]byte
	if backend != nil {
		stored, err = backend.Load(ctx)
		require.NoError(t, err)
	}
	first := len(f.received())
	unchanged := func(what string) {
		t.Helper()
		require.Equal(t, components, rt.Components(), what)
		require.Equal(t, before, rt.Configuration(), what)
		if backend != nil {
			now, err := backend.Load(ctx)
			require.NoError(t, err)
			require.Equal(t, stored, now, what)
		}
	}
	lookup := func(kind pubsub.ComponentKind, parent pubsub.ComponentID, name string) (pubsub.ComponentID, *ua.NodeID) {
		t.Helper()
		id, ok := rt.Lookup(kind, parent, name)
		require.True(t, ok)
		n, ok := f.srv.PubSubNodeID(id)
		require.True(t, ok)
		return id, n
	}
	pub, pubNode := lookup(pubsub.KindConnection, pubsub.Root, "pub")
	_, wgNode := lookup(pubsub.KindWriterGroup, pub, "wg")
	sub, subNode := lookup(pubsub.KindConnection, pubsub.Root, "sub")
	_, rgNode := lookup(pubsub.KindReaderGroup, sub, "rg")
	config := func(id pubsub.ComponentID) *ua.PubSubConnectionDataType {
		t.Helper()
		c, err := rt.ConnectionConfig(id)
		require.NoError(t, err)
		return c
	}

	for name, eo := range refusedSettings() {
		conn := psConn("new", 9)
		conn.TransportSettings = eo
		wg := pubsub.WriterGroup("g", ids.WriterGroupIDs[0], time.Second)
		wg.TransportSettings = eo
		w := pubsub.DataSetWriter("gw", ids.DataSetWriterIDs[0], "pds")
		w.TransportSettings = eo
		rg := pubsub.ReaderGroup("g")
		rg.TransportSettings = eo
		rd := pubsub.DataSetReader("gr", uint16(1), 1, 1, nil)
		rd.TransportSettings = eo

		// The Methods.
		for method, call := range map[string]func() error{
			"AddConnection":    func() error { _, err := r.AddConnection(ctx, conn); return err },
			"AddWriterGroup":   func() error { _, err := r.AddWriterGroup(ctx, pubNode, wg); return err },
			"AddDataSetWriter": func() error { _, err := r.AddDataSetWriter(ctx, wgNode, w); return err },
			"AddReaderGroup":   func() error { _, err := r.AddReaderGroup(ctx, subNode, rg); return err },
			"AddDataSetReader": func() error { _, err := r.AddDataSetReader(ctx, rgNode, rd); return err },
			"AddConnection with all": func() error {
				_, err := r.AddConnection(ctx, pubsub.AttachReaderGroups(pubsub.AttachWriterGroups(psConn("new", 9),
					pubsub.WriterGroup("g", 9, time.Second)), pubsub.ReaderGroup("g2", rd)))
				return err
			},
		} {
			require.ErrorIs(t, call(), ua.StatusBadConfigurationError, "%s, %s", name, method)
			unchanged(name + ", " + method)
		}

		// CloseAndUpdate and UpdatePubSubConfiguration.
		addWG, addW, addRG, addRd := config(pub), config(pub), config(sub), config(sub)
		addWG.WriterGroups = []*ua.WriterGroupDataType{wg}
		addW.WriterGroups[0].DataSetWriters = []*ua.DataSetWriterDataType{w}
		addRG.ReaderGroups = []*ua.ReaderGroupDataType{rg}
		addRd.ReaderGroups[0].DataSetReaders = []*ua.DataSetReaderDataType{rd}
		modConn, modWG, modW, modRG, modRd := config(pub), config(pub), config(pub), config(sub), config(sub)
		modConn.TransportSettings = eo
		modWG.WriterGroups[0].TransportSettings = eo
		modW.WriterGroups[0].DataSetWriters[0].TransportSettings = eo
		modRG.ReaderGroups[0].TransportSettings = eo
		modRd.ReaderGroups[0].DataSetReaders[0].TransportSettings = eo
		likePub := config(pub)
		likePub.TransportSettings = eo
		likePub.Name = "like pub"
		likeRG := config(sub)
		likeRG.ReaderGroups[0].TransportSettings = eo
		files, opRefs, want := map[string]*ua.PubSubConfiguration2DataType{}, map[string][]*ua.PubSubConfigurationRefDataType{}, map[string]ua.StatusCode{}
		for what, u := range map[string]struct {
			conn *ua.PubSubConnectionDataType
			op   ua.PubSubConfigurationRefMask
			on   ua.PubSubConfigurationRefMask
			want ua.StatusCode
		}{
			"add a connection":      {conn, refAdd, refConn, ua.StatusBadConfigurationError},
			"add a writer group":    {addWG, refAdd, refWG, ua.StatusBadConfigurationError},
			"add a writer":          {addW, refAdd, refWriter, ua.StatusBadConfigurationError},
			"add a reader group":    {addRG, refAdd, refRG, ua.StatusBadConfigurationError},
			"add a reader":          {addRd, refAdd, refReader, ua.StatusBadConfigurationError},
			"modify the connection": {modConn, refModify, refConn, ua.StatusBadConfigurationError},
			"modify the group":      {modWG, refModify, refWG, ua.StatusBadConfigurationError},
			"modify the writer":     {modW, refModify, refWriter, ua.StatusBadConfigurationError},
			"modify the rg":         {modRG, refModify, refRG, ua.StatusBadConfigurationError},
			"modify the reader":     {modRd, refModify, refReader, ua.StatusBadConfigurationError},
			// Nothing in the runtime is like it.
			"match a connection":          {likePub, refMatch, refConn, ua.StatusBadNoMatch},
			"match a connection or add":   {likePub, refMatch | refAdd, refConn, ua.StatusBadConfigurationError},
			"match a writer group":        {modWG, refMatch, refWG, ua.StatusBadNoMatch},
			"match a reader group":        {likeRG, refMatch, refRG, ua.StatusBadNoMatch},
			"match a reader group or add": {addRG, refMatch | refAdd, refRG, ua.StatusBadConfigurationError},
		} {
			file := &ua.PubSubConfiguration2DataType{Connections: []*ua.PubSubConnectionDataType{u.conn}}
			refs := []*ua.PubSubConfigurationRefDataType{remote.Ref(u.op, u.on, 0, 0, 0)}
			for _, complete := range []bool{true, false} {
				res := updateResult(t, r, file, complete, refs...)
				require.False(t, res.ChangesApplied, "%s, %s", name, what)
				require.Equal(t, []ua.StatusCode{u.want}, res.Results, "%s, %s", name, what)
				unchanged(name + ", CloseAndUpdate, " + what)
			}
			files[what], opRefs[what], want[what] = decoded(t, file), refs, u.want
		}
		// In one call, as the server counts its sessions.
		ups := map[string][2]*server.PubSubConfigurationUpdate{}
		require.Equal(t, ua.StatusOK, f.call(t, func(ctx context.Context) ua.StatusCode {
			for what, file := range files {
				var two [2]*server.PubSubConfigurationUpdate
				for i := range two {
					up, sc := f.srv.UpdatePubSubConfiguration(ctx, file, i == 0, opRefs[what])
					if sc != ua.StatusOK {
						return sc
					}
					two[i] = up
				}
				ups[what] = two
			}
			return ua.StatusOK
		}), name)
		for what, two := range ups {
			for _, up := range two {
				require.False(t, up.ChangesApplied, "%s, %s", name, what)
				require.Equal(t, []ua.StatusCode{want[what]}, up.ReferenceResults, "%s, %s", name, what)
			}
		}
		unchanged(name + ", UpdatePubSubConfiguration")
		// Through the runtime: the error names the element, the type and
		// the reason.
		err := f.srv.ChangePubSubConfiguration(func(rt *pubsub.PubSub) error {
			_, err := rt.AddReaderGroup(sub, rg)
			return err
		})
		require.ErrorIs(t, err, ua.StatusBadConfigurationError, name)
		require.ErrorContains(t, err, `connection "sub": reader group "g": TransportSettings: encoding TypeId `+eo.TypeID.NodeID.String()+": ", name)
		unchanged(name + ", ChangePubSubConfiguration")
		f.flows(t)
	}

	// A body of a known type that does not decode is refused by the decoder.
	bad := psConn("new", 9)
	bad.TransportSettings = &ua.ExtensionObject{TypeID: ua.ExtensionObjectTypeID(&ua.DatagramConnectionTransport2DataType{}),
		EncodingMask: ua.ExtensionObjectBinary, Value: []byte{1}}
	_, err = r.AddConnection(ctx, bad)
	require.Error(t, err)
	unchanged("malformed body")
	r = remote.New(testutil.NewEncryptedClient(t, f.url))
	_, err = r.UpdateConfiguration(ctx, &ua.PubSubConfiguration2DataType{Connections: []*ua.PubSubConnectionDataType{bad}},
		[]*ua.PubSubConfigurationRefDataType{remote.Ref(refAdd, refConn, 0, 0, 0)}, true)
	require.Error(t, err)
	unchanged("malformed body, CloseAndUpdate")

	// One WriterGroup sent all DataSets, and the ids are still reserved.
	f.flows(t)
	var last uint32
	for _, d := range f.received()[first:] {
		require.Greater(t, d.SequenceNumber, last)
		last = d.SequenceNumber
	}
	other, err := remote.New(testutil.NewEncryptedClient(t, f.url)).ReserveIDs(ctx, transport.ProfileUDPUADP, 1, 1)
	require.NoError(t, err)
	require.NotEqual(t, ids.WriterGroupIDs, other.WriterGroupIDs)
	require.NotEqual(t, ids.DataSetWriterIDs, other.DataSetWriterIDs)
	// The same with TransportSettings that are absent, null or supported.
	ok := config(pub)
	ok.WriterGroups = []*ua.WriterGroupDataType{pubsub.WriterGroup("g1", 90, time.Second), pubsub.WriterGroup("g2", 91, time.Second), pubsub.WriterGroup("g3", 92, time.Second)}
	ok.WriterGroups[1].TransportSettings = ua.NewExtensionObject(nil)
	ok.WriterGroups[2].TransportSettings = ua.NewExtensionObject(&ua.DatagramWriterGroupTransportDataType{MessageRepeatCount: 1})
	res := updateResult(t, r, &ua.PubSubConfiguration2DataType{Connections: []*ua.PubSubConnectionDataType{ok}}, true,
		remote.Ref(refAdd, refWG, 0, 0, 0), remote.Ref(refAdd, refWG, 0, 1, 0), remote.Ref(refAdd, refWG, 0, 2, 0))
	require.True(t, res.ChangesApplied)
	f.flows(t)
}

// TestPubSubTransportSettingsStartup: a server started with a configuration
// whose TransportSettings an earlier version ignored fails with an error that
// names the element, the type and the reason, and leaves the configuration
// and the store as they are; corrected, it starts.
func TestPubSubTransportSettingsStartup(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	uris := []string{"http://opcfoundation.org/UA/"}
	unknown := func() *ua.ExtensionObject {
		return &ua.ExtensionObject{TypeID: ua.NewNumericExpandedNodeID(0, 64711), EncodingMask: ua.ExtensionObjectBinary, RawBody: []byte{1}}
	}
	for name, tc := range map[string]struct {
		path string
		set  func(c *ua.PubSubConfigurationDataType, eo *ua.ExtensionObject)
	}{
		"connection": {`connection "c"`, func(c *ua.PubSubConfigurationDataType, eo *ua.ExtensionObject) {
			c.Connections[1].TransportSettings = eo
		}},
		"writer group": {`connection "c": writer group "wg"`, func(c *ua.PubSubConfigurationDataType, eo *ua.ExtensionObject) {
			c.Connections[1].WriterGroups[0].TransportSettings = eo
		}},
		"writer": {`connection "c": writer group "wg": writer "w"`, func(c *ua.PubSubConfigurationDataType, eo *ua.ExtensionObject) {
			c.Connections[1].WriterGroups[0].DataSetWriters[0].TransportSettings = eo
		}},
		"reader group": {`connection "c": reader group "rg"`, func(c *ua.PubSubConfigurationDataType, eo *ua.ExtensionObject) {
			c.Connections[1].ReaderGroups[0].TransportSettings = eo
		}},
		"reader": {`connection "c": reader group "rg": reader "r"`, func(c *ua.PubSubConfigurationDataType, eo *ua.ExtensionObject) {
			c.Connections[1].ReaderGroups[0].DataSetReaders[0].TransportSettings = eo
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg := pubsub.NewConfiguration(nil, psConn("ok", 1), pubsub.AttachReaderGroups(pubsub.AttachWriterGroups(psConn("c", 2),
				pubsub.WriterGroup("wg", 1, time.Second, pubsub.DataSetWriter("w", 1, ""))),
				pubsub.ReaderGroup("rg", pubsub.DataSetReader("r", uint16(1), 1, 1, nil))))
			tc.set(cfg, unknown())
			check := func(err error, reason string) {
				t.Helper()
				require.ErrorIs(t, err, ua.StatusBadConfigurationError)
				var ce *pubsub.ConfigError
				require.ErrorAs(t, err, &ce)
				require.Equal(t, tc.path+": TransportSettings", ce.Path)
				require.Contains(t, ce.Msg, "encoding TypeId i=64711: "+reason)
			}
			_, err := server.New(server.EndPoint("localhost", 0), server.InsecureNoSecurity(), server.WithPubSub(cfg))
			check(err, "a type that is not known")

			// What the versions without the validation stored: the TypeId,
			// without the body.
			tc.set(cfg, &ua.ExtensionObject{TypeID: ua.NewNumericExpandedNodeID(0, 64711)})
			backend := &fxstore.MemoryStore{}
			open := func() *pubsubstore.Store {
				st, err := pubsubstore.Open(ctx, backend, pubsubstore.Options{Owner: psOwner})
				require.NoError(t, err)
				return st
			}
			st := open()
			require.NoError(t, st.StorePubSubConfiguration(ctx, configuration2(cfg), uris))
			require.NoError(t, st.Close())
			stored, err := backend.Load(ctx)
			require.NoError(t, err)

			st = open()
			srv, err := server.New(server.EndPoint("localhost", 0), server.InsecureNoSecurity(), server.WithPubSub(nil), server.WithPubSubStore(st))
			require.NoError(t, err)
			cleanup.Register(t, func() { _ = srv.Close() })
			for range 2 {
				check(srv.Start(ctx), "a type without a body")
			}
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
			got := configuration1(loaded)
			check(pubsub.Validate(got), "a type without a body")
			tc.set(got, nil)
			require.NoError(t, pubsub.Validate(got))
			require.NoError(t, st.StorePubSubConfiguration(ctx, configuration2(got), uris))
			require.NoError(t, st.Close())
			p := startPSStore(t, backend, nil)
			require.Len(t, p.rt.Configuration().Connections, 2)

			// With the body, as this version stores it.
			tc.set(cfg, unknown())
			backend = &fxstore.MemoryStore{}
			st = open()
			require.NoError(t, st.StorePubSubConfiguration(ctx, configuration2(cfg), uris))
			loaded, err = st.LoadPubSubConfiguration(ctx, uris)
			require.NoError(t, err)
			check(pubsub.Validate(configuration1(loaded)), "a type that is not known, with a body that was not decoded")
			require.NoError(t, st.Close())
		})
	}
}
