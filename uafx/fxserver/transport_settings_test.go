// SPDX-License-Identifier: MIT

package fxserver_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
	"github.com/otfabric/go-opcua/uafx/fxserver"
	"github.com/otfabric/go-opcua/uafx/fxstore"
)

// TestTransportSettingsRejected: EstablishConnections whose communication
// configuration has TransportSettings the PubSub runtime does not execute, at
// any level, is refused with Bad_ConfigurationError ("if communication
// configuration cannot be applied", Part 81 §6.2.4.3.9.2), and the
// established endpoint, the PubSub components and the store are as they were.
func TestTransportSettingsRejected(t *testing.T) {
	t.Parallel()
	for name, mem := range map[string]*fxstore.MemoryStore{"no store": nil, "store": {}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			opts := fxserver.ConnectionOptions{}
			if mem != nil {
				opts.Store = mem
			}
			f := newFX(t, opts)
			r := f.fullRequest("Flow")
			r.ConnectionEndpointConfigurations[0].ConnectionEndpoint.Parameter.IsPersistent = mem != nil
			res := f.establish(t, r)
			require.Equal(t, ua.StatusOK, res.Status)
			ep := res.ConnectionEndpointConfigurationResults[0].ConnectionEndpointID
			f.waitStatus(t, ep, uafx.ConnectionEndpointOperational)
			ids, sc := f.reserve(t)
			require.Equal(t, ua.StatusOK, sc)
			rt := f.srv.PubSub()
			components, cfg, endpoints := rt.Components(), rt.Configuration(), f.conns.Endpoints()
			var stored map[string][]byte
			var err error
			if mem != nil {
				stored, err = mem.Load(ctx)
				require.NoError(t, err)
			}
			sent := 100.0
			unchanged := func(what string) {
				t.Helper()
				require.Equal(t, components, rt.Components(), what)
				require.Equal(t, cfg, rt.Configuration(), what)
				require.ElementsMatch(t, endpoints, f.conns.Endpoints(), what)
				if mem != nil {
					now, err := mem.Load(ctx)
					require.NoError(t, err)
					require.Equal(t, stored, now, what)
				}
				sent++
				setValue(t, f.srv, f.id(actualID), sent)
				require.Eventually(t, func() bool { return f.value(t, setpointID) == sent }, 5*time.Second, 5*time.Millisecond, what)
			}
			unknown := ua.NewNumericExpandedNodeID(0, 64711)
			xml := ua.XMLElement("<a/>")
			for state, eo := range map[string]*ua.ExtensionObject{
				"unknown type, body":             {TypeID: unknown, EncodingMask: ua.ExtensionObjectBinary, Value: []byte{1, 2}},
				"unknown type, zero-length body": {TypeID: unknown, EncodingMask: ua.ExtensionObjectBinary, Value: []byte{}},
				"unknown type, no body":          {TypeID: unknown},
				"unknown type, XML":              {TypeID: unknown, EncodingMask: ua.ExtensionObjectXML, Value: &xml},
				"null type, body":                {TypeID: ua.NewTwoByteExpandedNodeID(0), EncodingMask: ua.ExtensionObjectBinary, Value: []byte{7}},
				"known type, no body":            {TypeID: ua.ExtensionObjectTypeID(&ua.DatagramWriterGroupTransport2DataType{})},
				"not for any element":            ua.NewExtensionObject(&ua.KeyValuePair{Key: &ua.QualifiedName{Name: "k"}, Value: ua.MustVariant(int32(1))}),
			} {
				publish := func() (*uafx.EstablishConnectionsRequest, *ua.PubSubConnectionDataType) {
					r := f.publisherRequest("T", ids.WriterGroupIDs[0], ids.DataSetWriterIDs[0])
					r.ConnectionEndpointConfigurations[0].ConnectionEndpoint.Parameter.IsPersistent = mem != nil
					return r, r.CommunicationConfigurations[0].PubSubConfiguration.Connections[0]
				}
				subscribe := func() (*uafx.EstablishConnectionsRequest, *ua.PubSubConnectionDataType) {
					r := f.subscriberRequest("T", ids.WriterGroupIDs[0], ids.DataSetWriterIDs[0])
					r.ConnectionEndpointConfigurations[0].ConnectionEndpoint.Parameter.IsPersistent = mem != nil
					return r, r.CommunicationConfigurations[0].PubSubConfiguration.Connections[0]
				}
				r, c := publish()
				c.TransportSettings = eo
				refuseQos(t, f, r, 1, state+", connection")
				unchanged(state + ", connection")
				r, c = publish()
				c.WriterGroups[0].TransportSettings = eo
				refuseQos(t, f, r, 1, state+", writer group")
				unchanged(state + ", writer group")
				r, c = publish()
				c.WriterGroups[0].DataSetWriters[0].TransportSettings = eo
				refuseQos(t, f, r, 1, state+", writer")
				unchanged(state + ", writer")
				r, c = subscribe()
				c.ReaderGroups[0].TransportSettings = eo
				refuseQos(t, f, r, 1, state+", reader group")
				unchanged(state + ", reader group")
				r, c = subscribe()
				c.ReaderGroups[0].DataSetReaders[0].TransportSettings = eo
				refuseQos(t, f, r, 1, state+", reader")
				unchanged(state + ", reader")
			}
			r = f.publisherRequest("T", ids.WriterGroupIDs[0], ids.DataSetWriterIDs[0])
			r.ConnectionEndpointConfigurations[0].ConnectionEndpoint.Parameter.IsPersistent = mem != nil
			res = f.establish(t, r)
			require.Equal(t, ua.StatusOK, res.Status)
		})
	}
}

// TestTransportSettingsRestoreV142: a server starts on a store of v1.42.1
// (testdata/v1.42.1-transport-settings: what the generator in it wrote with
// v1.42.1) with a persistent endpoint whose PubSubConnection has
// TransportSettings of a type that is not known, which v1.42.1 ignored and
// stored without the body. The endpoint is not restored and not deleted: its
// record is quarantined with the connection, the type and the reason, and
// holds its bytes as v1.42.1 wrote them; the other endpoint is restored.
func TestTransportSettingsRestoreV142(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	state, err := os.ReadFile(filepath.Join("testdata", "v1.42.1-transport-settings", "state"))
	require.NoError(t, err)
	dir := filepath.Join(t.TempDir(), "store")
	require.NoError(t, os.Mkdir(dir, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "state"), state, 0o600))
	store, err := fxstore.OpenFile(dir, fxstore.Limits{})
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = store.Close() })
	before, err := store.Load(ctx)
	require.NoError(t, err)

	opts := fxserver.ConnectionOptions{Store: store}
	f := newFX(t, opts)
	written := false // the records, after the start
	check := func() {
		t.Helper()
		plain := f.endpointNamed("Plain")
		require.NotNil(t, plain)
		f.waitStatus(t, plain, uafx.ConnectionEndpointOperational)
		require.Nil(t, f.endpointNamed("Vendor"))
		_, ok := f.srv.PubSub().Lookup(pubsub.KindConnection, pubsub.Root, pubConn)
		require.False(t, ok)
		q := f.conns.Quarantined()
		require.Len(t, q, 1)
		require.Equal(t, "Vendor", q[0].Name)
		require.True(t, q[0].Retryable)
		require.Contains(t, q[0].Reason, `connection "`+pubConn+`": TransportSettings: encoding TypeId i=64711: a type without a body`)
		now, err := store.Load(ctx)
		require.NoError(t, err)
		moved := 0
		for k, v := range before {
			if got, ok := now[k]; ok {
				switch {
				case k == "ac/meta":
				case written:
					require.Equal(t, f.filled(t, k, v), got, k)
				default:
					require.Equal(t, v, got, k)
				}
				continue
			}
			moved++
			require.Equal(t, 1, countValues(now, v), k)
		}
		require.Equal(t, 1, moved)
	}
	check()
	err = f.conns.RetryRestore(ctx, f.conns.Quarantined()[0].ID)
	require.ErrorIs(t, err, fxserver.ErrQuarantine)
	written = true
	check()
	f = f.restart(t, opts)
	check()

	// The recovery of docs/uafx.md.
	require.NoError(t, f.conns.Discard(ctx, f.conns.Quarantined()[0].ID))
	f.persistent(t, "Vendor")
	f = f.restart(t, opts)
	require.Empty(t, f.conns.Quarantined())
	require.NotNil(t, f.endpointNamed("Vendor"))
	require.NotNil(t, f.endpointNamed("Plain"))
}
