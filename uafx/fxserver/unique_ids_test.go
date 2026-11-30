// SPDX-License-Identifier: MIT

package fxserver_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/fxtest"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
	"github.com/otfabric/go-opcua/uafx/fxserver"
	"github.com/otfabric/go-opcua/uafx/fxstore"
)

// TestUniqueIDsEstablish: an Establish whose WriterGroup or DataSetWriter has an id
// that another one has for the same PublisherId (Part 14 §6.2.4.1, §6.2.6.1) is
// refused, and changes neither the configuration nor the store; the same ids for
// another PublisherId are accepted.
func TestUniqueIDsEstablish(t *testing.T) {
	t.Parallel()
	mem := &fxstore.MemoryStore{}
	f := newFX(t, fxserver.ConnectionOptions{Store: mem})
	// The ids of the request are 10 and 11, for UInt16 77.
	app := func(pub any, group, writer uint16) {
		t.Helper()
		if cid, ok := f.srv.PubSub().Lookup(pubsub.KindConnection, pubsub.Root, "App"); ok {
			require.NoError(t, f.srv.PubSub().RemoveConnection(cid))
		}
		_, err := f.srv.PubSub().AddConnection(pubsub.AttachWriterGroups(pubsub.UDPConnection("App", "opc.udp://239.0.0.1:14840", pub),
			pubsub.WriterGroup("G", group, time.Second, pubsub.DataSetWriter("W", writer, ""))))
		require.NoError(t, err)
	}
	for _, ids := range [][2]uint16{{10, 1}, {1, 11}} {
		app(uint16(77), ids[0], ids[1])
		before, err := ua.Encode(f.srv.PubSub().Configuration())
		require.NoError(t, err)
		res := f.establish(t, withoutConfiguration(f.persistentRequest("P")))
		require.Equal(t, ua.StatusUncertain, res.Status)
		require.NotEqual(t, ua.StatusOK, res.CommunicationConfigurationResults[0].Result)
		require.Contains(t, res.CommunicationConfigurationResults[0].ReferenceResults, ua.StatusBadConfigurationError)
		after, err := ua.Encode(f.srv.PubSub().Configuration())
		require.NoError(t, err)
		require.Equal(t, before, after)
		require.Nil(t, f.endpointNamed("P"))
		require.Equal(t, 0, f.conns.Persistence().Records)
	}
	app(uint16(78), 10, 11)
	f.persistent(t, "P")
}

// TestUniqueIDsQuarantine: a persistent endpoint whose ids the application uses for
// the same PublisherId after a restart is quarantined, with a reason that names both
// sides; its record is kept as it is, and no id is replaced. RetryRestore restores
// it when the ids are free.
func TestUniqueIDsQuarantine(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	mem := &fxstore.MemoryStore{}
	opts := fxserver.ConnectionOptions{Store: mem}
	f := newFX(t, opts)
	ep := f.persistent(t, "P")
	f.stop(t)
	record := func(prefix string) string {
		t.Helper()
		st, err := mem.Load(ctx)
		require.NoError(t, err)
		for k, v := range st {
			if strings.HasPrefix(k, prefix) {
				return string(v)
			}
		}
		return ""
	}
	before := record("ac/ep/")
	require.NotEmpty(t, before)
	f = newFXWith(t, func(srv *server.Server) (fxserver.Namespaces, uint16, error) {
		ns, idx, err := fxtest.PrepareConnections(srv)
		if err == nil {
			_, err = srv.PubSub().AddConnection(pubsub.AttachWriterGroups(pubsub.UDPConnection("App", "opc.udp://239.0.0.1:14840", uint16(77)),
				pubsub.WriterGroup("G", 10, time.Second)))
		}
		return ns, idx, err
	}, opts)
	q := f.conns.Quarantined()
	require.Len(t, q, 1)
	require.True(t, q[0].Retryable)
	require.Contains(t, q[0].Reason, `WriterGroupId 10 is used by writer group "G" of connection "App": it is unique for the PublisherId UInt16 77`)
	require.Contains(t, q[0].Reason, `"`+pubConn+`"`)
	require.Equal(t, []uint16{10}, q[0].WriterGroupIDs)
	require.Empty(t, record("ac/ep/"))
	require.Contains(t, record("ac/q/"), before)
	_, ok := f.srv.PubSub().Lookup(pubsub.KindConnection, pubsub.Root, pubConn)
	require.False(t, ok)

	require.ErrorContains(t, f.conns.RetryRestore(ctx, q[0].ID), "WriterGroupId 10")
	cid, ok := f.srv.PubSub().Lookup(pubsub.KindConnection, pubsub.Root, "App")
	require.True(t, ok)
	require.NoError(t, f.srv.PubSub().RemoveConnection(cid))
	require.NoError(t, f.conns.RetryRestore(ctx, q[0].ID))
	require.Equal(t, before, record("ac/ep/"))
	f.waitStatus(t, ep, uafx.ConnectionEndpointOperational)
	cfg, err := f.srv.PubSub().WriterGroupConfig(f.lookupGroup(t, pubConn, wgName))
	require.NoError(t, err)
	require.Equal(t, uint16(10), cfg.WriterGroupID)
}
