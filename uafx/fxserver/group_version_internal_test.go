// SPDX-License-Identifier: MIT

package fxserver

import (
	"errors"
	"fmt"
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// TestRestoreVersionsOfRecords: the records of a WriterGroup and what it needs;
// those the runtime refuses, or has, do not stop the others.
func TestRestoreVersionsOfRecords(t *testing.T) {
	t.Parallel()
	srv, err := server.New(server.EndPoint("localhost", 0), server.InsecureNoSecurity(), server.WithPubSub(nil))
	require.NoError(t, err)
	defer func() { _ = srv.Close() }()
	rt := srv.PubSub()
	group := func(name string, id uint16, v uint32) *ua.WriterGroupDataType {
		g := pubsub.WriterGroup(name, id, time.Second)
		return withGroupVersion(g, v)
	}
	conn := pubsub.UDPConnection("C", "opc.udp://239.0.0.1:4860", uint16(5))
	live := pubsub.UDPConnection("L", "opc.udp://239.0.0.1:4861", uint16(5))
	_, err = rt.AddPublishedDataSet(pubsub.PublishedDataItems("pds", pubsub.Var("a", ua.NewNumericNodeID(0, 2258), ua.TypeIDDateTime)))
	require.NoError(t, err)
	_, err = rt.AddConnection(pubsub.AttachWriterGroups(live, group("wg", 1, 3)))
	require.NoError(t, err)
	w := pubsub.DataSetWriter("w", 1, "pds")
	rec := func(kind pubsub.ComponentKind, cfg any, path ...string) *compRecord {
		return &compRecord{Kind: uint8(kind), Path: path, Provenance: provCreated, Refs: []string{"ep"}, Config: ua.NewExtensionObject(cfg)}
	}
	p := &persistence{c: &Connections{srv: srv, log: slog.New(slog.DiscardHandler)}, comps: map[string]*compRecord{
		"c":       rec(pubsub.KindConnection, conn, "C"),
		"g":       rec(pubsub.KindWriterGroup, group("wg", 7, 10), "C", "wg"),
		"w":       rec(pubsub.KindDataSetWriter, w, "C", "wg", "w"),
		"live":    rec(pubsub.KindWriterGroup, group("wg", 1, 9), "L", "wg"),
		"none":    rec(pubsub.KindWriterGroup, group("wg", 8, 10), "missing", "wg"),
		"corrupt": rec(pubsub.KindWriterGroup, conn, "C", "x"),
		"json":    rec(pubsub.KindWriterGroup, pubsub.JSONWriterGroup("json", 9, time.Second, "t"), "C", "json"),
	}}
	p.restoreVersions()
	add := func(g *ua.WriterGroupDataType) uint32 {
		c := *conn
		c.WriterGroups = []*ua.WriterGroupDataType{g}
		cid, err := rt.AddConnection(&c)
		require.NoError(t, err)
		gid, _ := rt.Lookup(pubsub.KindWriterGroup, cid, g.Name)
		v, err := rt.GroupVersion(gid)
		require.NoError(t, err)
		_ = rt.RemoveConnection(cid)
		return v
	}
	require.Greater(t, add(group("wg", 7, 10)), uint32(10), "without its DataSetWriter")
	g := group("wg", 7, 10)
	g.DataSetWriters = []*ua.DataSetWriterDataType{w}
	require.Equal(t, uint32(10), add(g))

	// A record of a group that is gone keeps its version.
	s := p.begin()
	require.NoError(t, s.recordVersion(s.comps["g"]))
	require.True(t, sameConfig(p.comps["g"].Config, s.comps["g"].Config))
	require.Nil(t, versionless(nil))
	json := pubsub.JSONWriterGroup("json", 9, time.Second, "t")
	require.Same(t, json, withGroupVersion(json, 1))
	require.Nil(t, settingsOf(&ua.WriterGroupDataType{}))
	require.True(t, sameConfig(ua.NewExtensionObject(group("wg", 7, 10)), ua.NewExtensionObject(group("wg", 7, 11))))
	require.False(t, sameConfig(ua.NewExtensionObject(group("wg", 7, 10)), ua.NewExtensionObject(group("wg", 8, 10))))

	require.ErrorIs(t, recordError(errors.New("x")), ua.StatusBadInternalError)
	exhausted := fmt.Errorf("x: %w: %w", pubsub.ErrGroupVersionExhausted, ua.StatusBadConfigurationError)
	require.Equal(t, exhausted, recordError(exhausted))
}
