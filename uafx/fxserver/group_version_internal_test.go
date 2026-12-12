// SPDX-License-Identifier: MIT

package fxserver

import (
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/internal/callback"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx/fxstore"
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
	p := &persistence{c: &Connections{srv: srv, log: callback.NewLogger(slog.New(slog.DiscardHandler))}, comps: map[string]*compRecord{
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
	require.NoError(t, s.checkVersion(s.comps["g"]))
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

// TestGroupVersionRecords: what a record of a WriterGroup keeps of it.
func TestGroupVersionRecords(t *testing.T) {
	t.Parallel()
	srv, err := server.New(server.EndPoint("localhost", 0), server.InsecureNoSecurity(), server.WithPubSub(nil))
	require.NoError(t, err)
	defer func() { _ = srv.Close() }()
	rt := srv.PubSub()
	_, err = rt.AddPublishedDataSet(pubsub.PublishedDataItems("pds", pubsub.Var("a", ua.NewNumericNodeID(0, 2258), ua.TypeIDDateTime)))
	require.NoError(t, err)
	w := pubsub.DataSetWriter("w", 1, "pds")
	live := withGroupVersion(pubsub.WriterGroup("wg", 1, time.Second, w), math.MaxUint32)
	cid, err := rt.AddConnection(pubsub.AttachWriterGroups(pubsub.UDPConnection("L", "opc.udp://239.0.0.1:4862", uint16(5)), live))
	require.NoError(t, err)
	rec := func(kind pubsub.ComponentKind, cfg any, path ...string) *compRecord {
		return &compRecord{Kind: uint8(kind), Path: path, Provenance: provCreated, Refs: []string{"ep"}, Config: ua.NewExtensionObject(cfg)}
	}
	group := func(v uint32) *ua.WriterGroupDataType {
		return withGroupVersion(pubsub.WriterGroup("wg", 1, time.Second), v)
	}

	// A record of an earlier version stays until it changes.
	old, cur := ua.NewExtensionObject(group(9)), ua.NewExtensionObject(pubsub.WithGroupLayout(group(9), []byte("layout")))
	require.Same(t, old, newerConfig(old, cur))
	for _, x := range []*ua.ExtensionObject{nil, ua.NewExtensionObject(w), ua.NewExtensionObject(group(8)), cur,
		ua.NewExtensionObject(withGroupVersion(pubsub.WriterGroup("wg", 2, time.Second), 9)),
		ua.NewExtensionObject(pubsub.JSONWriterGroup("wg", 1, time.Second, "t"))} {
		require.Same(t, cur, newerConfig(x, cur))
	}
	require.Nil(t, configValue(nil))
	require.Nil(t, configValue(&compRecord{}))
	require.Same(t, w, restoredConfig(rec(pubsub.KindDataSetWriter, w, "L", "wg", "w")))
	require.Nil(t, pubsub.StoredGroupLayout(restoredConfig(rec(pubsub.KindWriterGroup, cur.Value, "L", "wg")).(*ua.WriterGroupDataType)))

	// What brings records back keeps the GroupVersion of the runtime.
	b := fxstore.Batch{Puts: map[string][]byte{"ep/x": {1}, "pc/corrupt": {1}}}
	for k, cr := range map[string]*compRecord{
		"pc/live": rec(pubsub.KindWriterGroup, group(9), "L", "wg"),
		"pc/gone": rec(pubsub.KindWriterGroup, group(9), "gone", "wg"),
		"pc/w":    rec(pubsub.KindDataSetWriter, w, "L", "wg", "w"),
	} {
		b.Puts[k], err = encodeComponent(cr)
		require.NoError(t, err)
	}
	before := maps.Clone(b.Puts)
	c := &Connections{srv: srv, log: callback.NewLogger(slog.New(slog.DiscardHandler))}
	p := &persistence{c: c}
	p.keepVersions(b)
	for k, v := range b.Puts {
		if k != "pc/live" {
			require.Equal(t, before[k], v, k)
			continue
		}
		cr, err := decodeComponent(v)
		require.NoError(t, err)
		g := configValue(cr).(*ua.WriterGroupDataType)
		gid, _ := rt.Lookup(pubsub.KindWriterGroup, cid, "wg")
		_, layout, err := rt.GroupLayout(gid)
		require.NoError(t, err)
		require.Equal(t, uint32(math.MaxUint32), settingsOf(g).GroupVersion)
		require.Equal(t, layout, pubsub.StoredGroupLayout(g))
	}

	// The last GroupVersion, with a DataSetWriter no record restores: no record.
	p.comps = map[string]*compRecord{"g": rec(pubsub.KindWriterGroup, group(9), "L", "wg")}
	p.eps = map[string]*epRecord{"ep": {key: "ep", body: &epBody{State: stateActive}}}
	require.ErrorIs(t, p.follow(), pubsub.ErrGroupVersionExhausted)
	// With it there is one.
	p.comps["w"] = rec(pubsub.KindDataSetWriter, w, "L", "wg", "w")
	require.NoError(t, p.begin().checkVersion(p.comps["g"]))

	// A DataSetWriter whose record does not decode is in no layout.
	cfg := p.begin().groupConfig(p.comps["g"], group(9), map[string]*compRecord{"w": p.comps["w"], "x": rec(pubsub.KindDataSetWriter, group(9), "L", "wg", "x")})
	require.Equal(t, []*ua.DataSetWriterDataType{w}, cfg.Connections[0].WriterGroups[0].DataSetWriters)
}
