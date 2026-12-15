// SPDX-License-Identifier: MIT

package pubsub

import (
	"context"
	"fmt"
	"math"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/pubsub/uadp"
	"github.com/otfabric/go-opcua/ua"
)

// vGroup is a WriterGroup with the GroupHeader and the GroupVersion v, and
// DataSetWriters of "pds" with ids.
func vGroup(v uint32, ids ...uint16) *ua.WriterGroupDataType {
	g := WriterGroup("wg", 7, 10*time.Millisecond)
	for _, id := range ids {
		g.DataSetWriters = append(g.DataSetWriters, vWriter(id))
	}
	ms := g.MessageSettings.Value.(*ua.UADPWriterGroupMessageDataType)
	ms.GroupVersion = v
	ms.NetworkMessageContentMask |= ua.UADPNetworkMessageContentMaskGroupHeader | ua.UADPNetworkMessageContentMaskGroupVersion
	return g
}

func vWriter(id uint16) *ua.DataSetWriterDataType {
	return DataSetWriter("w"+string(rune('0'+id)), id, "pds")
}

// vRuntime is a runtime that publishes g, started unless stopped is set.
func vRuntime(t *testing.T, g *ua.WriterGroupDataType, stopped bool, opts ...Option) (*PubSub, string) {
	t.Helper()
	url := memURL(t)
	ds, pds := e2eData(t)
	// The layouts of two runtimes are the same whenever they are made.
	pds.DataSetMetaData.ConfigurationVersion = &ua.ConfigurationVersionDataType{MajorVersion: 1, MinorVersion: 1}
	cfg := NewConfiguration([]*ua.PublishedDataSetDataType{pds}, AttachWriterGroups(memConnection("pub", url, uint16(5)), g))
	opts = append(opts, WithDataSource(ds))
	if !stopped {
		return newRuntime(t, cfg, opts...), url
	}
	p, err := New(cfg, opts...)
	require.NoError(t, err)
	return p, url
}

// sentVersions are the GroupVersions and the number of DataSetMessages of the
// data messages sent to url, without repetitions.
func sentVersions(t *testing.T, url string) (out [][2]uint32) {
	t.Helper()
	for _, s := range bus.sentTo(url) {
		nm, err := uadp.Decode(s.Payload, nil)
		require.NoError(t, err)
		if nm.Discovery != nil {
			continue
		}
		if x := [2]uint32{nm.GroupHeader.GroupVersion, uint32(len(nm.Messages))}; !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	return out
}

// vOf is the GroupVersion of the group of vGroup.
func vOf(t *testing.T, p *PubSub) uint32 {
	t.Helper()
	v, err := p.GroupVersion(wgID(t, p))
	require.NoError(t, err)
	return v
}

// configuredVersion is the GroupVersion in the configuration of the runtime.
func configuredVersion(p *PubSub) uint32 {
	return p.Configuration().Connections[0].WriterGroups[0].MessageSettings.Value.(*ua.UADPWriterGroupMessageDataType).GroupVersion
}

// The version of a layout (Part 14 §6.3.1.1.2, Part 4 §7.43).
func TestGroupVersionNext(t *testing.T) {
	t.Parallel()
	a, b, c := groupLayout{1}, groupLayout{2}, groupLayout{3}
	var r groupVersions
	next := func(now uint32, l groupLayout, configured uint32) uint32 {
		t.Helper()
		v, err := r.next(now, l, configured, 0, LastGroupVersion)
		require.NoError(t, err)
		return v
	}
	require.Equal(t, uint32(100), next(100, a, 0), "the time")
	require.Equal(t, uint32(7), next(100, a, 7), "the configured one")
	r.use(100, a)
	require.Equal(t, uint32(100), next(200, a, 0), "the layout did not change")
	require.Equal(t, uint32(200), next(200, b, 0))
	require.Equal(t, uint32(101), next(100, b, 0), "the same second")
	require.Equal(t, uint32(101), next(50, b, 0), "the clock went back")
	require.Equal(t, uint32(200), next(200, b, 100), "the version of another layout")
	require.Equal(t, uint32(100), next(200, a, 100))
	require.Equal(t, uint32(300), next(200, b, 300))
	r.use(200, b)
	require.Equal(t, uint32(201), next(200, a, 0), "a layout that comes back")
	require.Equal(t, uint32(150), next(200, c, 150), "a lower one that was not used")
	r.use(math.MaxUint32, c)
	_, err := r.next(200, a, 0, 0, math.MaxUint32)
	require.ErrorIs(t, err, ErrGroupVersionExhausted)
	require.Equal(t, uint32(math.MaxUint32), next(200, c, 0))
	require.Equal(t, uint32(100), next(200, a, 100), "used for this layout")

	// The used versions are bounded; those forgotten are not used again.
	for i := range uint32(2 * maxUsedVersions) {
		r.use(1000+i, b)
	}
	require.Len(t, r.used, maxUsedVersions)
	_, err = r.next(200, a, 150, 0, LastGroupVersion)
	require.ErrorIs(t, err, ErrGroupVersionExhausted)
	require.Equal(t, uint32(math.MaxUint32), versionTime(time.Unix(1<<40, 0)))
}

// The last versions are kept for the changes that bring an earlier
// configuration back.
func TestGroupVersionReserve(t *testing.T) {
	t.Parallel()
	a, b := groupLayout{1}, groupLayout{2}
	const last = uint32(LastGroupVersion)
	var r groupVersions
	next := func(l groupLayout, configured, limit uint32) uint32 {
		t.Helper()
		v, err := r.next(math.MaxUint32, l, configured, 0, limit)
		require.NoError(t, err)
		return v
	}
	none := func(l groupLayout, configured, limit uint32) {
		t.Helper()
		_, err := r.next(math.MaxUint32, l, configured, 0, limit)
		require.ErrorIs(t, err, ErrGroupVersionExhausted)
	}
	require.Equal(t, last, next(a, 0, last), "the time is later")
	require.Equal(t, last+1, next(a, last+1, last), "configured, and nothing was used")
	r.use(last-1, a)
	none(b, last+1, last)
	require.Equal(t, last+1, next(b, last+1, math.MaxUint32))
	require.Equal(t, last, next(b, 0, last))
	require.Equal(t, last, next(b, last, last))
	r.use(last, b)
	none(a, 0, last)
	require.Equal(t, last, next(b, 0, last), "the layout stays")
	require.Equal(t, uint32(math.MaxUint32), next(a, 0, math.MaxUint32), "an undo, at the time")
	r.use(last+1, a)
	require.Equal(t, last+1, next(a, last+1, last), "used for the layout")
	none(b, 0, last)
	r.use(math.MaxUint32, b)
	none(a, 0, math.MaxUint32)
}

// A group that is not known gets a version above the floor, which the reserved
// versions are no part of.
func TestGroupVersionFloor(t *testing.T) {
	t.Parallel()
	var r groupVersions
	v, err := r.next(100, groupLayout{1}, 0, 500, LastGroupVersion)
	require.NoError(t, err)
	require.Equal(t, uint32(501), v)
	v, err = r.next(1000, groupLayout{1}, 0, 500, LastGroupVersion)
	require.NoError(t, err)
	require.Equal(t, uint32(1000), v)
	r.use(10, groupLayout{1})
	v, err = r.next(5, groupLayout{2}, 0, 500, LastGroupVersion)
	require.NoError(t, err)
	require.Equal(t, uint32(11), v, "its own are known")
	v, err = r.next(5, groupLayout{2}, 7, 500, LastGroupVersion)
	require.NoError(t, err)
	require.Equal(t, uint32(7), v, "a configured one")

	const high = uint32(LastGroupVersion - 10)
	p, _ := vRuntime(t, vGroup(high, 1), false)
	require.Equal(t, high, p.GroupVersionMark())
	conn := p.Configuration().Connections[0]
	cid := mustID(t, p, KindConnection, Root, "pub")
	require.NoError(t, p.RemoveWriterGroup(wgID(t, p)))
	require.Equal(t, high, p.GroupVersionMark(), "it was removed")
	again, _ := vRuntime(t, vGroup(0), true)
	again.RestoreGroupVersionMark(high)
	require.Equal(t, high, again.GroupVersionMark())
	require.NoError(t, again.RemoveConnection(mustID(t, again, KindConnection, Root, "pub")))
	conn.WriterGroups = []*ua.WriterGroupDataType{vGroup(0, 1, 2)}
	_, err = again.AddConnection(conn)
	require.NoError(t, err)
	require.Equal(t, high+1, again.Configuration().Connections[0].WriterGroups[0].MessageSettings.Value.(*ua.UADPWriterGroupMessageDataType).GroupVersion)
	require.Equal(t, high+1, again.GroupVersionMark(), "it may be published next")
	// One of the reserved versions counts for its group only.
	_, err = p.AddWriterGroup(cid, vGroup(math.MaxUint32, 1, 2))
	require.ErrorIs(t, err, ErrGroupVersionExhausted, "its versions leave none to undo the change")
	fresh := vGroup(math.MaxUint32, 1, 2)
	fresh.Name, fresh.WriterGroupID = "fresh", 99
	_, err = p.AddWriterGroup(cid, fresh)
	require.NoError(t, err)
	require.Equal(t, high, p.GroupVersionMark())
	p.RestoreGroupVersionMark(math.MaxUint32)
	require.Equal(t, high, p.GroupVersionMark())
}

// What a change would fail with is known before it begins.
func TestCheckGroupVersions(t *testing.T) {
	t.Parallel()
	p, _ := vRuntime(t, vGroup(LastGroupVersion, 1), false)
	require.Equal(t, uint32(LastGroupVersion), vOf(t, p))
	with := func(gs ...*ua.WriterGroupDataType) *ua.PubSubConfigurationDataType {
		cfg, err := clone(p.Configuration())
		require.NoError(t, err)
		cfg.Connections[0].WriterGroups = gs
		return cfg
	}
	fresh := vGroup(math.MaxUint32, 1)
	fresh.Name, fresh.WriterGroupID = "fresh", 99
	require.NoError(t, p.CheckGroupVersions(with(vGroup(LastGroupVersion, 1), fresh)))
	require.NoError(t, p.CheckGroupVersions(with(vGroup(0, 1))))
	require.NoError(t, p.CheckGroupVersions(with()))
	for _, g := range []*ua.WriterGroupDataType{vGroup(0, 1, 2), vGroup(LastGroupVersion, 1, 2), vGroup(math.MaxUint32, 1)} {
		err := p.CheckGroupVersions(with(g))
		require.ErrorIs(t, err, ErrGroupVersionExhausted)
		require.ErrorIs(t, err, ua.StatusBadConfigurationError)
		c := p.BeginUndo()
		require.NoError(t, p.CheckGroupVersions(with(g)), "an undo")
		c.End(true)
	}
	require.Equal(t, uint32(LastGroupVersion), vOf(t, p))
}

// What the layout is made of.
func TestGroupLayout(t *testing.T) {
	t.Parallel()
	md := func(set func(*ua.DataSetMetaDataType)) *ua.DataSetMetaDataType {
		m := &ua.DataSetMetaDataType{Name: "x", ConfigurationVersion: &ua.ConfigurationVersionDataType{MajorVersion: 1, MinorVersion: 2},
			Fields: []*ua.FieldMetaData{{Name: "a", BuiltInType: 6, DataType: ua.NewNumericNodeID(0, 6), ValueRank: -1, ArrayDimensions: []uint32{1}}}}
		set(m)
		return m
	}
	base := func() []layoutWriter {
		return []layoutWriter{{id: 1, md: md(func(*ua.DataSetMetaDataType) {})}, {id: 2}}
	}
	l := layoutOf(1, base())
	w := base()
	slices.Reverse(w)
	require.Equal(t, l, layoutOf(1, w), "the order is that of the DataSetOrdering")
	w = base()
	w[0].md = md(func(m *ua.DataSetMetaDataType) { m.Name, m.Fields[0].Name = "y", "b" })
	require.Equal(t, l, layoutOf(1, w))
	require.NotEqual(t, l, layoutOf(2, base()))
	for name, set := range map[string]func(*layoutWriter){
		"DataSetWriterId":           func(w *layoutWriter) { w.id = 9 },
		"DataSetOffset":             func(w *layoutWriter) { w.offset = 9 },
		"DataSetFieldContentMask":   func(w *layoutWriter) { w.fields = 9 },
		"DataSetMessageContentMask": func(w *layoutWriter) { w.message = 9 },
		"no DataSetMetaData":        func(w *layoutWriter) { w.md = nil },
		"MajorVersion": func(w *layoutWriter) {
			w.md = md(func(m *ua.DataSetMetaDataType) { m.ConfigurationVersion.MajorVersion++ })
		},
		"MinorVersion": func(w *layoutWriter) {
			w.md = md(func(m *ua.DataSetMetaDataType) { m.ConfigurationVersion.MinorVersion++ })
		},
		"no version":      func(w *layoutWriter) { w.md = md(func(m *ua.DataSetMetaDataType) { m.ConfigurationVersion = nil }) },
		"fields":          func(w *layoutWriter) { w.md = md(func(m *ua.DataSetMetaDataType) { m.Fields = nil }) },
		"null field":      func(w *layoutWriter) { w.md = md(func(m *ua.DataSetMetaDataType) { m.Fields[0] = nil }) },
		"BuiltInType":     func(w *layoutWriter) { w.md = md(func(m *ua.DataSetMetaDataType) { m.Fields[0].BuiltInType = 7 }) },
		"DataType":        func(w *layoutWriter) { w.md = md(func(m *ua.DataSetMetaDataType) { m.Fields[0].DataType = nil }) },
		"ValueRank":       func(w *layoutWriter) { w.md = md(func(m *ua.DataSetMetaDataType) { m.Fields[0].ValueRank = 1 }) },
		"ArrayDimensions": func(w *layoutWriter) { w.md = md(func(m *ua.DataSetMetaDataType) { m.Fields[0].ArrayDimensions[0]++ }) },
		"MaxStringLength": func(w *layoutWriter) { w.md = md(func(m *ua.DataSetMetaDataType) { m.Fields[0].MaxStringLength++ }) },
	} {
		w := base()
		set(&w[0])
		require.NotEqual(t, l, layoutOf(1, w), name)
	}
}

// The records of removed groups are bounded, and those of the keys of a group
// go together.
func TestGroupVersionRecords(t *testing.T) {
	t.Parallel()
	var s versionRecords
	key := func(i int) versionKey { return versionKey{conn: "c", group: string(rune(i))} }
	s.keep([]versionKey{key(0)}, &groupVersions{})
	require.Empty(t, s.records, "nothing used")
	r := &groupVersions{last: 1}
	s.keep([]versionKey{key(0), key(1)}, r)
	require.Same(t, r, s.take([]versionKey{key(5), key(1)}))
	require.Empty(t, s.records)
	for i := range maxSequenceRecords + 10 {
		s.keep([]versionKey{key(i)}, &groupVersions{last: 1, highest: 1})
	}
	require.Len(t, s.records, maxSequenceRecords)
	require.Zero(t, s.take([]versionKey{key(0)}).last, "the oldest goes first")
	require.NotZero(t, s.take([]versionKey{key(10)}).last)
	require.Equal(t, uint32(1), s.floor, "they are part of the floor")
}

// The GroupVersion of a group follows its layout: it is in the GroupHeader, the
// configuration and the announcement, which comes first (Part 14 §6.3.1.1.2,
// §7.2.4.6.9), and it grows also when a layout comes back.
func TestGroupVersionOnTheWire(t *testing.T) {
	t.Parallel()
	rec := &recorder{}
	p, url := vRuntime(t, vGroup(10, 1), false, WithEventHandler(rec.event))
	require.Eventually(t, func() bool { return len(sentVersions(t, url)) == 1 }, 5*time.Second, time.Millisecond)
	require.Equal(t, [][2]uint32{{10, 1}}, sentVersions(t, url))
	wid, err := p.AddDataSetWriter(wgID(t, p), vWriter(2))
	require.NoError(t, err)
	v := vOf(t, p)
	require.Greater(t, v, uint32(10))
	require.InDelta(t, versionTime(time.Now()), v, 5)
	require.Equal(t, v, configuredVersion(p))
	require.Eventually(t, func() bool { return slices.Contains(sentVersions(t, url), [2]uint32{v, 2}) }, 5*time.Second, time.Millisecond)

	// Nothing of it is sent before its announcement.
	var announcedAt, sentAt int
	for i, s := range bus.sentTo(url) {
		nm, err := uadp.Decode(s.Payload, nil)
		require.NoError(t, err)
		switch {
		case nm.Discovery != nil && nm.Discovery.Type == message.DiscoveryDataSetWriterConfig:
			require.Equal(t, v, nm.Discovery.WriterGroup.MessageSettings.Value.(*ua.UADPWriterGroupMessageDataType).GroupVersion)
			announcedAt = i
		case nm.Discovery == nil && nm.GroupHeader.GroupVersion == v && sentAt == 0:
			sentAt = i
		}
	}
	require.NotZero(t, announcedAt)
	require.Less(t, announcedAt, sentAt)

	require.NoError(t, p.RemoveDataSetWriter(wid))
	require.Greater(t, vOf(t, p), v, "the layout of 10 again, in the same second")
	last := vOf(t, p)
	require.Eventually(t, func() bool { return slices.Contains(sentVersions(t, url), [2]uint32{last, 1}) }, 5*time.Second, time.Millisecond)
	for _, x := range sentVersions(t, url) {
		require.Contains(t, [][2]uint32{{10, 1}, {v, 2}, {last, 1}}, x, "a version for another layout")
	}
	require.Equal(t, 2, versionEvents(rec))
	require.Equal(t, "GroupVersionChanged", EventGroupVersionChanged.String())
}

// What does not change the layout keeps the GroupVersion (Part 14 §6.3.1.1.2).
func TestGroupVersionKept(t *testing.T) {
	t.Parallel()
	p, url := vRuntime(t, vGroup(0, 1, 2), false)
	v := vOf(t, p)
	require.NotZero(t, v)
	require.Eventually(t, func() bool { return len(sentVersions(t, url)) == 1 }, 5*time.Second, time.Millisecond)
	wid := mustID(t, p, KindDataSetWriter, wgID(t, p), "w1")
	require.NoError(t, p.Disable(wid))
	require.NoError(t, p.Disable(wgID(t, p)))
	require.Equal(t, v, vOf(t, p))
	require.NoError(t, p.Enable(wid))
	require.NoError(t, p.Enable(wgID(t, p)))
	require.Equal(t, v, vOf(t, p))
	_, err := p.AddPublishedDataSet(PublishedDataItems("other", Var("c", nodeA, ua.TypeIDInt32)))
	require.NoError(t, err)
	require.NoError(t, p.RemovePublishedDataSet(mustID(t, p, KindPublishedDataSet, Root, "other")))
	require.Equal(t, v, vOf(t, p))
	// The group again, with another PublishingInterval.
	g := vGroup(0, 1, 2)
	g.PublishingInterval = 20
	require.NoError(t, p.RemoveWriterGroup(wgID(t, p)))
	_, err = p.AddWriterGroup(mustID(t, p, KindConnection, Root, "pub"), g)
	require.NoError(t, err)
	require.Equal(t, v, vOf(t, p))
	require.Equal(t, [][2]uint32{{v, 2}}, sentVersions(t, url))

	// The removal of the DataSet of its writers, and the same DataSet again.
	pds, err := p.PublishedDataSetConfig(mustID(t, p, KindPublishedDataSet, Root, "pds"))
	require.NoError(t, err)
	require.NoError(t, p.RemovePublishedDataSet(mustID(t, p, KindPublishedDataSet, Root, "pds")))
	v2 := vOf(t, p)
	require.Greater(t, v2, v)
	_, err = p.AddPublishedDataSet(pds)
	require.NoError(t, err)
	for _, id := range []uint16{1, 2} {
		_, err = p.AddDataSetWriter(wgID(t, p), vWriter(id))
		require.NoError(t, err)
	}
	require.Greater(t, vOf(t, p), v2)
}

// A group that keeps its configured GroupVersion with another layout gets
// another one, and no version that was used before.
func TestGroupVersionOfRemovedGroup(t *testing.T) {
	t.Parallel()
	p, _ := vRuntime(t, vGroup(10, 1), false)
	cid := mustID(t, p, KindConnection, Root, "pub")
	require.Equal(t, uint32(10), vOf(t, p))
	replace := func(g *ua.WriterGroupDataType) uint32 {
		t.Helper()
		require.NoError(t, p.RemoveWriterGroup(wgID(t, p)))
		_, err := p.AddWriterGroup(cid, g)
		require.NoError(t, err)
		return vOf(t, p)
	}
	v := replace(vGroup(10, 1, 2))
	require.Greater(t, v, uint32(10))
	require.Equal(t, uint32(10), replace(vGroup(10, 1)), "the same layout")
	// By another name, with the same ids.
	g := vGroup(10, 1, 2)
	g.Name = "other"
	require.NoError(t, p.RemoveWriterGroup(wgID(t, p)))
	gid, err := p.AddWriterGroup(cid, g)
	require.NoError(t, err)
	got, err := p.GroupVersion(gid)
	require.NoError(t, err)
	require.Greater(t, got, v)
	// A JSON group has none, and others are no groups.
	j := WriterGroup("json", 8, time.Second)
	j.MessageSettings = ua.NewExtensionObject(&ua.JSONWriterGroupMessageDataType{})
	_, err = p.GroupVersion(cid)
	require.ErrorIs(t, err, ua.StatusBadNotFound)
}

// No greater GroupVersion is an error, not a wrap (Part 4 §7.43), and changes
// nothing.
func TestGroupVersionExhausted(t *testing.T) {
	t.Parallel()
	p, _ := vRuntime(t, vGroup(math.MaxUint32, 1), false)
	require.Equal(t, uint32(math.MaxUint32), vOf(t, p))
	before := p.Configuration()
	fails := func(err error) {
		t.Helper()
		require.ErrorIs(t, err, ErrGroupVersionExhausted)
		require.ErrorIs(t, err, ua.StatusBadConfigurationError)
		require.Equal(t, before, p.Configuration())
	}
	_, err := p.AddDataSetWriter(wgID(t, p), vWriter(2))
	fails(err)
	fails(p.RemoveDataSetWriter(mustID(t, p, KindDataSetWriter, wgID(t, p), "w1")))
	fails(p.RemovePublishedDataSet(mustID(t, p, KindPublishedDataSet, Root, "pds")))
	// A group that comes back.
	require.NoError(t, p.RemoveWriterGroup(wgID(t, p)))
	cid := mustID(t, p, KindConnection, Root, "pub")
	_, err = p.AddWriterGroup(cid, vGroup(0, 1, 2))
	require.ErrorIs(t, err, ErrGroupVersionExhausted)
	_, ok := p.Lookup(KindWriterGroup, cid, "wg")
	require.False(t, ok)
	_, err = p.AddWriterGroup(cid, vGroup(0, 1))
	require.NoError(t, err)
	require.Equal(t, uint32(math.MaxUint32), vOf(t, p))
}

// Several changes are one version and one announcement, which no one knows
// before the change ends: the group does not publish, answer or show it.
func TestChangePublishes(t *testing.T) {
	t.Parallel()
	rec := &recorder{}
	p, url := vRuntime(t, vGroup(10, 1), false, WithEventHandler(rec.event))
	require.Eventually(t, func() bool { return len(sentVersions(t, url)) == 1 }, 5*time.Second, time.Millisecond)
	before := p.Configuration()
	c := p.BeginChange()
	require.False(t, c.Holds())
	inner := p.BeginChange()
	for _, id := range []uint16{2, 3} {
		_, err := p.AddDataSetWriter(wgID(t, p), vWriter(id))
		require.NoError(t, err)
	}
	// The second DataSet comes and goes.
	require.NoError(t, p.RemoveDataSetWriter(mustID(t, p, KindDataSetWriter, wgID(t, p), "w3")))
	inner.End(true)
	require.True(t, c.Holds())
	require.Equal(t, uint32(10), vOf(t, p))
	require.Equal(t, before, p.StandingConfiguration())
	require.Greater(t, configuredVersion(p), uint32(10))
	requireHeld(t, p, url)
	// A probe has no answer of the group.
	answers := len(announcements(t, url))
	bus.inject(url, "", probeBytes(t, &message.DiscoveryRequest{ProbeType: message.ProbePublisherInformation, InformationType: message.InformationDataSetWriterConfig, DataSetWriterIDs: []uint16{1, 2}}, 5))
	bus.inject(url, "", probeBytes(t, &message.DiscoveryRequest{ProbeType: message.ProbePublisherInformation, InformationType: message.InformationPubSubConnections, IncludeWriterGroups: true}, 5))
	require.Eventually(t, func() bool { return len(announcements(t, url)) > answers }, 5*time.Second, time.Millisecond)
	got := announcements(t, url)[answers:]
	require.Len(t, got, 1)
	require.Empty(t, got[0].Connections[0].WriterGroups)
	c.End(true)
	c.End(false) // ended already
	v := vOf(t, p)
	require.Greater(t, v, uint32(10))
	require.Equal(t, v, configuredVersion(p))
	require.Equal(t, p.Configuration(), p.StandingConfiguration())
	require.Eventually(t, func() bool { return slices.Contains(sentVersions(t, url), [2]uint32{v, 2}) }, 5*time.Second, time.Millisecond)
	require.Equal(t, [][2]uint32{{10, 1}, {v, 2}}, sentVersions(t, url))
	cfg := announced(t, url, message.DiscoveryDataSetWriterConfig)
	require.Len(t, cfg, 1)
	require.Equal(t, []uint16{2, 3}, cfg[0].DataSetWriterIDs)
	require.Equal(t, 1, versionEvents(rec))
}

func versionEvents(rec *recorder) (n int) {
	for _, e := range rec.events() {
		if e.Type == EventGroupVersionChanged {
			n++
		}
	}
	return n
}

// requireHeld: the group does not publish. Its cycle that runs may end.
func requireHeld(t *testing.T, p *PubSub, url string) {
	t.Helper()
	cycles := publishCycles(t, p)
	require.True(t, cycles.lock(t.Context()))
	cycles.unlock()
	n := len(sentVersions(t, url))
	sent := len(bus.sentTo(url))
	time.Sleep(60 * time.Millisecond)
	require.Len(t, bus.sentTo(url), sent, "a group that is held back publishes")
	require.Len(t, sentVersions(t, url), n)
}

// A change that is undone before it ends has the GroupVersion before, also of
// a layout the group did not have for a while.
func TestChangeUndone(t *testing.T) {
	t.Parallel()
	rec := &recorder{}
	p, url := vRuntime(t, vGroup(10, 1), false, WithEventHandler(rec.event))
	require.Eventually(t, func() bool { return len(sentVersions(t, url)) == 1 }, 5*time.Second, time.Millisecond)
	cid := mustID(t, p, KindConnection, Root, "pub")
	for _, change := range []func(){
		func() {
			wid, err := p.AddDataSetWriter(wgID(t, p), vWriter(2))
			require.NoError(t, err)
			require.NoError(t, p.RemoveDataSetWriter(wid))
		},
		func() {
			require.NoError(t, p.RemoveWriterGroup(wgID(t, p)))
			_, err := p.AddWriterGroup(cid, vGroup(LastGroupVersion, 1, 2))
			require.NoError(t, err)
			u := p.BeginUndo()
			require.NoError(t, p.RemoveWriterGroup(wgID(t, p)))
			_, err = p.AddWriterGroup(cid, vGroup(10, 1))
			require.NoError(t, err)
			u.End(true)
		},
		func() {
			require.NoError(t, p.RemoveConnection(cid))
			var err error
			cid, err = p.AddConnection(AttachWriterGroups(memConnection("pub", url, uint16(5)), vGroup(0, 1)))
			require.NoError(t, err)
		},
	} {
		c := p.BeginChange()
		change()
		c.End(true)
		require.Equal(t, uint32(10), vOf(t, p))
	}
	require.Zero(t, versionEvents(rec))
	// Nothing was used: the greatest version is still free.
	require.NoError(t, p.RemoveWriterGroup(wgID(t, p)))
	_, err := p.AddWriterGroup(cid, vGroup(0, 1, 2))
	require.NoError(t, err)
	require.Greater(t, vOf(t, p), uint32(10))
	v := vOf(t, p)
	require.Eventually(t, func() bool { return slices.Contains(sentVersions(t, url), [2]uint32{v, 2}) }, 5*time.Second, time.Millisecond)
	require.Equal(t, [][2]uint32{{10, 1}, {v, 2}}, sentVersions(t, url))
}

// An update does not lower the GroupVersion (Part 4 §7.43); what brings back an
// earlier configuration gets a greater one, or stays.
func TestChangeLower(t *testing.T) {
	t.Parallel()
	p, _ := vRuntime(t, vGroup(10, 1), false)
	cid := mustID(t, p, KindConnection, Root, "pub")
	replace := func(c *Change, g *ua.WriterGroupDataType) error {
		defer c.End(true)
		if err := p.RemoveWriterGroup(wgID(t, p)); err != nil {
			return err
		}
		_, err := p.AddWriterGroup(cid, g)
		return err
	}
	require.NoError(t, replace(p.BeginChange(), vGroup(20, 1, 2)), "a greater one")
	require.Equal(t, uint32(20), vOf(t, p))
	require.NoError(t, replace(p.BeginUndo(), vGroup(10, 1, 2)))
	require.Equal(t, uint32(20), vOf(t, p), "the layout of 20")
	require.NoError(t, replace(p.BeginUndo(), vGroup(10, 1)))
	v := vOf(t, p)
	require.Greater(t, v, uint32(20), "10 was used before 20")
	err := replace(p.BeginChange(), vGroup(19, 1))
	require.ErrorIs(t, err, ErrGroupVersionLower)
	require.ErrorIs(t, err, ua.StatusBadConfigurationError)
	_, ok := p.Lookup(KindWriterGroup, cid, "wg")
	require.False(t, ok)
	// One of its own is not an update.
	_, err = p.AddWriterGroup(cid, vGroup(19, 1, 2, 3))
	require.NoError(t, err)
	require.Equal(t, uint32(19), vOf(t, p))
}

// A change that ends without publishing holds its groups back until a later one
// ends with it, whatever happened to them.
func TestChangeHeld(t *testing.T) {
	t.Parallel()
	for _, undone := range []bool{false, true} {
		t.Run(fmt.Sprint(undone), func(t *testing.T) {
			p, url := vRuntime(t, vGroup(10, 1), false)
			require.Eventually(t, func() bool { return len(sentVersions(t, url)) == 1 }, 5*time.Second, time.Millisecond)
			before := p.Configuration()
			c := p.BeginChange()
			wid, err := p.AddDataSetWriter(wgID(t, p), vWriter(2))
			require.NoError(t, err)
			if undone {
				require.NoError(t, p.RemoveDataSetWriter(wid))
			}
			c.End(false)
			requireHeld(t, p, url)
			require.Equal(t, uint32(10), vOf(t, p))
			require.Equal(t, before, p.StandingConfiguration())
			// Another group is not held.
			c = p.BeginChange()
			require.True(t, c.Holds())
			require.Equal(t, before, p.StandingConfiguration())
			c.End(true)
			n := uint32(1)
			if undone {
				require.Equal(t, uint32(10), vOf(t, p))
			} else {
				require.Greater(t, vOf(t, p), uint32(10))
				n = 2
			}
			sent := len(bus.sentTo(url))
			require.Eventually(t, func() bool { return len(bus.sentTo(url)) > sent+2 }, 5*time.Second, time.Millisecond)
			require.Contains(t, sentVersions(t, url), [2]uint32{vOf(t, p), n})
		})
	}
}

// A group that is held back when it is removed or the runtime is closed does
// not wait on, and one with PublishingOffsets begins with the next interval.
func TestChangeHeldEnds(t *testing.T) {
	t.Parallel()
	g := vGroup(10, 1)
	g.PublishingInterval = 20
	g.MessageSettings.Value.(*ua.UADPWriterGroupMessageDataType).PublishingOffset = []float64{5}
	p, url := vRuntime(t, g, false)
	require.Eventually(t, func() bool { return len(sentVersions(t, url)) == 1 }, 5*time.Second, time.Millisecond)
	c := p.BeginChange()
	_, err := p.AddDataSetWriter(wgID(t, p), vWriter(2))
	require.NoError(t, err)
	requireHeld(t, p, url)
	c.End(true)
	v := vOf(t, p)
	require.Eventually(t, func() bool { return slices.Contains(sentVersions(t, url), [2]uint32{v, 2}) }, 5*time.Second, time.Millisecond)

	c = p.BeginChange()
	_, err = p.AddDataSetWriter(wgID(t, p), vWriter(3))
	require.NoError(t, err)
	requireHeld(t, p, url)
	require.NoError(t, p.RemoveWriterGroup(wgID(t, p)))
	c.End(true)

	other := JSONWriterGroup("wg", 8, 10*time.Millisecond, "topic", vWriter(1))
	c = p.BeginChange()
	url2 := url + "/broker"
	conn := brokerConnection("broker", url2, "5", MappingJSON)
	_, err = p.AddConnection(AttachWriterGroups(conn, other))
	require.NoError(t, err)
	time.Sleep(50 * time.Millisecond)
	require.Empty(t, bus.sentTo(url2), "a JSON group is held back too")
	c.End(true)
	require.Eventually(t, func() bool { return len(bus.sentTo(url2)) > 0 }, 5*time.Second, time.Millisecond)
	gid := mustID(t, p, KindWriterGroup, mustID(t, p, KindConnection, Root, "broker"), "wg")
	got, err := p.GroupVersion(gid)
	require.NoError(t, err)
	require.Zero(t, got)

	c = p.BeginChange()
	_, err = p.AddDataSetWriter(gid, vWriter(2))
	require.NoError(t, err)
	require.NoError(t, p.Close())
	c.End(true)
}

// slowSource reads the published variables of the first cycle when it may.
type slowSource struct {
	DataSource
	began        atomic.Bool
	reading, may chan struct{}
}

func (s *slowSource) ReadPublishedData(ctx context.Context, vars []*ua.PublishedVariableDataType) []*ua.DataValue {
	if s.began.CompareAndSwap(false, true) {
		s.reading <- struct{}{}
		<-s.may
	}
	return s.DataSource.ReadPublishedData(ctx, vars)
}

// A layout that changes while a cycle reads the values: the cycle begins again,
// and its messages have the GroupVersion of their layout.
func TestGroupVersionDuringCycle(t *testing.T) {
	t.Parallel()
	for _, held := range []bool{false, true} {
		t.Run(fmt.Sprint(held), func(t *testing.T) {
			ds, pds := e2eData(t)
			src := &slowSource{DataSource: ds, reading: make(chan struct{}), may: make(chan struct{})}
			url := memURL(t)
			p := newRuntime(t, NewConfiguration([]*ua.PublishedDataSetDataType{pds}, AttachWriterGroups(memConnection("pub", url, uint16(5)), vGroup(10, 1))), WithDataSource(src))
			<-src.reading
			require.Equal(t, uint32(10), vOf(t, p))
			var c *Change
			if held {
				c = p.BeginChange()
			}
			_, err := p.AddDataSetWriter(wgID(t, p), vWriter(2))
			require.NoError(t, err)
			close(src.may)
			if held {
				c.End(true)
			}
			v := vOf(t, p)
			require.Eventually(t, func() bool { return slices.Contains(sentVersions(t, url), [2]uint32{v, 2}) }, 5*time.Second, time.Millisecond)
			for _, x := range sentVersions(t, url) {
				require.Contains(t, [][2]uint32{{10, 1}, {v, 2}}, x)
			}
		})
	}
}

// A cycle that does not publish: the group is held back, or is not the one that
// runs, or the cycle is over.
func TestPublishLayoutEnds(t *testing.T) {
	t.Parallel()
	ds, pds := e2eData(t)
	src := &slowSource{DataSource: ds, reading: make(chan struct{}), may: make(chan struct{})}
	url := memURL(t)
	p := newRuntime(t, NewConfiguration([]*ua.PublishedDataSetDataType{pds}, AttachWriterGroups(memConnection("pub", url, uint16(5)), vGroup(10, 1))), WithDataSource(src))
	<-src.reading
	id := wgID(t, p)
	p.lock()
	g := p.comps[id].(*writerGroup)
	gen := g.gen
	p.unlock()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.True(t, g.seqs.pubMu.lock(t.Context()))
	require.True(t, p.publishLayout(ctx, g, gen, 0, nil), "another cycle runs")
	g.seqs.pubMu.unlock()
	// The cycle that reads the DataSource does not hold pubMu; it ends
	// without sending when it finds the group gone.
	require.NoError(t, p.RemoveWriterGroup(id))
	close(src.may)
	require.Eventually(t, func() bool {
		p.lock()
		defer p.unlock()
		return g.sourceRead == nil
	}, 5*time.Second, time.Millisecond)
	require.Never(t, func() bool { return len(bus.sentTo(url)) > 0 }, 50*time.Millisecond, time.Millisecond, "the group is gone")

	c := p.BeginChange()
	defer c.End(true)
	id, err := p.AddWriterGroup(mustID(t, p, KindConnection, Root, "pub"), vGroup(10, 1))
	require.NoError(t, err)
	waitState(t, p, id, ua.PubSubStateOperational)
	p.lock()
	g = p.comps[id].(*writerGroup)
	gen = g.gen
	p.unlock()
	require.False(t, p.publishLayout(t.Context(), g, gen, 0, nil))
	p.publishCycle(ctx, g, gen, 0)
	require.Empty(t, bus.sentTo(url))
}

// A stored configuration keeps its GroupVersions, in whatever steps its
// components are added; another layout has a greater one (Part 14 §6.3.1.1.2).
func TestRestoreGroupVersions(t *testing.T) {
	t.Parallel()
	old, _ := vRuntime(t, vGroup(0, 1, 2), false)
	stored := old.Configuration()
	v := vOf(t, old)
	require.NoError(t, old.Close())

	for name, c := range map[string]struct {
		steps func(p *PubSub)
		same  bool
	}{
		"at once": {func(p *PubSub) {
			_, err := p.AddConnection(stored.Connections[0])
			require.NoError(t, err)
		}, true},
		"one by one": {func(p *PubSub) {
			conn, err := clone(stored.Connections[0])
			require.NoError(t, err)
			g := conn.WriterGroups[0]
			writers := g.DataSetWriters
			conn.WriterGroups, g.DataSetWriters = nil, nil
			cid, err := p.AddConnection(conn)
			require.NoError(t, err)
			gid, err := p.AddWriterGroup(cid, g)
			require.NoError(t, err)
			for _, w := range writers {
				_, err := p.AddDataSetWriter(gid, w)
				require.NoError(t, err)
			}
		}, true},
		"one DataSetWriter less": {func(p *PubSub) {
			conn, err := clone(stored.Connections[0])
			require.NoError(t, err)
			conn.WriterGroups[0].DataSetWriters = conn.WriterGroups[0].DataSetWriters[:1]
			_, err = p.AddConnection(conn)
			require.NoError(t, err)
		}, false},
	} {
		ds, _ := e2eData(t)
		p, err := New(NewConfiguration(stored.PublishedDataSets), WithDataSource(ds))
		require.NoError(t, err)
		p.RestoreGroupVersions(stored)
		c.steps(p)
		require.NoError(t, p.Start(context.Background()))
		if c.same {
			require.Equal(t, v, vOf(t, p), name)
		} else {
			require.Greater(t, vOf(t, p), v, name)
		}
		require.NoError(t, p.Close())
	}

	// Of a group the runtime has.
	p, _ := vRuntime(t, vGroup(0, 1), true)
	p.RestoreGroupVersions(stored)
	_, err := p.AddDataSetWriter(wgID(t, p), vWriter(2))
	require.NoError(t, err)
	require.Equal(t, v, vOf(t, p))
	// Without a version, or with the default settings of a DataSetWriter.
	cfg, err := clone(stored)
	require.NoError(t, err)
	cfg.Connections[0].WriterGroups[0].MessageSettings.Value.(*ua.UADPWriterGroupMessageDataType).GroupVersion = 0
	cfg.Connections[0].WriterGroups[0].DataSetWriters[0].MessageSettings = nil
	p.RestoreGroupVersions(cfg)
}

// A store keeps a GroupVersion with the layout it is of where the stored
// configuration does not tell it (Part 14 §6.3.1.1.2, Part 4 §7.43).
func TestStoredGroupLayout(t *testing.T) {
	t.Parallel()
	p, _ := vRuntime(t, vGroup(10, 1, 2), true)
	v, layout, err := p.GroupLayout(wgID(t, p))
	require.NoError(t, err)
	require.Equal(t, uint32(10), v)
	require.Len(t, layout, 32)
	// That of a change in progress.
	c := p.BeginChange()
	wid := mustID(t, p, KindDataSetWriter, wgID(t, p), "w2")
	require.NoError(t, p.RemoveDataSetWriter(wid))
	v1, one, err := p.GroupLayout(wgID(t, p))
	require.NoError(t, err)
	require.NotEqual(t, layout, one)
	require.NotZero(t, v1)
	c.End(true)
	_, _, err = p.GroupLayout(99)
	require.ErrorIs(t, err, ua.StatusBadNotFound)
	json := brokerConnection("broker", memURL(t), "5", MappingJSON)
	cid, err := p.AddConnection(AttachWriterGroups(json, JSONWriterGroup("wg", 8, time.Second, "topic")))
	require.NoError(t, err)
	v, layout, err = p.GroupLayout(mustID(t, p, KindWriterGroup, cid, "wg"))
	require.NoError(t, err)
	require.Zero(t, v)
	require.Nil(t, layout)

	layout = []byte("layout")
	g := vGroup(10, 1)
	require.Nil(t, StoredGroupLayout(g))
	x := WithGroupLayout(g, layout)
	require.Equal(t, layout, StoredGroupLayout(x))
	require.Nil(t, g.GroupProperties)
	x = WithGroupLayout(x, one)
	require.Equal(t, one, StoredGroupLayout(x))
	require.Len(t, x.GroupProperties, 1)
	require.Equal(t, g, WithGroupLayout(x, nil))
	g.GroupProperties = []*ua.KeyValuePair{nil, {}, {Key: &ua.QualifiedName{Name: "Other"}, Value: ua.MustVariant(true)}}
	require.Equal(t, g, WithGroupLayout(WithGroupLayout(g, layout), nil))
	// One that is empty or cannot be read is of no group.
	require.Equal(t, []byte{}, StoredGroupLayout(WithGroupLayout(g, []byte{})))
	key := groupLayoutKey
	for _, v := range []*ua.Variant{nil, ua.MustVariant("x"), {}} {
		g.GroupProperties = []*ua.KeyValuePair{{Key: &key, Value: v}}
		require.Equal(t, []byte{}, StoredGroupLayout(g))
	}
}

// A restored GroupVersion is that of the layout it was stored with.
func TestRestoreGroupVersionsLayout(t *testing.T) {
	t.Parallel()
	old, _ := vRuntime(t, vGroup(0, 1, 2), true)
	_, both, err := old.GroupLayout(wgID(t, old))
	require.NoError(t, err)
	// The store has the group without the second DataSetWriter.
	restore := func(p *PubSub, v uint32, layout []byte) {
		cfg, err := clone(p.Configuration())
		require.NoError(t, err)
		g := vGroup(v, 1)
		cfg.Connections[0].WriterGroups[0] = WithGroupLayout(g, layout)
		p.RestoreGroupVersions(cfg)
	}
	second := func(p *PubSub) {
		_, err := p.AddDataSetWriter(wgID(t, p), vWriter(2))
		require.NoError(t, err)
	}
	for name, c := range map[string]struct {
		layout []byte
		second bool
		same   bool
	}{
		"the stored layout":    {both, true, true},
		"another layout":       {both, false, false},
		"an unknown layout":    {[]byte{}, true, false},
		"that of the store":    {nil, false, true},
		"more than the store":  {nil, true, false},
		"a layout of no group": {[]byte("short"), false, false},
	} {
		// A group the runtime does not have yet.
		p, _ := vRuntime(t, vGroup(0, 1), true)
		conn := p.Configuration().Connections[0]
		require.NoError(t, p.RemoveConnection(mustID(t, p, KindConnection, Root, "pub")))
		stored := *conn
		stored.WriterGroups = []*ua.WriterGroupDataType{WithGroupLayout(vGroup(LastGroupVersion-9, 1), c.layout)}
		p.RestoreGroupVersions(NewConfiguration(p.Configuration().PublishedDataSets, &stored))
		conn.WriterGroups[0] = vGroup(0, 1)
		_, err = p.AddConnection(conn)
		require.NoError(t, err)
		if c.second {
			second(p)
		}
		require.NoError(t, p.Start(context.Background()))
		if c.same {
			require.Equal(t, uint32(LastGroupVersion-9), vOf(t, p), name)
		} else {
			require.Equal(t, uint32(LastGroupVersion-8), vOf(t, p), name)
		}
		require.NoError(t, p.Close())
	}

	// A group the runtime has, whose version the store knows as used.
	p, _ := vRuntime(t, vGroup(10, 1), true)
	restore(p, 10, both)
	second(p)
	require.Equal(t, uint32(10), vOf(t, p), "the version of the stored layout")
	// A lower version has been replaced since, and is not used again.
	p, _ = vRuntime(t, vGroup(10, 1), false)
	require.Equal(t, uint32(10), vOf(t, p))
	restore(p, 9, both)
	require.Equal(t, uint32(10), vOf(t, p))
	second(p)
	require.Greater(t, vOf(t, p), uint32(10))
}

// Concurrent changes, of which each is one version of its own.
func TestGroupVersionConcurrent(t *testing.T) {
	t.Parallel()
	p, url := vRuntime(t, vGroup(10, 1), false)
	var wg sync.WaitGroup
	for id := uint16(2); id < 6; id++ {
		wg.Go(func() {
			for range 5 {
				c := p.BeginChange()
				wid, err := p.AddDataSetWriter(wgID(t, p), vWriter(id))
				if err == nil {
					c.End(id%2 == 0)
					_, _ = p.GroupVersion(wgID(t, p))
					_ = p.RemoveDataSetWriter(wid)
				}
				c.End(true)
			}
		})
	}
	wg.Wait()
	p.BeginChange().End(true)
	require.GreaterOrEqual(t, vOf(t, p), uint32(10))
	sent := len(bus.sentTo(url))
	require.Eventually(t, func() bool { return len(bus.sentTo(url)) > sent+2 }, 5*time.Second, time.Millisecond)
	// No version has two layouts.
	layouts := map[uint32]string{}
	for _, s := range bus.sentTo(url) {
		nm, err := uadp.Decode(s.Payload, nil)
		require.NoError(t, err)
		if nm.Discovery != nil {
			continue
		}
		var ids []uint16
		for _, m := range nm.Messages {
			ids = append(ids, m.DataSetWriterID)
		}
		l := fmt.Sprint(ids)
		if old, ok := layouts[nm.GroupHeader.GroupVersion]; ok {
			require.Equal(t, old, l, "GroupVersion %d", nm.GroupHeader.GroupVersion)
		}
		layouts[nm.GroupHeader.GroupVersion] = l
	}
}

// TestChangeHoldsReaders: what a change adds delivers nothing and executes nothing
// before it ends: a change that is refused and undone had no effect on the targets.
func TestChangeHoldsReaders(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	rec := &recorder{}
	p := startReal(t, NewConfiguration(nil, AttachReaderGroups(memConnection("sub", url, nil), ReaderGroup("rg", DataSetReader("old", uint16(1), 1, 1, nil)))),
		WithDataSetHandler(rec.handler))
	startReal(t, NewConfiguration([]*ua.PublishedDataSetDataType{PublishedDataItems("ds", PublishedField{Field: Field{Name: "v", Type: ua.TypeIDInt32}, NodeID: ua.NewStringNodeID(1, "v"), Substitute: int32(1)})},
		AttachWriterGroups(memConnection("pub", url, uint16(1)), WriterGroup("wg", 1, 10*time.Millisecond, DataSetWriter("w", 1, "ds")))))
	// The old reader takes n more DataSets, whose messages the others had too.
	got := func(reader string) int {
		n := 0
		for _, d := range rec.dataSets() {
			if d.ReaderName == reader {
				n++
			}
		}
		return n
	}
	more := func() {
		t.Helper()
		was := got("old")
		require.Eventually(t, func() bool { return got("old") >= was+3 }, 10*time.Second, time.Millisecond)
	}
	state := func(id ComponentID) ua.PubSubState {
		s, err := p.State(id)
		require.NoError(t, err)
		return s
	}
	more()
	conn := mustID(t, p, KindConnection, Root, "sub")

	c := p.BeginChange()
	require.False(t, c.Holds())
	refused, err := p.AddReaderGroup(conn, ReaderGroup("refused", DataSetReader("refused", uint16(1), 1, 1, nil)))
	require.NoError(t, err)
	require.True(t, c.Holds())
	more()
	require.Equal(t, ua.PubSubStatePreOperational, state(mustID(t, p, KindDataSetReader, refused, "refused")))
	require.NoError(t, p.RemoveReaderGroup(refused))
	require.False(t, c.Holds())
	c.End(true)
	more()
	require.Zero(t, got("refused"))

	// One that did not publish, until a later one does.
	c = p.BeginChange()
	group := mustID(t, p, KindReaderGroup, conn, "rg")
	added, err := p.AddDataSetReader(group, DataSetReader("new", uint16(1), 1, 1, nil))
	require.NoError(t, err)
	off := DataSetReader("off", uint16(1), 1, 1, nil)
	off.Enabled = false
	disabled, err := p.AddDataSetReader(group, off)
	require.NoError(t, err)
	c.End(false)
	require.True(t, c.Holds())
	require.NoError(t, p.Enable(disabled))
	more()
	require.Equal(t, ua.PubSubStatePreOperational, state(added))
	require.Equal(t, ua.PubSubStatePreOperational, state(disabled))
	require.Zero(t, got("new")+got("off"))
	p.BeginChange().End(true)
	require.Eventually(t, func() bool { return got("new") > 0 && got("off") > 0 }, 10*time.Second, time.Millisecond)

	// Without a change there is nothing to wait for.
	_, err = p.AddDataSetReader(group, DataSetReader("late", uint16(1), 1, 1, nil))
	require.NoError(t, err)
	require.Eventually(t, func() bool { return got("late") > 0 }, 10*time.Second, time.Millisecond)
}

// TestChangeHoldsActions: a Responder that a change adds executes no requests
// before it ends.
func TestChangeHoldsActions(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	var executed atomic.Int32
	p := startReal(t, NewConfiguration([]*ua.PublishedDataSetDataType{actionPDS()}, memConnection("Responder", url, uint16(1))),
		WithActionHandler("Calc", 1, func(ctx context.Context, in []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
			executed.Add(1)
			return addHandler(ctx, in)
		}))
	requestor := startReal(t, requestorConfig(url))
	waitRunning(t, requestor, "Requestor")
	call := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err := requestor.CallAction(ctx, calcTarget(), int32s(1, 2))
		return err
	}
	conn := mustID(t, p, KindConnection, Root, "Responder")
	c := p.BeginChange()
	g, err := p.AddWriterGroup(conn, WriterGroup("Actions", 10, 50*time.Millisecond, DataSetWriter("CalcWriter", 100, "Calc")))
	require.NoError(t, err)
	waitState(t, p, g, ua.PubSubStateOperational)
	rejected := func() uint64 { return actCounters(p, conn).ActionRequestsRejected }
	done := make(chan error, 1)
	go func() { done <- call() }()
	require.Eventually(t, func() bool { return rejected() > 0 }, 10*time.Second, time.Millisecond)
	require.Zero(t, executed.Load())
	c.End(true)
	if err := <-done; err != nil { // it may have been repeated after the end
		t.Log(err)
	}
	require.NoError(t, call())
	require.NotZero(t, executed.Load())
}
