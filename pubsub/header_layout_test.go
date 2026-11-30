// SPDX-License-Identifier: MIT

package pubsub

import (
	"testing"
	"time"

	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

const layoutURI = "http://opcfoundation.org/UA/PubSub-Layouts/"

// layoutGroup is a WriterGroup with the parameters of a layout of Annex A.
func layoutGroup(layout string) *ua.WriterGroupDataType {
	w := DataSetWriter("w", 1, "pds")
	switch layout {
	case "UADP-Periodic-Fixed", "urn:custom":
		wg := fixedGroup(time.Second, 1)
		if layout == "urn:custom" {
			wg.HeaderLayoutURI = layout
		}
		return wg
	case "UADP-Dynamic":
		wg := WriterGroup("wg", 1, time.Second, w)
		uadpGroup(wg).NetworkMessageContentMask = 0x41
		w.MessageSettings = ua.NewExtensionObject(&ua.UADPDataSetWriterMessageDataType{DataSetMessageContentMask: 0x35})
		wg.HeaderLayoutURI = layoutURI + layout
		return wg
	}
	masks := map[string][2]uint32{"JSON-Minimal": {0x4, 0x800}, "JSON-DataSetMessage": {0x6, 0xd1d}, "JSON-NetworkMessage": {0xb, 0xc1d}}[layout]
	wg := JSONWriterGroup("wg", 1, time.Second, "q", w)
	wg.MessageSettings = ua.NewExtensionObject(&ua.JSONWriterGroupMessageDataType{NetworkMessageContentMask: ua.JSONNetworkMessageContentMask(masks[0])})
	w.MessageSettings = ua.NewExtensionObject(&ua.JSONDataSetWriterMessageDataType{DataSetMessageContentMask: ua.JSONDataSetMessageContentMask(masks[1])})
	if layout == "JSON-Minimal" {
		w.DataSetFieldContentMask = ua.DataSetFieldContentMaskRawData
	}
	wg.HeaderLayoutURI = layoutURI + layout
	return wg
}

// firstOf returns the first component of a kind.
func firstOf(t *testing.T, p *PubSub, kind ComponentKind) ComponentID {
	t.Helper()
	for _, c := range p.Components() {
		if c.Kind == kind {
			return c.ID
		}
	}
	t.Fatalf("no %v", kind)
	return 0
}

func jsonGroupMask(wg *ua.WriterGroupDataType) *ua.JSONNetworkMessageContentMask {
	return &wg.MessageSettings.Value.(*ua.JSONWriterGroupMessageDataType).NetworkMessageContentMask
}

func jsonWriterMask(w *ua.DataSetWriterDataType) *ua.JSONDataSetMessageContentMask {
	return &w.MessageSettings.Value.(*ua.JSONDataSetWriterMessageDataType).DataSetMessageContentMask
}

// TestHeaderLayoutWriters: "If a layout is selected, all affected parameters
// shall be set to the values defined for the layout" (Part 14 §6.2.6.6).
func TestHeaderLayoutWriters(t *testing.T) {
	t.Parallel()
	type group = *ua.WriterGroupDataType
	for _, tc := range []struct {
		name, layout string
		pub          any
		set          func(wg group)
		err          string
	}{
		{"fixed", "UADP-Periodic-Fixed", uint16(1), nil, ""},
		{"fixed, UInt64", "UADP-Periodic-Fixed", uint64(1), nil, ""},
		{"fixed, AscendingWriterId", "UADP-Periodic-Fixed", uint16(1), func(wg group) { uadpGroup(wg).DataSetOrdering = ua.DataSetOrderingTypeAscendingWriterID }, ""},
		{"fixed, PublisherId", "UADP-Periodic-Fixed", uint32(1), nil, "PublisherId"},
		{"fixed, DataSetOrdering", "UADP-Periodic-Fixed", uint16(1), func(wg group) { uadpGroup(wg).DataSetOrdering = ua.DataSetOrderingTypeUndefined }, "DataSetOrdering"},
		{"fixed, NetworkMessageContentMask", "UADP-Periodic-Fixed", uint16(1), func(wg group) { uadpGroup(wg).NetworkMessageContentMask = 0x7f }, "NetworkMessageContentMask"},
		{"fixed, no MessageSettings", "UADP-Periodic-Fixed", uint16(1), func(wg group) { wg.MessageSettings = nil }, "NetworkMessageContentMask"},
		{"fixed, DataSetMessageContentMask", "UADP-Periodic-Fixed", uint16(1), func(wg group) { wg.DataSetWriters[0].MessageSettings = nil }, "DataSetMessageContentMask"},
		{"fixed, DataSetFieldContentMask", "UADP-Periodic-Fixed", uint16(1), func(wg group) { wg.DataSetWriters[0].DataSetFieldContentMask = 0 }, "DataSetFieldContentMask"},
		{"fixed, KeyFrameCount", "UADP-Periodic-Fixed", uint16(1), func(wg group) { wg.DataSetWriters[0].KeyFrameCount = 2 }, "KeyFrameCount"},
		{"dynamic", "UADP-Dynamic", uint64(1), func(wg group) {
			wg.DataSetWriters[0].KeyFrameCount = 5
			wg.DataSetWriters[0].DataSetFieldContentMask = ua.DataSetFieldContentMaskStatusCode
		}, ""},
		{"dynamic, PublisherId", "UADP-Dynamic", uint16(1), nil, "PublisherId"},
		{"dynamic, NetworkMessageContentMask", "UADP-Dynamic", uint64(1), func(wg group) { uadpGroup(wg).NetworkMessageContentMask = 0x40 }, "NetworkMessageContentMask"},
		{"minimal", "JSON-Minimal", "p", nil, ""},
		{"minimal, no MessageSettings", "JSON-Minimal", "p", func(wg group) {
			wg.MessageSettings = nil
			wg.DataSetWriters = nil
		}, "NetworkMessageContentMask"},
		{"minimal, writer without MessageSettings", "JSON-Minimal", "p", func(wg group) { wg.DataSetWriters[0].MessageSettings = nil }, "DataSetMessageContentMask"},
		{"single", "JSON-DataSetMessage", "p", func(wg group) { *jsonWriterMask(wg.DataSetWriters[0]) |= 0x260 }, ""},
		{"single, PublisherId", "JSON-DataSetMessage", "p", func(wg group) { *jsonWriterMask(wg.DataSetWriters[0]) &^= 0x100 }, "DataSetMessageContentMask"},
		{"single, key frames", "JSON-DataSetMessage", "p", func(wg group) { wg.DataSetWriters[0].KeyFrameCount = 3 }, "needs the MessageType"},
		{"single, key frames and MessageType", "JSON-DataSetMessage", "p", func(wg group) {
			wg.DataSetWriters[0].KeyFrameCount = 3
			*jsonWriterMask(wg.DataSetWriters[0]) |= ua.JSONDataSetMessageContentMaskMessageType
		}, ""},
		{"multiple", "JSON-NetworkMessage", "p", func(wg group) { *jsonGroupMask(wg) |= 0x70 }, ""},
		{"multiple, SingleDataSetMessage", "JSON-NetworkMessage", "p", func(wg group) { *jsonGroupMask(wg) |= 0x4 }, "NetworkMessageContentMask"},
		{"single, events", "JSON-DataSetMessage", "p", func(wg group) {
			wg.DataSetWriters[0].DataSetName = "events"
			wg.DataSetWriters[0].DataSetFieldContentMask = ua.DataSetFieldContentMaskRawData
		}, ""},
		{"single, events, DataSetFieldContentMask", "JSON-DataSetMessage", "p", func(wg group) {
			wg.DataSetWriters[0].DataSetName = "events"
			wg.DataSetWriters[0].DataSetFieldContentMask = ua.DataSetFieldContentMaskStatusCode
		}, "DataSetFieldContentMask"},
		{"multiple, DataSetFieldContentMask", "JSON-NetworkMessage", "p", func(wg group) { wg.DataSetWriters[0].DataSetFieldContentMask = ua.DataSetFieldContentMaskStatusCode }, ""},
		{"multiple, events, DataSetFieldContentMask", "JSON-NetworkMessage", "p", func(wg group) {
			wg.DataSetWriters[0].DataSetName = "events"
			wg.DataSetWriters[0].DataSetFieldContentMask = ua.DataSetFieldContentMaskStatusCode | ua.DataSetFieldContentMaskRawData
		}, "DataSetFieldContentMask"},
		{"other mapping", "JSON-Minimal", "p", func(wg group) { wg.HeaderLayoutURI = layoutURI + "UADP-Dynamic" }, "message mapping"},
		{"custom", "urn:custom", uint32(1), func(wg group) { uadpGroup(wg).NetworkMessageContentMask = 0x7f }, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			wg := layoutGroup(tc.layout)
			if tc.set != nil {
				tc.set(wg)
			}
			c := memConnection("c", "opc.udp://239.255.41.3:4840", tc.pub)
			if groupEncoding("", wg.MessageSettings) == encJSON || tc.pub == "p" {
				c = MQTTConnection("c", "mqtt://localhost:1883", tc.pub, MappingJSON)
			}
			pds := []*ua.PublishedDataSetDataType{testPDS("pds"), severityEvents("events")}
			check := func(err error) {
				if tc.err == "" {
					require.NoError(t, err)
				} else {
					require.ErrorContains(t, err, tc.err)
				}
			}
			check(Validate(NewConfiguration(pds, AttachWriterGroups(c, wg))))
			c.WriterGroups = nil
			p, err := New(NewConfiguration(pds, c))
			require.NoError(t, err)
			_, err = p.AddWriterGroup(firstOf(t, p, KindConnection), wg)
			check(err)
		})
	}
}

// TestHeaderLayoutAddWriter: a writer that is added later is checked too; the
// layouts are not for Actions.
func TestHeaderLayoutAddWriter(t *testing.T) {
	t.Parallel()
	wg := fixedGroup(time.Second, 1)
	p, err := New(NewConfiguration([]*ua.PublishedDataSetDataType{testPDS("pds"), actionPDS()}, AttachWriterGroups(memConnection("c", memURL(t), uint16(1)), wg)))
	require.NoError(t, err)
	id := firstOf(t, p, KindWriterGroup)
	_, err = p.AddDataSetWriter(id, DataSetWriter("w2", 2, "pds"))
	require.ErrorContains(t, err, "DataSetMessageContentMask")
	_, err = p.AddDataSetWriter(id, DataSetWriter("w3", 3, "Calc"))
	require.NoError(t, err)

	actions := WriterGroup("actions", 2, time.Second, DataSetWriter("w", 1, "Calc"))
	actions.HeaderLayoutURI = layoutURI + "UADP-Dynamic"
	require.NoError(t, Validate(NewConfiguration([]*ua.PublishedDataSetDataType{actionPDS()}, AttachWriterGroups(memConnection("c", memURL(t), uint16(1)), actions))))
}

// TestHeaderLayoutReaders: Part 14 §6.2.9.8; what is not configured is not
// checked.
func TestHeaderLayoutReaders(t *testing.T) {
	t.Parallel()
	md := DataSetMetaDataOf(testPDS("pds"))
	type reader = *ua.DataSetReaderDataType
	uadpReader := func(r reader) *ua.UADPDataSetReaderMessageDataType {
		ms := &ua.UADPDataSetReaderMessageDataType{}
		r.MessageSettings = ua.NewExtensionObject(ms)
		return ms
	}
	for _, tc := range []struct {
		name, layout string
		pub          any
		set          func(r reader)
		err          string
	}{
		{"nothing set", "UADP-Periodic-Fixed", nil, func(r reader) { r.MessageSettings = nil }, ""},
		{"all set", "UADP-Periodic-Fixed", uint16(1), func(r reader) {
			ms := uadpReader(r)
			ms.NetworkMessageContentMask, ms.DataSetMessageContentMask = 0x3f, 0x24
			r.DataSetFieldContentMask, r.KeyFrameCount = 0x20, 1
		}, ""},
		{"PublisherId", "UADP-Periodic-Fixed", "p", nil, "PublisherId"},
		{"NetworkMessageContentMask", "UADP-Periodic-Fixed", uint16(1), func(r reader) { uadpReader(r).NetworkMessageContentMask = 1 }, "NetworkMessageContentMask"},
		{"DataSetMessageContentMask", "UADP-Periodic-Fixed", uint16(1), func(r reader) { uadpReader(r).DataSetMessageContentMask = 1 }, "DataSetMessageContentMask"},
		{"DataSetFieldContentMask", "UADP-Periodic-Fixed", uint16(1), func(r reader) { r.DataSetFieldContentMask = 1 }, "DataSetFieldContentMask"},
		{"KeyFrameCount", "UADP-Periodic-Fixed", uint16(1), func(r reader) { r.KeyFrameCount = 2 }, "KeyFrameCount"},
		{"other mapping", "JSON-Minimal", uint16(1), nil, "message mapping"},
		{"JSON", "JSON-Minimal", "p", func(r reader) {
			r.MessageSettings = ua.NewExtensionObject(&ua.JSONDataSetReaderMessageDataType{NetworkMessageContentMask: 0x4, DataSetMessageContentMask: 0x800})
		}, ""},
		{"JSON NetworkMessageContentMask", "JSON-Minimal", "p", func(r reader) {
			r.MessageSettings = ua.NewExtensionObject(&ua.JSONDataSetReaderMessageDataType{NetworkMessageContentMask: 0x5})
		}, "NetworkMessageContentMask"},
		{"custom", "custom", "p", nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := DataSetReader("r", tc.pub, 1, 1, md)
			r.HeaderLayoutURI = layoutURI + tc.layout
			if tc.set != nil {
				tc.set(r)
			}
			c := memConnection("c", memURL(t), nil)
			if _, ok := eoValue(r.MessageSettings).(*ua.JSONDataSetReaderMessageDataType); ok {
				c = brokerConnection("c", memURL(t), nil, MappingJSON)
				SetReaderQueue(r, "q", "")
			}
			err := Validate(NewConfiguration(nil, AttachReaderGroups(c, ReaderGroup("rg", r))))
			if tc.err == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tc.err)
			}
		})
	}
}

// TestDataSetClassFilter: a reader with a DataSetClassId takes the messages of
// that class only; "If the value is null, the DataSetClassId filter is not
// applied" (Part 14 §6.3.1.4.4).
func TestDataSetClassFilter(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	class := func(n uint32) *ua.GUID { return &ua.GUID{Data1: n, Data4: make([]byte, 8)} }
	ds := NewMemoryDataSource()
	require.NoError(t, ds.Set(nodeA, int32(7)))
	group := func(name string, id uint16, c *ua.GUID, mask ua.UADPNetworkMessageContentMask) (*ua.PublishedDataSetDataType, *ua.WriterGroupDataType) {
		pds := PublishedDataItems(name, Var("a", nodeA, ua.TypeIDInt32))
		pds.DataSetMetaData.DataSetClassID = c
		wg := WriterGroup(name, id, 10*time.Millisecond, DataSetWriter(name, id, name))
		uadpGroup(wg).NetworkMessageContentMask |= mask
		return pds, wg
	}
	p1, g1 := group("one", 1, class(1), ua.UADPNetworkMessageContentMaskDataSetClassID)
	p2, g2 := group("two", 2, class(2), ua.UADPNetworkMessageContentMaskDataSetClassID)
	p3, g3 := group("unsaid", 3, class(1), 0)
	newRuntime(t, NewConfiguration([]*ua.PublishedDataSetDataType{p1, p2, p3}, AttachWriterGroups(memConnection("pub", url, uint16(1)), g1, g2, g3)), WithDataSource(ds))
	reader := func(name string, c *ua.GUID) *ua.DataSetReaderDataType {
		r := DataSetReader(name, uint16(1), 0, 0, DataSetMetaDataOf(p1))
		r.MessageSettings = ua.NewExtensionObject(&ua.UADPDataSetReaderMessageDataType{DataSetClassID: c})
		return r
	}
	rec := &recorder{}
	newRuntime(t, NewConfiguration(nil, AttachReaderGroups(memConnection("sub", url, nil), ReaderGroup("rg", reader("all", nil), reader("null", &ua.GUID{}), reader("class", class(1))))),
		WithDataSetHandler(rec.handler), WithDiscovery(DiscoveryOptions{Disabled: true}))
	got := map[string]map[uint16]bool{"all": {}, "null": {}, "class": {}}
	require.Eventually(t, func() bool {
		for _, d := range rec.dataSets() {
			got[d.ReaderName][d.WriterGroupID] = true
		}
		return len(got["all"]) == 3 && len(got["null"]) == 3 && len(got["class"]) > 0
	}, 10*time.Second, time.Millisecond)
	require.Equal(t, map[uint16]bool{1: true}, got["class"])
}
