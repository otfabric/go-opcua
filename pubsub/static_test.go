// SPDX-License-Identifier: MIT

package pubsub

import (
	"fmt"
	"math"
	"slices"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/pubsub/jsonmsg"
	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/pubsub/uadp"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// The distribution of DataSetMessages over UADP NetworkMessages (Part 14
// §6.3.1.1.3, §6.3.1.3, §7.2.4.5.3), with the codec of the UADP mapping.

// byteData returns a PublishedDataSet of one ByteString of n bytes.
func byteData(t *testing.T, ds *MemoryDataSource, name string, n int) *ua.PublishedDataSetDataType {
	t.Helper()
	id := ua.NewStringNodeID(1, name)
	require.NoError(t, ds.Set(id, make([]byte, n)))
	v := Var("v", id, ua.TypeIDByteString)
	v.MaxStringLength = uint32(n)
	return PublishedDataItems(name, v)
}

// decoded returns the NetworkMessages sent to url.
func decoded(t *testing.T, url string) []*message.NetworkMessage {
	t.Helper()
	var out []*message.NetworkMessage
	for _, s := range bus.sentTo(url) {
		nm, err := uadp.Decode(s.Payload, nil)
		require.NoError(t, err)
		out = append(out, nm)
	}
	return out
}

// writerIDs returns the DataSetWriterIds of NetworkMessages.
func writerIDs(nms []*message.NetworkMessage) [][]uint16 {
	var out [][]uint16
	for _, nm := range nms {
		var ids []uint16
		for _, m := range nm.Messages {
			ids = append(ids, m.DataSetWriterID)
		}
		out = append(out, ids)
	}
	return out
}

func uadpGroup(wg *ua.WriterGroupDataType) *ua.UADPWriterGroupMessageDataType {
	return wg.MessageSettings.Value.(*ua.UADPWriterGroupMessageDataType)
}

func waitSentTo(t *testing.T, url string, n int) {
	t.Helper()
	require.Eventually(t, func() bool { return len(bus.sentTo(url)) >= n }, 10*time.Second, time.Millisecond)
}

// waitErrors waits for encode errors and returns the last one.
func waitErrors(t *testing.T, p *PubSub) string {
	t.Helper()
	require.Eventually(t, func() bool { return counters(t, p).EncodeErrors > 0 && errString(p) != "" }, 10*time.Second, time.Millisecond)
	return errString(p)
}

// §6.3.1.1.3: with AscendingWriterId each NetworkMessage is filled up, as long
// as it does not exceed MaxNetworkMessageSize; signature included (§6.2.5.5).
func TestAscendingFillsUp(t *testing.T) {
	t.Parallel()
	for _, mode := range []ua.MessageSecurityMode{ua.MessageSecurityModeNone, ua.MessageSecurityModeSign, ua.MessageSecurityModeSignAndEncrypt} {
		t.Run(mode.String(), func(t *testing.T) {
			t.Parallel()
			url := memURL(t)
			ds := NewMemoryDataSource()
			var pds []*ua.PublishedDataSetDataType
			var ws []*ua.DataSetWriterDataType
			for i, n := range []int{100, 10, 10, 10, 300, 10, 200, 10, 10} {
				name := fmt.Sprintf("d%d", i+1)
				pds = append(pds, byteData(t, ds, name, n))
				// Declared in descending order.
				ws = append([]*ua.DataSetWriterDataType{DataSetWriter(name, uint16(i+1), name)}, ws...)
			}
			wg := WriterGroup("wg", 1, time.Hour, ws...)
			uadpGroup(wg).DataSetOrdering = ua.DataSetOrderingTypeAscendingWriterID
			wg.MaxNetworkMessageSize = 400
			if mode > ua.MessageSecurityModeNone {
				Secure(wg, mode, "sg")
			}
			ring := testRing(t)
			p := newRuntime(t, NewConfiguration(pds, AttachWriterGroups(memConnection("pub", url, uint16(1)), wg)),
				WithDataSource(ds), WithKeySource("sg", ring))
			total := func() (n uint64) { return counters(t, p).DataSetMessagesSent }
			require.Eventually(t, func() bool { return total() == 9 }, 10*time.Second, time.Millisecond)

			var ids []uint16
			var sizes, firsts, lens []int
			for i, s := range bus.sentTo(url) {
				require.LessOrEqual(t, len(s.Payload), 400)
				nm, err := uadp.Decode(s.Payload, &uadp.DecodeOptions{Security: func(*message.NetworkMessage) (ua.MessageSecurityMode, security.KeySource, error) {
					return mode, ring, nil
				}})
				require.NoError(t, err)
				require.Equal(t, uint16(i+1), nm.GroupHeader.NetworkMessageNumber)
				one := *nm
				one.Security = nil
				first, err := uadp.MessageSize(&one, nm.Messages[0], nil)
				require.NoError(t, err)
				firsts, sizes, lens = append(firsts, first), append(sizes, len(s.Payload)), append(lens, len(nm.Messages))
				for _, m := range nm.Messages {
					ids = append(ids, m.DataSetWriterID)
				}
			}
			require.Equal(t, []uint16{1, 2, 3, 4, 5, 6, 7, 8, 9}, ids)
			require.Greater(t, len(sizes), 2)
			for i := 1; i < len(sizes); i++ {
				// The first DataSetMessage did not fit into the
				// NetworkMessage before: its DataSetWriterId and
				// Size, and the first Size if there was none.
				more := 4
				if lens[i-1] == 1 {
					more = 6
				}
				require.Greater(t, sizes[i-1]+firsts[i]+more, 400, "NetworkMessage %d", i)
			}
		})
	}
}

// §7.2.4.5.2 and §7.2.4.5.3: what one NetworkMessage cannot hold goes into
// separate ones, whatever the DataSetOrdering; nothing is lost.
func TestSeparateNetworkMessages(t *testing.T) {
	t.Parallel()
	for _, ordering := range []ua.DataSetOrderingType{ua.DataSetOrderingTypeUndefined, ua.DataSetOrderingTypeAscendingWriterID} {
		t.Run(ordering.String(), func(t *testing.T) {
			t.Parallel()
			t.Run("256 DataSetMessages", func(t *testing.T) {
				t.Parallel()
				url := memURL(t)
				ds := NewMemoryDataSource()
				pds := byteData(t, ds, "d", 1)
				var ws []*ua.DataSetWriterDataType
				for i := range 300 {
					ws = append(ws, DataSetWriter(fmt.Sprintf("w%d", i+1), uint16(i+1), "d"))
				}
				wg := WriterGroup("wg", 1, time.Hour, ws...)
				uadpGroup(wg).DataSetOrdering = ordering
				p := newRuntime(t, NewConfiguration([]*ua.PublishedDataSetDataType{pds}, AttachWriterGroups(memConnection("pub", url, uint16(1)), wg)), WithDataSource(ds))
				require.Eventually(t, func() bool { return counters(t, p).DataSetMessagesSent == 300 }, 10*time.Second, time.Millisecond)
				got := writerIDs(decoded(t, url))
				require.Len(t, got, 2)
				require.Len(t, got[0], 255)
				require.Len(t, got[1], 45)
				for i, id := range append(got[0], got[1]...) {
					require.Equal(t, uint16(i+1), id)
				}
				require.Zero(t, counters(t, p).EncodeErrors)
			})
			t.Run("65536 bytes", func(t *testing.T) {
				t.Parallel()
				url := memURL(t)
				ds := NewMemoryDataSource()
				var pds []*ua.PublishedDataSetDataType
				var ws []*ua.DataSetWriterDataType
				for i, n := range []int{30000, 30000, 30000, 70000, 10, 10} {
					name := fmt.Sprintf("d%d", i+1)
					pds = append(pds, byteData(t, ds, name, n))
					ws = append(ws, DataSetWriter(name, uint16(i+1), name))
				}
				wg := WriterGroup("wg", 1, time.Hour, ws...)
				uadpGroup(wg).DataSetOrdering = ordering
				p := newRuntime(t, NewConfiguration(pds, AttachWriterGroups(memConnection("pub", url, uint16(1)), wg)), WithDataSource(ds))
				require.Eventually(t, func() bool { return counters(t, p).DataSetMessagesSent == 6 }, 10*time.Second, time.Millisecond)
				require.Equal(t, [][]uint16{{1, 2}, {3}, {4}, {5, 6}}, writerIDs(decoded(t, url)))
				require.Zero(t, counters(t, p).EncodeErrors)
			})
		})
	}

	// The limit to the byte: the Sizes count to the payload.
	t.Run("65535 bytes", func(t *testing.T) {
		t.Parallel()
		for over, want := range [][][]uint16{{{1, 2}}, {{1}, {2}}} {
			url := memURL(t) + fmt.Sprint(over)
			ds := NewMemoryDataSource()
			// A DataSetMessage is its header, the field count, the
			// Variant type, the length and the bytes.
			const head = 1 + 2 + 1 + 4
			pds := []*ua.PublishedDataSetDataType{byteData(t, ds, "a", 100), byteData(t, ds, "b", math.MaxUint16-2*2-2*head-100+over)}
			wg := WriterGroup("wg", 1, time.Hour, DataSetWriter("a", 1, "a"), DataSetWriter("b", 2, "b"))
			for _, w := range wg.DataSetWriters {
				w.MessageSettings = ua.NewExtensionObject(&ua.UADPDataSetWriterMessageDataType{})
			}
			newRuntime(t, NewConfiguration(pds, AttachWriterGroups(memConnection("pub", url, uint16(1)), wg)), WithDataSource(ds))
			waitSentTo(t, url, len(want))
			require.Equal(t, want, writerIDs(decoded(t, url)))
		}
	})
}

// Table 97 and Table 154: the DataSetMessages of a NetworkMessage share the
// DataSetClassId of its header, and one with PromotedFields has one.
func TestSeparateHeaders(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		mask  ua.UADPNetworkMessageContentMask
		class []byte
		want  [][]uint16
	}{
		"DataSetClassId": {ua.UADPNetworkMessageContentMaskDataSetClassID, []byte{1, 1, 2, 0, 0}, [][]uint16{{1, 2}, {3}, {4, 5}}},
		"not sent":       {0, []byte{1, 1, 2, 0, 0}, [][]uint16{{1, 2, 3, 4, 5}}},
		"PromotedFields": {ua.UADPNetworkMessageContentMaskPromotedFields, []byte{0, 0, 0}, [][]uint16{{1}, {2}, {3}}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			url := memURL(t)
			ds := NewMemoryDataSource()
			var pds []*ua.PublishedDataSetDataType
			var ws []*ua.DataSetWriterDataType
			for i, c := range tc.class {
				n := fmt.Sprintf("d%d", i+1)
				d := byteData(t, ds, n, 1)
				if c != 0 {
					d.DataSetMetaData.DataSetClassID = &ua.GUID{Data1: uint32(c), Data4: make([]byte, 8)}
				}
				pds = append(pds, d)
				ws = append(ws, DataSetWriter(n, uint16(i+1), n))
			}
			wg := WriterGroup("wg", 1, time.Hour, ws...)
			uadpGroup(wg).NetworkMessageContentMask |= tc.mask
			newRuntime(t, NewConfiguration(pds, AttachWriterGroups(memConnection("pub", url, uint16(1)), wg)), WithDataSource(ds))
			waitSentTo(t, url, len(tc.want))
			nms := decoded(t, url)
			require.Equal(t, tc.want, writerIDs(nms))
			if name == "DataSetClassId" {
				require.Equal(t, uint32(1), nms[0].DataSetClassID.Data1)
				require.Equal(t, uint32(2), nms[1].DataSetClassID.Data1)
				require.Zero(t, nms[2].DataSetClassID.Data1)
			}
		})
	}
}

// A DataSetMessage that cannot be encoded does not take the others with it,
// unless their positions follow from it: one of RawData is sent as not valid
// (Part 14 §7.2.4.5.11).
func TestUnencodableDataSetMessage(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		payloadHeader bool
		size          uint16
		want          []int
		failed        uint64
	}{
		"PayloadHeader":    {true, 0, []int{1, 2, 3}, 1},
		"positions":        {false, 0, nil, 3},
		"sized, no header": {false, 60, []int{1, 2, 3}, 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			url := memURL(t)
			ds := NewMemoryDataSource()
			pds := []*ua.PublishedDataSetDataType{byteData(t, ds, "a", 4), byteData(t, ds, "b", 4), byteData(t, ds, "c", 4)}
			// RawData of a value of another type.
			require.NoError(t, ds.Set(ua.NewStringNodeID(1, "b"), "text"))
			var ws []*ua.DataSetWriterDataType
			for i, n := range []string{"a", "b", "c"} {
				w := DataSetWriter(n, uint16(i+1), n)
				w.DataSetFieldContentMask = ua.DataSetFieldContentMaskRawData
				w.MessageSettings = ua.NewExtensionObject(&ua.UADPDataSetWriterMessageDataType{ConfiguredSize: tc.size})
				ws = append(ws, w)
			}
			wg := WriterGroup("wg", 1, time.Hour, ws...)
			uadpGroup(wg).DataSetOrdering = ua.DataSetOrderingTypeAscendingWriterID
			if !tc.payloadHeader {
				uadpGroup(wg).NetworkMessageContentMask &^= ua.UADPNetworkMessageContentMaskPayloadHeader
			}
			p := newRuntime(t, NewConfiguration(pds, AttachWriterGroups(memConnection("pub", url, uint16(1)), wg)), WithDataSource(ds))
			require.Contains(t, waitErrors(t, p), "RawData")
			g := mustID(t, p, KindWriterGroup, mustID(t, p, KindConnection, Root, "pub"), "wg")
			var failed uint64
			for _, n := range []string{"a", "b", "c"} {
				waitState(t, p, mustID(t, p, KindDataSetWriter, g, n), ua.PubSubStateOperational)
			}
			require.Eventually(t, func() bool {
				failed = 0
				for _, n := range []string{"a", "b", "c"} {
					failed += uint64(counterOf(t, p, mustID(t, p, KindDataSetWriter, g, n), CounterFailedDataSetMessages).Value)
				}
				return failed == tc.failed
			}, 5*time.Second, time.Millisecond)
			require.Eventually(t, func() bool { return counters(t, p).DataSetMessagesSent == 3-tc.failed }, 5*time.Second, time.Millisecond)
			if tc.want == nil {
				require.Empty(t, bus.sentTo(url))
				return
			}
			require.Len(t, bus.sentTo(url), 1)
			b := bus.sentTo(url)[0].Payload
			if tc.payloadHeader {
				nm, err := uadp.Decode(b, &uadp.DecodeOptions{MetaData: func(message.PublisherID, uint16, uint16) *ua.DataSetMetaDataType { return DataSetMetaDataOf(pds[0]) }})
				require.NoError(t, err)
				require.Equal(t, [][]uint16{{1, 2, 3}}, writerIDs([]*message.NetworkMessage{nm}))
				require.True(t, nm.Messages[0].Valid)
				require.False(t, nm.Messages[1].Valid)
				require.True(t, nm.Messages[2].Valid)
				return
			}
			md := DataSetMetaDataOf(pds[0])
			end := uint16(len(b))
			nm, err := uadp.Decode(b, &uadp.DecodeOptions{Layout: func(*message.NetworkMessage) []uadp.MessagePosition {
				return []uadp.MessagePosition{{DataSetOffset: end - 180, MetaData: md}, {DataSetOffset: end - 120, MetaData: md}, {DataSetOffset: end - 60, MetaData: md}}
			}})
			require.NoError(t, err)
			require.True(t, nm.Messages[0].Valid)
			require.False(t, nm.Messages[1].Valid)
			require.True(t, nm.Messages[2].Valid)
		})
	}
}

// With a PayloadHeader a DataSetMessage of Variants that cannot be encoded is
// left out, and the others are sent.
func TestUnencodableVariant(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	ds := NewMemoryDataSource()
	pds := []*ua.PublishedDataSetDataType{byteData(t, ds, "a", 4), byteData(t, ds, "b", 4), byteData(t, ds, "c", 4)}
	deep := ua.MustVariant(int32(1))
	for range 1000 {
		deep = ua.MustVariant([]*ua.Variant{deep})
	}
	id := ua.NewStringNodeID(1, "b")
	require.NoError(t, ds.Set(id, deep.Value()))
	pds[1] = PublishedDataItems("b", Var("v", id, ua.TypeIDVariant))
	var ws []*ua.DataSetWriterDataType
	for i, n := range []string{"a", "b", "c"} {
		ws = append(ws, DataSetWriter(n, uint16(i+1), n))
	}
	wg := WriterGroup("wg", 1, time.Hour, ws...)
	uadpGroup(wg).DataSetOrdering = ua.DataSetOrderingTypeAscendingWriterID
	p := newRuntime(t, NewConfiguration(pds, AttachWriterGroups(memConnection("pub", url, uint16(1)), wg)), WithDataSource(ds))
	require.Contains(t, waitErrors(t, p), "nesting exceeds")
	require.Eventually(t, func() bool { return len(bus.sentTo(url)) == 1 }, 5*time.Second, time.Millisecond)
	require.Equal(t, [][]uint16{{1, 3}}, writerIDs(decoded(t, url)))
}

// Keys without a security policy have no size of a signature.
func TestPackWithoutPolicy(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	ds := NewMemoryDataSource()
	pds := byteData(t, ds, "d", 4)
	wg := Secure(WriterGroup("wg", 1, time.Hour, DataSetWriter("w1", 1, "d"), DataSetWriter("w2", 2, "d")), ua.MessageSecurityModeSign, "sg")
	p := newRuntime(t, NewConfiguration([]*ua.PublishedDataSetDataType{pds}, AttachWriterGroups(memConnection("pub", url, uint16(1)), wg)),
		WithDataSource(ds), WithKeySource("sg", newFakeKeys(3)))
	require.Contains(t, waitErrors(t, p), "without keys")
	require.Empty(t, bus.sentTo(url))
}

// A JSON NetworkMessage that is too large is halved, down to one
// DataSetMessage.
func TestJSONHalved(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	ds := NewMemoryDataSource()
	var pds []*ua.PublishedDataSetDataType
	var ws []*ua.DataSetWriterDataType
	for i, n := range []int{100, 100, 100, 1000} {
		name := fmt.Sprintf("d%d", i+1)
		pds = append(pds, byteData(t, ds, name, n))
		ws = append(ws, DataSetWriter(name, uint16(i+1), name))
	}
	wg := JSONWriterGroup("wg", 1, time.Hour, "q", ws...)
	wg.MaxNetworkMessageSize = 900
	p := newRuntime(t, NewConfiguration(pds, AttachWriterGroups(brokerConnection("pub", url, uint16(1), MappingJSON), wg)), WithDataSource(ds))
	require.Contains(t, waitErrors(t, p), "MaxNetworkMessageSize")
	require.Eventually(t, func() bool { return counters(t, p).DataSetMessagesSent == 3 }, 10*time.Second, time.Millisecond)
	require.Len(t, bus.sentTo(url), 2)
	g := mustID(t, p, KindWriterGroup, mustID(t, p, KindConnection, Root, "pub"), "wg")
	require.Eventually(t, func() bool {
		return counterOf(t, p, mustID(t, p, KindDataSetWriter, g, "d4"), CounterFailedDataSetMessages).Value == 1
	}, 5*time.Second, time.Millisecond)
}

// Table 107: a JSON NetworkMessage with SingleDataSetMessage has one
// DataSetMessage, and the DataSetMessages of one with DataSetClassId are of
// that class. The DataSetMessages are in VerboseEncoding (§7.2.5.4.2).
func TestJSONSeparateNetworkMessages(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		mask ua.JSONNetworkMessageContentMask
		want [][]uint16
	}{
		"SingleDataSetMessage": {ua.JSONNetworkMessageContentMaskSingleDataSetMessage, [][]uint16{{1}, {2}, {3}, {4}}},
		"DataSetClassId":       {ua.JSONNetworkMessageContentMaskDataSetClassID, [][]uint16{{1, 3}, {2}, {4}}},
		"neither":              {0, [][]uint16{{1, 2, 3, 4}}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			url := memURL(t)
			ds := NewMemoryDataSource()
			var pds []*ua.PublishedDataSetDataType
			var ws []*ua.DataSetWriterDataType
			for i, c := range []uint32{1, 2, 1, 0} {
				n := fmt.Sprintf("d%d", i+1)
				d := byteData(t, ds, n, 1)
				if c != 0 {
					d.DataSetMetaData.DataSetClassID = &ua.GUID{Data1: c, Data4: make([]byte, 8)}
				}
				pds = append(pds, d)
				w := DataSetWriter(n, uint16(i+1), n)
				w.MessageSettings = ua.NewExtensionObject(&ua.JSONDataSetWriterMessageDataType{
					DataSetMessageContentMask: DefaultJSONDataSetMessageContentMask | ua.JSONDataSetMessageContentMaskFieldEncoding2,
				})
				ws = append(ws, w)
			}
			wg := JSONWriterGroup("wg", 1, time.Hour, "q", ws...)
			wg.MessageSettings = ua.NewExtensionObject(&ua.JSONWriterGroupMessageDataType{
				NetworkMessageContentMask: DefaultJSONNetworkMessageContentMask | tc.mask,
			})
			newRuntime(t, NewConfiguration(pds, AttachWriterGroups(brokerConnection("pub", url, uint16(1), MappingJSON), wg)), WithDataSource(ds))
			waitSentTo(t, url, len(tc.want))
			var nms []*message.NetworkMessage
			for _, s := range bus.sentTo(url) {
				require.NotContains(t, string(s.Payload), "UaType")
				nm, err := jsonmsg.Decode(s.Payload, nil)
				require.NoError(t, err)
				nms = append(nms, nm)
			}
			require.Equal(t, tc.want, writerIDs(nms))
			if name == "DataSetClassId" {
				require.Equal(t, uint32(1), nms[0].DataSetClassID.Data1)
				require.Equal(t, uint32(2), nms[1].DataSetClassID.Data1)
			}
		})
	}
}

// The JSON mapping has no sizes of DataSetMessages.
func TestJSONCodecSizes(t *testing.T) {
	t.Parallel()
	_, err := jsonCodec{}.MessageSize(nil, nil, nil)
	require.ErrorIs(t, err, errNoJSONChunks)
	_, _, err = jsonCodec{}.Overhead(nil, nil)
	require.ErrorIs(t, err, errNoJSONChunks)
}

// fixedHeader returns the bytes in front of the payload of a NetworkMessage of
// fixedGroup, by Tables A.1 and A.3.
func fixedHeader(pub any, mode ua.MessageSecurityMode) uint16 {
	n := uint16(1 + 1 + 2 + 1 + 2 + 4 + 2 + 2)
	if _, ok := pub.(uint64); ok {
		n += 6
	}
	if mode > ua.MessageSecurityModeNone {
		n += 1 + 4 + 1 + 8
	}
	return n
}

// place gives a writer its static position.
func place(w *ua.DataSetWriterDataType, number, offset, size uint16) *ua.DataSetWriterDataType {
	s := w.MessageSettings.Value.(*ua.UADPDataSetWriterMessageDataType)
	s.NetworkMessageNumber, s.DataSetOffset, s.ConfiguredSize = number, offset, size
	return w
}

// placedReader returns a reader of a writer of fixedGroup.
func placedReader(pub any, pds *ua.PublishedDataSetDataType, writer uint16, s *ua.UADPDataSetReaderMessageDataType) *ua.DataSetReaderDataType {
	r := DataSetReader(fmt.Sprintf("r%d", writer), pub, 0x0102, writer, DataSetMetaDataOf(pds))
	r.HeaderLayoutURI = "http://opcfoundation.org/UA/PubSub-Layouts/UADP-Periodic-Fixed"
	r.DataSetFieldContentMask = ua.DataSetFieldContentMaskRawData
	r.MessageSettings = ua.NewExtensionObject(s)
	return r
}

// fixedValues returns a data source and a PublishedDataSet w<id> per writer
// id: a, 100*id, and b, id.
func fixedValues(t *testing.T, ids ...uint16) (*MemoryDataSource, []*ua.PublishedDataSetDataType) {
	t.Helper()
	ds := NewMemoryDataSource()
	var pds []*ua.PublishedDataSetDataType
	for _, id := range ids {
		a, b := ua.NewNumericNodeID(2, uint32(10*id)), ua.NewNumericNodeID(2, uint32(10*id+1))
		require.NoError(t, ds.Set(a, int32(id)*100))
		require.NoError(t, ds.Set(b, id))
		pds = append(pds, PublishedDataItems(fmt.Sprintf("w%d", id), Var("a", a, ua.TypeIDInt32), Var("b", b, ua.TypeIDUint16)))
	}
	return ds, pds
}

// Annex A.2.1 with several DataSetWriters: their DataSetMessages are at the
// configured DataSetOffset of the configured NetworkMessage, and each reader
// takes that of its writer, whether the other writers are enabled or not.
func TestFixedLayoutWriters(t *testing.T) {
	t.Parallel()
	fixedVariants(t, func(t *testing.T, pub any, mode ua.MessageSecurityMode) {
		url := memURL(t)
		ds, pds := fixedValues(t, 1, 2, 3)
		head := fixedHeader(pub, mode)
		wg := fixedGroup(10*time.Millisecond, 3, 2, 1)
		for _, w := range wg.DataSetWriters {
			w.DataSetName = w.Name
		}
		uadpGroup(wg).DataSetOrdering = ua.DataSetOrderingTypeAscendingWriterID
		// 11 bytes of DataSetMessage, padded to 16.
		place(wg.DataSetWriters[2], 1, head, 16)
		place(wg.DataSetWriters[1], 1, head+16, 0)
		place(wg.DataSetWriters[0], 2, head, 0)
		at := func(number, offset uint16) *ua.UADPDataSetReaderMessageDataType {
			return &ua.UADPDataSetReaderMessageDataType{GroupVersion: 0x11223344, NetworkMessageNumber: number, DataSetOffset: offset}
		}
		rg := ReaderGroup("rg",
			placedReader(pub, pds[0], 1, at(1, head)),
			placedReader(pub, pds[1], 2, at(1, head+16)),
			placedReader(pub, pds[2], 3, at(2, head)))
		if mode > ua.MessageSecurityModeNone {
			Secure(wg, mode, "sg")
			Secure(rg, mode, "sg")
		}
		ring := testRing(t)
		rec := &recorder{}
		sub := newRuntime(t, NewConfiguration(nil, AttachReaderGroups(memConnection("sub", url, nil), rg)),
			WithDataSetHandler(rec.handler), WithKeySource("sg", ring), WithDiscovery(DiscoveryOptions{Disabled: true}))
		p := newRuntime(t, NewConfiguration(pds, AttachWriterGroups(memConnection("pub", url, pub), wg)),
			WithDataSource(ds), WithKeySource("sg", ring))

		received := func() map[string]int {
			got := map[string]int{}
			for _, d := range rec.dataSets() {
				got[d.ReaderName]++
				id := d.DataSetWriterID
				require.Equal(t, fmt.Sprintf("r%d", id), d.ReaderName)
				require.True(t, d.Complete)
				require.Equal(t, int32(id)*100, d.Field("a").Value.Value())
				require.Equal(t, id, d.Field("b").Value.Value())
			}
			return got
		}
		require.Eventually(t, func() bool {
			got := received()
			return got["r1"] > 1 && got["r2"] > 1 && got["r3"] > 1
		}, 10*time.Second, time.Millisecond, "%s", errString(sub))
		trailer := 0
		if mode > ua.MessageSecurityModeNone {
			trailer = 32
		}
		size := func(number int) int { return []int{0, int(head) + 16 + 11 + trailer, int(head) + 11 + trailer}[number] }
		for i, s := range bus.sentTo(url)[:4] {
			require.Len(t, s.Payload, size(i%2+1), "NetworkMessage %d", i)
		}

		// Writer 1 disabled: its place is there, not valid; the others
		// are where they were. Writer 3 disabled: no NetworkMessage 2.
		g := mustID(t, p, KindWriterGroup, mustID(t, p, KindConnection, Root, "pub"), "wg")
		w1, w3 := mustID(t, p, KindDataSetWriter, g, "w1"), mustID(t, p, KindDataSetWriter, g, "w3")
		require.NoError(t, p.Disable(w1))
		require.NoError(t, p.Disable(w3))
		// The interval that was sent meanwhile has two NetworkMessages.
		waitSentTo(t, url, len(bus.sentTo(url))+3)
		require.Eventually(t, func() bool { return bus.settled(url) }, 5*time.Second, time.Millisecond)
		rec.reset()
		n := len(bus.sentTo(url))
		require.Eventually(t, func() bool { return received()["r2"] > 2 }, 10*time.Second, time.Millisecond)
		got := received()
		require.Zero(t, got["r1"])
		require.Zero(t, got["r3"])
		for _, s := range bus.sentTo(url)[n:] {
			require.Len(t, s.Payload, size(1))
			if mode < ua.MessageSecurityModeSignAndEncrypt {
				// DataSetFlags1 without the valid bit, then zeros.
				require.Equal(t, byte(0x1a), s.Payload[head])
				require.Equal(t, make([]byte, 11), s.Payload[head+5:head+16])
			}
		}
		require.Zero(t, counters(t, sub).DecodeErrors, errString(sub))
		require.Zero(t, counters(t, sub).VersionMismatches)
		require.Zero(t, counters(t, p).EncodeErrors, errString(p))

		// With no writer left there is nothing to send.
		require.NoError(t, p.Disable(mustID(t, p, KindDataSetWriter, g, "w2")))
		require.Eventually(t, func() bool {
			n := len(bus.sentTo(url))
			time.Sleep(100 * time.Millisecond)
			return len(bus.sentTo(url)) == n
		}, 10*time.Second, time.Millisecond)
	})
}

// Writers without a position go into the NetworkMessages that follow the
// static ones, with and without PayloadHeader.
func TestStaticAndDynamic(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	ds, pds := fixedValues(t, 1, 2, 3, 4)
	wg := WriterGroup("wg", 1, time.Hour)
	for i, p := range pds {
		w := DataSetWriter(p.Name, uint16(i+1), p.Name)
		w.MessageSettings = ua.NewExtensionObject(&ua.UADPDataSetWriterMessageDataType{})
		wg.DataSetWriters = append(wg.DataSetWriters, w)
	}
	// A position needs both parameters (§6.3.1.3.1).
	place(wg.DataSetWriters[0], 1, 0, 0)
	place(wg.DataSetWriters[1], 0, 99, 0)
	cfg := NewConfiguration(pds, AttachWriterGroups(memConnection("pub", url, uint16(1)), wg))
	one := &message.NetworkMessage{UADPMask: DefaultUADPNetworkMessageContentMask, PublisherID: message.NewPublisherID(message.PublisherIDUInt16, 1), Messages: []*message.DataSetMessage{{}}}
	start, _, err := uadp.Overhead(one, nil)
	require.NoError(t, err)
	place(wg.DataSetWriters[3], 2, uint16(start), 0)
	place(wg.DataSetWriters[2], 4, uint16(start), 0)
	p := newRuntime(t, cfg, WithDataSource(ds))
	waitSentTo(t, url, 3)
	nms := decoded(t, url)
	require.Equal(t, [][]uint16{{4}, {3}, {1, 2}}, writerIDs(nms))
	for i, n := range []uint16{2, 4, 5} {
		require.Equal(t, n, nms[i].GroupHeader.NetworkMessageNumber)
		require.Equal(t, nms[0].GroupHeader.SequenceNumber+uint16(i), nms[i].GroupHeader.SequenceNumber)
	}
	require.Zero(t, counters(t, p).EncodeErrors)
}

// A layout that cannot be sent as configured is an error; nothing is sent in
// another place.
func TestStaticLayoutErrors(t *testing.T) {
	t.Parallel()
	head := fixedHeader(uint16(0), ua.MessageSecurityModeNone)
	ordered := func(o ua.DataSetOrderingType) func(*ua.WriterGroupDataType) {
		return func(wg *ua.WriterGroupDataType) { uadpGroup(wg).DataSetOrdering = o }
	}
	type pos struct{ number, offset, size uint16 }
	for name, tc := range map[string]struct {
		places []pos
		adjust func(*ua.WriterGroupDataType)
		err    string
		sent   int
		failed uint64
	}{
		"two in one, AscendingWriterIdSingle":            {[]pos{{1, head, 0}, {1, head + 11, 0}}, ordered(ua.DataSetOrderingTypeAscendingWriterIDSingle), "DataSetOrdering", 0, 2},
		"one each, AscendingWriterIdSingle":              {[]pos{{1, head, 0}, {2, head, 0}}, ordered(ua.DataSetOrderingTypeAscendingWriterIDSingle), "", 2, 0},
		"descending in a NetworkMessage":                 {[]pos{{1, head + 11, 0}, {1, head, 0}}, ordered(ua.DataSetOrderingTypeAscendingWriterID), "DataSetOrdering", 0, 2},
		"descending, Undefined":                          {[]pos{{1, head + 11, 0}, {1, head, 0}}, ordered(ua.DataSetOrderingTypeUndefined), "", 1, 0},
		"descending numbers":                             {[]pos{{2, head, 0}, {1, head, 0}}, ordered(ua.DataSetOrderingTypeAscendingWriterID), "DataSetOrdering", 0, 2},
		"no position in front of one":                    {[]pos{{0, 0, 0}, {1, head, 0}}, ordered(ua.DataSetOrderingTypeAscendingWriterID), "DataSetOrdering", 0, 2},
		"no position behind one":                         {[]pos{{1, head, 0}, {0, 0, 0}}, ordered(ua.DataSetOrderingTypeAscendingWriterID), "", 2, 0},
		"wrong offset":                                   {[]pos{{1, head + 1, 0}}, nil, "DataSetOffset is", 0, 1},
		"same offset":                                    {[]pos{{1, head, 0}, {1, head, 0}}, ordered(ua.DataSetOrderingTypeUndefined), "DataSetOffset", 0, 2},
		"reaches the next one":                           {[]pos{{1, head, 0}, {1, head + 10, 0}}, ordered(ua.DataSetOrderingTypeAscendingWriterID), "reaches the DataSetOffset", 1, 1},
		"larger than its size":                           {[]pos{{1, head, 10}}, nil, "ConfiguredSize", 1, 1},
		"larger than MaxNetworkMessageSize":              {[]pos{{1, head, 0}}, func(wg *ua.WriterGroupDataType) { wg.MaxNetworkMessageSize = uint32(head) }, "MaxNetworkMessageSize", 0, 1},
		"larger than its size and MaxNetworkMessageSize": {[]pos{{1, head, 10}}, func(wg *ua.WriterGroupDataType) { wg.MaxNetworkMessageSize = uint32(head) }, "MaxNetworkMessageSize", 0, 1},
		"a disabled writer beside": {[]pos{{1, head, 0}, {1, head + 11, 0}}, func(wg *ua.WriterGroupDataType) {
			wg.MaxNetworkMessageSize = uint32(head)
			uadpGroup(wg).DataSetOrdering = ua.DataSetOrderingTypeAscendingWriterID
			wg.DataSetWriters[1].Enabled = false
		}, "MaxNetworkMessageSize", 0, 1},
		"larger than 65535": {[]pos{{1, head, 40000}, {1, head + 40000, 40000}}, ordered(ua.DataSetOrderingTypeAscendingWriterID), "65535", 0, 2},
		"PromotedFields": {[]pos{{1, head + 2, 0}, {1, head + 13, 0}}, func(wg *ua.WriterGroupDataType) {
			uadpGroup(wg).NetworkMessageContentMask |= ua.UADPNetworkMessageContentMaskPromotedFields
			uadpGroup(wg).DataSetOrdering = ua.DataSetOrderingTypeUndefined
		}, "header of their NetworkMessage", 0, 2},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			url := memURL(t)
			ds, pds := fixedValues(t, 1, 2)
			wg := fixedGroup(time.Hour, []uint16{1, 2}[:len(tc.places)]...)
			for i, w := range wg.DataSetWriters {
				w.DataSetName = w.Name
				place(w, tc.places[i].number, tc.places[i].offset, tc.places[i].size)
			}
			// A custom configuration of the layout.
			wg.HeaderLayoutURI = ""
			if tc.adjust != nil {
				tc.adjust(wg)
			}
			p := newRuntime(t, NewConfiguration(pds, AttachWriterGroups(memConnection("pub", url, uint16(1)), wg)), WithDataSource(ds))
			if tc.err != "" {
				require.Contains(t, waitErrors(t, p), tc.err)
			} else {
				waitSentTo(t, url, tc.sent)
				require.Zero(t, counters(t, p).EncodeErrors)
			}
			g := mustID(t, p, KindWriterGroup, mustID(t, p, KindConnection, Root, "pub"), "wg")
			var enabled uint64
			require.Eventually(t, func() bool {
				var failed uint64
				enabled = 0
				for _, w := range wg.DataSetWriters {
					if w.Enabled {
						enabled++
					}
					failed += uint64(counterOf(t, p, mustID(t, p, KindDataSetWriter, g, w.Name), CounterFailedDataSetMessages).Value)
				}
				return failed == tc.failed
			}, 5*time.Second, time.Millisecond)
			require.Len(t, bus.sentTo(url), tc.sent)
			require.Eventually(t, func() bool { return counters(t, p).DataSetMessagesSent == enabled-tc.failed }, 5*time.Second, time.Millisecond)
		})
	}
}

// The place of an event writer takes one event in a PublishingInterval; it is
// not valid without one.
func TestStaticEvents(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	ds, pds := fixedValues(t, 1)
	es := &fakeEvents{}
	events := &ua.PublishedDataSetDataType{
		Name: "w2",
		DataSetSource: ua.NewExtensionObject(&ua.PublishedEventsDataType{
			EventNotifier:  ua.NewNumericNodeID(0, 2253),
			SelectedFields: []*ua.SimpleAttributeOperand{{BrowsePath: []*ua.QualifiedName{{Name: "Severity"}}, AttributeID: ua.AttributeIDValue}},
		}),
	}
	head := fixedHeader(uint16(0), ua.MessageSecurityModeNone)
	wg := fixedGroup(20*time.Millisecond, 1, 2)
	wg.HeaderLayoutURI = "" // which has key frames of RawData only
	uadpGroup(wg).DataSetOrdering = ua.DataSetOrderingTypeAscendingWriterID
	for _, w := range wg.DataSetWriters {
		w.DataSetName = w.Name
		w.DataSetFieldContentMask = 0
	}
	place(wg.DataSetWriters[0], 1, head, 30)
	place(wg.DataSetWriters[1], 1, head+30, 30)
	wg.DataSetWriters[1].KeyFrameCount = 0
	newRuntime(t, NewConfiguration(append(pds, events), AttachWriterGroups(memConnection("pub", url, uint16(1)), wg)), WithDataSource(ds), WithEventSource(es))
	require.Eventually(t, es.subscribed, 5*time.Second, time.Millisecond)
	for i := range 3 {
		es.emit(ua.MustVariant(uint16(i + 1)))
	}
	var got []any
	require.Eventually(t, func() bool {
		got = nil
		invalid := 0
		for _, s := range bus.sentTo(url) {
			require.Len(t, s.Payload, int(head)+60)
			nm, err := uadp.Decode(s.Payload, &uadp.DecodeOptions{Layout: func(*message.NetworkMessage) []uadp.MessagePosition {
				return []uadp.MessagePosition{{DataSetOffset: head}, {DataSetOffset: head + 30}}
			}})
			require.NoError(t, err)
			require.True(t, nm.Messages[0].Valid)
			if m := nm.Messages[1]; m.Valid {
				require.Equal(t, message.DataSetMessageEvent, m.Type)
				got = append(got, m.Fields[0].Value.Value.Value())
			} else if len(got) == 3 {
				invalid++
			}
		}
		return len(got) == 3 && invalid > 0
	}, 10*time.Second, time.Millisecond)
	require.Equal(t, []any{uint16(1), uint16(2), uint16(3)}, got)
}

// On a broker the NetworkMessages of a writer with a queue of its own are its
// own, also those of static layout.
func TestStaticQueues(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	ds, pds := fixedValues(t, 1, 2, 3)
	head := fixedHeader(uint16(0), ua.MessageSecurityModeNone)
	wg := fixedGroup(time.Hour, 3, 2, 1)
	wg.TransportSettings = ua.NewExtensionObject(&ua.BrokerWriterGroupTransportDataType{QueueName: "group", RequestedDeliveryGuarantee: ua.BrokerTransportQoSBestEffort})
	uadpGroup(wg).DataSetOrdering = ua.DataSetOrderingTypeAscendingWriterID
	for _, w := range wg.DataSetWriters {
		w.DataSetName = w.Name
	}
	place(wg.DataSetWriters[2], 1, head, 0)
	place(SetWriterQueue(wg.DataSetWriters[1], "own", ""), 1, head, 0)
	place(wg.DataSetWriters[0], 1, head+11, 0)
	p := newRuntime(t, NewConfiguration(pds, AttachWriterGroups(brokerConnection("pub", url, uint16(1), MappingUADP), wg)), WithDataSource(ds))
	require.Eventually(t, func() bool { return counters(t, p).DataSetMessagesSent == 3 }, 10*time.Second, time.Millisecond, "%s", errString(p))
	sizes := map[string]int{}
	for _, s := range bus.sentTo(url) {
		sizes[s.Topic] = len(s.Payload)
	}
	require.Equal(t, map[string]int{"group": int(head) + 22, "own": int(head) + 11}, sizes)
}

// rawFrame is a RawData key frame of the DataSet of fixedValues.
func rawFrame(writer uint16) *message.DataSetMessage {
	return &message.DataSetMessage{
		DataSetWriterID: writer, Type: message.DataSetMessageKeyFrame, Valid: true, FieldEncoding: message.FieldEncodingRawData,
		Fields: []*message.Field{
			{Index: 0, Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(int32(writer) * 100)}},
			{Index: 1, Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(writer)}},
		},
	}
}

// fixedNM is a NetworkMessage of writer group 0x0102, GroupVersion 5.
func fixedNM(mask ua.UADPNetworkMessageContentMask, number uint16, msgs ...*message.DataSetMessage) *message.NetworkMessage {
	return &message.NetworkMessage{
		Type: message.NetworkMessageDataSet, UADPMask: mask, PublisherID: message.NewPublisherID(message.PublisherIDUInt16, 1),
		GroupHeader: message.GroupHeader{WriterGroupID: 0x0102, GroupVersion: 5, NetworkMessageNumber: number}, Messages: msgs,
	}
}

const (
	maskPayloadHeader = ua.UADPNetworkMessageContentMaskPayloadHeader
	maskVersion       = ua.UADPNetworkMessageContentMaskPublisherID | ua.UADPNetworkMessageContentMaskGroupHeader |
		ua.UADPNetworkMessageContentMaskWriterGroupID | ua.UADPNetworkMessageContentMaskGroupVersion
	maskFixed = maskVersion | ua.UADPNetworkMessageContentMaskNetworkMessageNumber
)

// readers is a subscriber with readers of a fixed layout.
type readers struct {
	t   *testing.T
	url string
	p   *PubSub
	rg  ComponentID
	rec *recorder
}

func newReaders(t *testing.T, mode ua.MessageSecurityMode, ring *security.KeyRing, rs ...*ua.DataSetReaderDataType) *readers {
	t.Helper()
	url := memURL(t)
	rec := &recorder{}
	rg := ReaderGroup("rg", rs...)
	if mode > ua.MessageSecurityModeNone {
		Secure(rg, mode, "sg")
	}
	p := newRuntime(t, NewConfiguration(nil, AttachReaderGroups(memConnection("sub", url, nil), rg)),
		WithDataSetHandler(rec.handler), WithKeySource("sg", ring), WithDiscovery(DiscoveryOptions{Disabled: true}),
		WithDiagnosticsLevel(ua.DiagnosticsLevelAdvanced))
	require.Eventually(t, func() bool { return bus.subscribers(url) == 1 }, 5*time.Second, time.Millisecond)
	bus.watch(t, url, p)
	return &readers{t: t, url: url, p: p, rec: rec, rg: mustID(t, p, KindReaderGroup, mustID(t, p, KindConnection, Root, "sub"), "rg")}
}

// inject delivers bytes, waits until they are handled and returns the readers
// that took a DataSet, with its first field.
func (f *readers) inject(bs ...[]byte) []string {
	f.t.Helper()
	f.rec.reset()
	for _, b := range bs {
		bus.inject(f.url, "", b)
	}
	require.Eventually(f.t, func() bool { return bus.settled(f.url) }, 5*time.Second, time.Millisecond)
	var out []string
	for _, d := range f.rec.dataSets() {
		out = append(out, fmt.Sprintf("%s:%v", d.ReaderName, d.Fields[0].Value.Value.Value()))
	}
	slices.Sort(out)
	return out
}

func (f *readers) send(nm *message.NetworkMessage) []string {
	f.t.Helper()
	b, err := uadp.Encode(nm, &uadp.EncodeOptions{MetaData: fixedMetaData(f.t)})
	require.NoError(f.t, err)
	return f.inject(b)
}

func fixedMetaData(t *testing.T) message.MetaDataLookup {
	t.Helper()
	_, pds := fixedValues(t, 1)
	return func(message.PublisherID, uint16, uint16) *ua.DataSetMetaDataType { return pds[0].DataSetMetaData }
}

// counters returns the counters of reader w.
func (f *readers) counters(w uint16) Counters {
	f.t.Helper()
	st, err := f.p.Status(mustID(f.t, f.p, KindDataSetReader, f.rg, fmt.Sprintf("r%d", w)))
	require.NoError(f.t, err)
	return st.Counters
}

func (f *readers) failed(w uint16) uint32 {
	return counterOf(f.t, f.p, mustID(f.t, f.p, KindDataSetReader, f.rg, fmt.Sprintf("r%d", w)), CounterFailedDataSetMessages).Value
}

func (f *readers) invalid() uint32 {
	return counterOf(f.t, f.p, f.rg, CounterReceivedInvalidNetworkMessages).Value
}

// fixedReaders returns a reader for each of the settings, of the writers 1, 2
// and so on, with or without DataSetMetaData.
func fixedReaders(t *testing.T, settings ...*ua.UADPDataSetReaderMessageDataType) []*ua.DataSetReaderDataType {
	t.Helper()
	var out []*ua.DataSetReaderDataType
	for i, s := range settings {
		_, pds := fixedValues(t, uint16(i+1))
		out = append(out, placedReader(uint16(1), pds[0], uint16(i+1), s))
	}
	return out
}

type readerSettings = ua.UADPDataSetReaderMessageDataType

// §6.3.1.4.2: a reader takes the messages of the NetworkMessage with its
// NetworkMessageNumber.
func TestReaderNetworkMessageNumber(t *testing.T) {
	t.Parallel()
	rs := fixedReaders(t, &readerSettings{NetworkMessageNumber: 2}, &readerSettings{NetworkMessageNumber: 1}, &readerSettings{})
	for _, r := range rs {
		r.DataSetWriterID = 0
	}
	f := newReaders(t, ua.MessageSecurityModeNone, nil, rs...)
	for _, ph := range []ua.UADPNetworkMessageContentMask{0, maskPayloadHeader} {
		require.Equal(t, []string{"r1:700", "r3:700"}, f.send(fixedNM(maskFixed|ph, 2, rawFrame(7))))
		require.Equal(t, []string{"r2:700", "r3:700"}, f.send(fixedNM(maskFixed|ph, 1, rawFrame(7))))
		require.Equal(t, []string{"r3:700"}, f.send(fixedNM(maskFixed|ph, 3, rawFrame(7))))
		// Table 97: the field is there if there is more than one.
		require.Equal(t, []string{"r2:700", "r3:700"}, f.send(fixedNM(maskVersion|ph, 2, rawFrame(7))))
	}
	require.Zero(t, counters(t, f.p).DecodeErrors)

	// The chunks of a DataSetMessage have numbers of their own: the
	// PayloadHeader says whose it is. Without it a chunk has no place in
	// the layout.
	for _, ph := range []ua.UADPNetworkMessageContentMask{0, maskPayloadHeader} {
		nm := fixedNM(maskFixed|ph, 5, rawFrame(7))
		nm.Messages[0].ConfiguredSize = 100
		chunks, err := uadp.EncodeChunks(nm, &uadp.EncodeOptions{MetaData: fixedMetaData(t)}, 64)
		require.NoError(t, err)
		require.Greater(t, len(chunks), 1)
		want := []string{"r3:700"}
		if ph != 0 {
			want = []string{"r1:700", "r2:700", "r3:700"}
		}
		require.Equal(t, want, f.inject(chunks...))
	}
}

// §6.3.1.4.3: without PayloadHeader a reader takes what is at its
// DataSetOffset, one without it what is at the beginning.
func TestReaderDataSetOffset(t *testing.T) {
	t.Parallel()
	head := fixedHeader(uint16(0), ua.MessageSecurityModeNone) - 2 // no SequenceNumber
	f := newReaders(t, ua.MessageSecurityModeNone, nil, fixedReaders(t,
		&readerSettings{DataSetOffset: head + 7}, &readerSettings{}, &readerSettings{DataSetOffset: head + 14}, &readerSettings{DataSetOffset: head + 7})...)
	require.Equal(t, []string{"r1:200", "r2:100", "r3:300", "r4:200"},
		f.send(fixedNM(maskFixed, 1, rawFrame(1), rawFrame(2), rawFrame(3))))
	// The PayloadHeader says where the messages are.
	require.Equal(t, []string{"r1:100", "r2:200", "r3:300"},
		f.send(fixedNM(maskFixed|maskPayloadHeader, 1, rawFrame(1), rawFrame(3), rawFrame(2))))
	// A chunk without PayloadHeader is of no position.
	nm := fixedNM(maskFixed, 1, rawFrame(7))
	nm.Messages[0].ConfiguredSize = 100
	chunks, err := uadp.EncodeChunks(nm, &uadp.EncodeOptions{MetaData: fixedMetaData(t)}, 64)
	require.NoError(t, err)
	require.Equal(t, []string{"r2:700"}, f.inject(chunks...))
	require.Zero(t, f.invalid())

	// A position that cannot be decoded fails for its reader only.
	require.Equal(t, []string{"r1:200", "r2:100", "r4:200"}, f.send(fixedNM(maskFixed, 1, rawFrame(1), rawFrame(2))))
	require.Equal(t, uint32(1), f.invalid())
	require.Equal(t, uint64(1), counters(t, f.p).DecodeErrors)

	// Nor the first one for the readers of positions.
	bad := rawFrame(1)
	bad.Fields, bad.ConfiguredSize, bad.UADPMask = nil, 7, 0
	bad.FieldEncoding, bad.Type = message.FieldEncodingVariant, message.DataSetMessageDeltaFrame
	b, err := uadp.Encode(fixedNM(maskFixed, 1, bad, rawFrame(2), rawFrame(3)), &uadp.EncodeOptions{MetaData: fixedMetaData(t)})
	require.NoError(t, err)
	b[head+2], b[head+3] = 0xff, 0xff // FieldCount
	require.Equal(t, []string{"r1:200", "r3:300", "r4:200"}, f.inject(b))
	require.Equal(t, uint32(2), f.invalid())

	// Not valid: not taken.
	m := rawFrame(2)
	m.Valid = false
	m.ConfiguredSize = 7
	require.Equal(t, []string{"r2:100", "r3:300"}, f.send(fixedNM(maskFixed, 1, rawFrame(1), m, rawFrame(3))))
}

// A reader without DataSetMetaData has a position too: the fields of a Variant
// DataSetMessage need none.
func TestReaderOffsetWithoutMetaData(t *testing.T) {
	t.Parallel()
	head := fixedHeader(uint16(0), ua.MessageSecurityModeNone) - 2
	r := fixedReaders(t, &readerSettings{DataSetOffset: head})[0]
	r.DataSetMetaData = &ua.DataSetMetaDataType{}
	r.DataSetFieldContentMask = 0
	f := newReaders(t, ua.MessageSecurityModeNone, nil, r)
	m := rawFrame(1)
	m.FieldEncoding = message.FieldEncodingVariant
	require.Equal(t, []string{"r1:100"}, f.send(fixedNM(maskFixed, 1, m)))
}

// §6.3.1.4.1: a NetworkMessage of another GroupVersion has another layout. It
// is not taken, and not malformed.
func TestReaderGroupVersion(t *testing.T) {
	t.Parallel()
	t.Run("all readers", func(t *testing.T) {
		t.Parallel()
		f := newReaders(t, ua.MessageSecurityModeNone, nil, fixedReaders(t, &readerSettings{GroupVersion: 4})...)
		for i, ph := range []ua.UADPNetworkMessageContentMask{0, maskPayloadHeader} {
			// RawData, which is not decoded without the reader.
			require.Empty(t, f.send(fixedNM(maskFixed|ph, 1, rawFrame(1))))
			require.Equal(t, uint64(i+1), f.counters(1).VersionMismatches)
			require.Equal(t, uint32(i+1), f.failed(1))
		}
		// A NetworkMessage without the field is of no version.
		require.Empty(t, f.send(fixedNM(maskFixed&^ua.UADPNetworkMessageContentMaskGroupVersion, 1, rawFrame(1))))
		require.Equal(t, uint64(3), f.counters(1).VersionMismatches)
		require.Zero(t, counters(t, f.p).DecodeErrors)
		// Another WriterGroup is none of the reader's.
		nm := fixedNM(maskFixed, 1, rawFrame(1))
		nm.GroupHeader.WriterGroupID = 9
		require.Empty(t, f.send(nm))
		require.Equal(t, uint64(3), f.counters(1).VersionMismatches)

		nm = fixedNM(maskFixed, 1, rawFrame(1))
		nm.GroupHeader.GroupVersion = 4
		require.Equal(t, []string{"r1:100"}, f.send(nm))
		require.Equal(t, uint64(3), f.counters(1).VersionMismatches)
	})
	t.Run("some readers", func(t *testing.T) {
		t.Parallel()
		f := newReaders(t, ua.MessageSecurityModeNone, nil, fixedReaders(t, &readerSettings{GroupVersion: 4}, &readerSettings{GroupVersion: 5}, &readerSettings{})...)
		require.Equal(t, []string{"r2:700", "r3:700"}, f.send(fixedNM(maskFixed, 1, rawFrame(7))))
		require.Equal(t, uint64(1), f.counters(1).VersionMismatches)
		require.Zero(t, f.counters(2).VersionMismatches)
		// Malformed for the readers that know the layout.
		nm := fixedNM(maskFixed, 1, rawFrame(7))
		b, err := uadp.Encode(nm, &uadp.EncodeOptions{MetaData: fixedMetaData(t)})
		require.NoError(t, err)
		require.Empty(t, f.inject(b[:len(b)-1]))
		require.Equal(t, uint32(1), f.invalid())
		require.Equal(t, uint64(2), f.counters(1).VersionMismatches)
	})
	// A message whose security is not checked or not sufficient says
	// nothing about the version of the layout.
	t.Run("secured", func(t *testing.T) {
		t.Parallel()
		ring := testRing(t)
		f := newReaders(t, ua.MessageSecurityModeSign, ring, fixedReaders(t, &readerSettings{GroupVersion: 4})...)
		require.Empty(t, f.send(fixedNM(maskFixed, 1, rawFrame(1))))
		require.Zero(t, f.counters(1).VersionMismatches)
		b, err := uadp.Encode(fixedNM(maskFixed, 1, rawFrame(1)), &uadp.EncodeOptions{MetaData: fixedMetaData(t), SecurityMode: ua.MessageSecurityModeSign, Keys: ring})
		require.NoError(t, err)
		bad := append([]byte(nil), b...)
		bad[len(bad)-1] ^= 1
		require.Empty(t, f.inject(bad))
		require.Zero(t, f.counters(1).VersionMismatches)
		require.Equal(t, uint64(2), counters(t, f.p).DecodeErrors)
		require.Empty(t, f.inject(b))
		require.Equal(t, uint64(1), f.counters(1).VersionMismatches)
	})
}

// §6.2.3.2.6 and Table 162: the MinorVersion of a DataSetMessage is checked
// with the DataSetMetaData of the reader.
func TestReaderMinorVersion(t *testing.T) {
	t.Parallel()
	const major, minor = ua.UADPDataSetMessageContentMaskMajorVersion, ua.UADPDataSetMessageContentMaskMinorVersion
	for name, tc := range map[string]struct {
		mask       ua.UADPDataSetMessageContentMask
		major, min uint32
		readerMin  uint32
		typ        message.DataSetMessageType
		mismatch   uint64
		need       bool
	}{
		"same":                      {major | minor, 3, 4, 4, 0, 0, false},
		"fields appended":           {major | minor, 3, 5, 4, 0, 0, true},
		"other MajorVersion":        {major | minor, 5, 5, 4, 0, 1, true},
		"MinorVersion alone, same":  {minor, 0, 4, 4, 0, 0, false},
		"MinorVersion alone, other": {minor, 0, 5, 4, 0, 1, true},
		"MinorVersion not sent":     {major, 3, 0, 4, 0, 0, false},
		"reader of any version":     {minor, 0, 5, 0, 0, 0, false},
		"keep-alive":                {minor, 0, 5, 4, message.DataSetMessageKeepAlive, 0, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := fixedReaders(t, &readerSettings{})[0]
			r.DataSetMetaData.ConfigurationVersion = &ua.ConfigurationVersionDataType{MajorVersion: 3, MinorVersion: tc.readerMin}
			f := newReaders(t, ua.MessageSecurityModeNone, nil, r)
			m := rawFrame(1)
			m.Type, m.UADPMask = tc.typ, tc.mask
			m.MetaDataVersion = ua.ConfigurationVersionDataType{MajorVersion: tc.major, MinorVersion: tc.min}
			got := f.send(fixedNM(maskFixed|maskPayloadHeader, 1, m))
			if tc.mismatch == 0 && tc.typ != message.DataSetMessageKeepAlive {
				require.Equal(t, []string{"r1:100"}, got)
			} else {
				require.Empty(t, got)
			}
			require.Equal(t, tc.mismatch, f.counters(1).VersionMismatches)
			require.Equal(t, uint32(tc.mismatch), f.failed(1))
			f.p.lock()
			need := f.p.conns[0].rgs[0].readers[0].needMeta
			f.p.unlock()
			require.Equal(t, tc.need, need)
		})
	}
}

// A reader without a DataSetMetaData of its own does not take that of a
// position for the message of an unknown writer.
func TestReaderMetaDataOfPosition(t *testing.T) {
	t.Parallel()
	head := fixedHeader(uint16(0), ua.MessageSecurityModeNone) - 2
	rs := fixedReaders(t, &readerSettings{}, &readerSettings{DataSetOffset: head + 7})
	rs[0].DataSetMetaData = &ua.DataSetMetaDataType{}
	f := newReaders(t, ua.MessageSecurityModeNone, nil, rs...)
	require.Equal(t, []string{"r2:200"}, f.send(fixedNM(maskFixed, 1, rawFrame(1), rawFrame(2))))
}
