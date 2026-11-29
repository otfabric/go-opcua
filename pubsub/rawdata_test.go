// SPDX-License-Identifier: MIT

package pubsub

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/pubsub/uadp"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// statusValue is a value with a status.
func statusValue(v any, st ua.StatusCode) *ua.DataValue {
	dv := &ua.DataValue{EncodingMask: ua.DataValueStatusCode, Status: st}
	if v != nil {
		dv.EncodingMask |= ua.DataValueValue
		dv.Value = ua.MustVariant(v)
	}
	return dv
}

func valuesSource(vals ...*ua.DataValue) DataSource {
	return DataSourceFunc(func(context.Context, []*ua.PublishedVariableDataType) []*ua.DataValue { return vals })
}

// TestFieldStatus: the Status of fields and DataSetMessages of Part 14 §6.2.4.2
// Table 34, from the publisher to a reader.
func TestFieldStatus(t *testing.T) {
	t.Parallel()
	const (
		raw     = ua.DataSetFieldContentMaskRawData
		variant = ua.DataSetFieldContentMaskNone
	)
	good, uncertain, bad := ua.StatusGood, ua.StatusUncertainInitialValue, ua.StatusBadSensorFailure
	type vals = []*ua.DataValue
	for _, tc := range []struct {
		name   string
		mask   ua.DataSetFieldContentMask
		in     vals
		header ua.StatusCode
		out    vals
	}{
		{"RawData, Good", raw, vals{statusValue(int32(1), good), statusValue(int32(2), good)}, good, vals{statusValue(int32(1), good), statusValue(int32(2), good)}},
		{"RawData, Uncertain", raw, vals{statusValue(int32(1), uncertain), statusValue(int32(2), good)}, ua.StatusUncertain,
			vals{statusValue(int32(1), ua.StatusUncertain), statusValue(int32(2), ua.StatusUncertain)}},
		{"RawData, one Bad", raw, vals{statusValue(nil, bad), statusValue(int32(2), uncertain)}, ua.StatusUncertainSubNormal,
			vals{statusValue(int32(0), ua.StatusUncertainSubNormal), statusValue(int32(2), ua.StatusUncertainSubNormal)}},
		{"RawData, one null", raw, vals{statusValue(nil, good), statusValue(int32(2), good)}, ua.StatusUncertainSubNormal,
			vals{statusValue(int32(0), ua.StatusUncertainSubNormal), statusValue(int32(2), ua.StatusUncertainSubNormal)}},
		{"RawData, all Bad", raw, vals{statusValue(int32(1), bad), statusValue(nil, bad)}, ua.StatusBad, vals{statusValue(nil, ua.StatusBad), statusValue(nil, ua.StatusBad)}},
		{"Variant", variant, vals{statusValue(int32(1), uncertain), statusValue(int32(2), bad)}, good, vals{statusValue(int32(1), uncertain), statusValue(nil, bad)}},
		{"Variant, Uncertain null", variant, vals{statusValue(nil, uncertain), statusValue(int32(2), good)}, good, vals{statusValue(nil, good), statusValue(int32(2), good)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			url := memURL(t)
			pds := PublishedDataItems("pds", Var("a", nodeA, ua.TypeIDInt32), Var("b", nodeB, ua.TypeIDInt32))
			w := DataSetWriter("w", 1, "pds")
			w.DataSetFieldContentMask = tc.mask
			w.MessageSettings = ua.NewExtensionObject(&ua.UADPDataSetWriterMessageDataType{DataSetMessageContentMask: DefaultUADPDataSetMessageContentMask | ua.UADPDataSetMessageContentMaskStatus})
			rec := &recorder{}
			newRuntime(t, NewConfiguration(nil, AttachReaderGroups(memConnection("sub", url, nil), ReaderGroup("rg", DataSetReader("r", uint16(1), 1, 1, DataSetMetaDataOf(pds))))),
				WithDataSetHandler(rec.handler), WithDiscovery(DiscoveryOptions{Disabled: true}))
			newRuntime(t, NewConfiguration([]*ua.PublishedDataSetDataType{pds}, AttachWriterGroups(memConnection("pub", url, uint16(1)), WriterGroup("wg", 1, 10*time.Millisecond, w))),
				WithDataSource(valuesSource(tc.in...)))
			require.Eventually(t, func() bool { return len(rec.dataSets()) > 0 }, 10*time.Second, time.Millisecond)
			d := rec.dataSets()[0]
			require.Equal(t, tc.header, d.Status)
			for i, f := range d.Fields {
				require.Equal(t, tc.out[i].Status, f.Value.Status, "field %d", i)
				require.Equal(t, variantValue(tc.out[i].Value), variantValue(f.Value.Value), "field %d", i)
			}
		})
	}
}

// TestHeaderStatus: a Bad Status of the DataSetMessage header leaves no value
// in whatever field encoding.
func TestHeaderStatus(t *testing.T) {
	t.Parallel()
	dv := statusValue(int32(1), ua.StatusGood)
	require.Equal(t, statusValue(nil, ua.StatusBadSensorFailure), headerStatus(dv, &message.DataSetMessage{Status: ua.StatusBadSensorFailure}, encUADP))
	require.Same(t, dv, headerStatus(dv, &message.DataSetMessage{Status: ua.StatusUncertain}, encUADP))
	require.Same(t, dv, headerStatus(dv, &message.DataSetMessage{FieldEncoding: message.FieldEncodingRawData}, encUADP))
	require.Equal(t, statusValue(int32(1), ua.StatusUncertain), headerStatus(dv, &message.DataSetMessage{Status: ua.StatusUncertain, FieldEncoding: message.FieldEncodingRawData}, encUADP))
	require.Equal(t, ua.StatusGood, dv.Status)

	// Table 35: the fields of JSON in the Variant representation.
	uncertain := statusValue(int32(1), ua.StatusUncertain)
	bad := statusValue(nil, ua.StatusBadSensorFailure)
	require.Equal(t, bad, headerStatus(dv, &message.DataSetMessage{Status: ua.StatusBadSensorFailure}, encJSON))
	require.Equal(t, uncertain, headerStatus(dv, &message.DataSetMessage{Status: ua.StatusUncertain}, encJSON))
	require.Equal(t, uncertain, headerStatus(dv, &message.DataSetMessage{Status: ua.StatusUncertain, FieldContentMask: ua.DataSetFieldContentMaskRawData}, encJSON))
	require.Same(t, bad, headerStatus(bad, &message.DataSetMessage{Status: ua.StatusUncertain}, encJSON))
	require.Same(t, dv, headerStatus(dv, &message.DataSetMessage{Status: ua.StatusUncertain, FieldContentMask: ua.DataSetFieldContentMaskSourceTimestamp}, encJSON))
	require.Same(t, dv, headerStatus(dv, &message.DataSetMessage{}, encJSON))
}

// TestFieldStatusJSON: the Status of fields and DataSetMessages of Part 14
// §6.2.4.2 Table 35, from the publisher to a reader.
func TestFieldStatusJSON(t *testing.T) {
	t.Parallel()
	const (
		raw     = ua.DataSetFieldContentMaskRawData
		variant = ua.DataSetFieldContentMaskNone
		value   = ua.DataSetFieldContentMaskStatusCode
	)
	good, uncertain, bad := ua.StatusGood, ua.StatusUncertainInitialValue, ua.StatusBadSensorFailure
	type vals = []*ua.DataValue
	for _, tc := range []struct {
		name   string
		mask   ua.DataSetFieldContentMask
		in     vals
		header ua.StatusCode
		out    vals
	}{
		{"Variant, Good", variant, vals{statusValue(int32(1), good), statusValue(int32(2), good)}, good, vals{statusValue(int32(1), good), statusValue(int32(2), good)}},
		{"Variant, Uncertain", variant, vals{statusValue(int32(1), uncertain), statusValue(int32(2), good)}, ua.StatusUncertain,
			vals{statusValue(int32(1), ua.StatusUncertain), statusValue(int32(2), ua.StatusUncertain)}},
		{"Variant, Bad", variant, vals{statusValue(int32(1), good), statusValue(nil, bad)}, good, vals{statusValue(int32(1), good), statusValue(nil, bad)}},
		{"Variant, Bad and Uncertain", variant, vals{statusValue(nil, bad), statusValue(int32(2), uncertain)}, ua.StatusUncertain,
			vals{statusValue(nil, bad), statusValue(int32(2), ua.StatusUncertain)}},
		{"RawData, Uncertain", raw, vals{statusValue(int32(1), uncertain), statusValue(int32(2), good)}, ua.StatusUncertain,
			vals{statusValue(int32(1), ua.StatusUncertain), statusValue(int32(2), ua.StatusUncertain)}},
		{"RawData, Bad", raw, vals{statusValue(int32(1), good), statusValue(nil, bad)}, good, vals{statusValue(int32(1), good), statusValue(nil, bad)}},
		{"DataValue", value, vals{statusValue(int32(1), uncertain), statusValue(nil, bad)}, good, vals{statusValue(int32(1), uncertain), statusValue(nil, bad)}},
		{"DataValue, RawData", value | raw, vals{statusValue(int32(1), uncertain), statusValue(int32(2), good)}, good,
			vals{statusValue(int32(1), uncertain), statusValue(int32(2), good)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			url := memURL(t)
			pds := PublishedDataItems("pds", Var("a", nodeA, ua.TypeIDInt32), Var("b", nodeB, ua.TypeIDInt32))
			w := DataSetWriter("w", 1, "pds")
			w.DataSetFieldContentMask = tc.mask
			rec := &recorder{}
			newRuntime(t, NewConfiguration(nil, AttachReaderGroups(brokerConnection("sub", url, nil, MappingJSON),
				ReaderGroup("rg", SetReaderQueue(DataSetReader("r", "p", 1, 1, DataSetMetaDataOf(pds)), "q", "")))), WithDataSetHandler(rec.handler))
			newRuntime(t, NewConfiguration([]*ua.PublishedDataSetDataType{pds}, AttachWriterGroups(brokerConnection("pub", url, "p", MappingJSON),
				JSONWriterGroup("wg", 1, 10*time.Millisecond, "q", w))), WithDataSource(valuesSource(tc.in...)))
			require.Eventually(t, func() bool { return len(rec.dataSets()) > 0 }, 10*time.Second, time.Millisecond)
			d := rec.dataSets()[0]
			require.Equal(t, tc.header, d.Status)
			for i, f := range d.Fields {
				require.Equal(t, tc.out[i].Status, f.Value.Status, "field %d", i)
				require.Equal(t, variantValue(tc.out[i].Value), variantValue(f.Value.Value), "field %d", i)
			}
		})
	}
}

// TestFieldStatusJSONDelta: the header Status of a delta frame is that of its
// own fields.
func TestFieldStatusJSONDelta(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	pds := PublishedDataItems("pds", Var("a", nodeA, ua.TypeIDInt32), Var("b", nodeB, ua.TypeIDInt32))
	w := DataSetWriter("w", 1, "pds")
	w.KeyFrameCount = 1000
	rec := &recorder{}
	newRuntime(t, NewConfiguration(nil, AttachReaderGroups(brokerConnection("sub", url, nil, MappingJSON),
		ReaderGroup("rg", SetReaderQueue(DataSetReader("r", "p", 1, 1, DataSetMetaDataOf(pds)), "q", "")))), WithDataSetHandler(rec.handler))
	// The publisher sends each of the three DataSets once.
	require.Eventually(t, func() bool { return bus.subscribed(url, "q") }, 10*time.Second, time.Millisecond)
	n := 0
	newRuntime(t, NewConfiguration([]*ua.PublishedDataSetDataType{pds}, AttachWriterGroups(brokerConnection("pub", url, "p", MappingJSON),
		JSONWriterGroup("wg", 1, 10*time.Millisecond, "q", w))),
		WithDataSource(DataSourceFunc(func(context.Context, []*ua.PublishedVariableDataType) []*ua.DataValue {
			n++
			b := statusValue(int32(0), ua.StatusGood)
			if n == 2 {
				b = statusValue(int32(0), ua.StatusUncertainInitialValue)
			}
			return []*ua.DataValue{statusValue(int32(0), ua.StatusGood), b}
		})))
	require.Eventually(t, func() bool { return len(rec.dataSets()) >= 3 }, 10*time.Second, time.Millisecond)
	ds := rec.dataSets()
	require.Equal(t, message.DataSetMessageKeyFrame, ds[0].MessageType)
	require.Equal(t, ua.StatusGood, ds[0].Status)
	require.Equal(t, message.DataSetMessageDeltaFrame, ds[1].MessageType)
	require.Equal(t, ua.StatusUncertain, ds[1].Status)
	require.Equal(t, ua.StatusGood, ds[1].Fields[0].Value.Status)
	require.Equal(t, ua.StatusUncertain, ds[1].Fields[1].Value.Status)
	require.Equal(t, ua.StatusGood, ds[2].Status)
	require.Equal(t, ua.StatusGood, ds[2].Fields[1].Value.Status)
}

// TestRawDataNotValid: "The DataSetMessage valid bit 0 in DataSetFlags1 shall
// be set to false if the fields do not fulfil these requirements at the time
// the DataSetMessage is created" (Part 14 §7.2.4.5.11).
func TestRawDataNotValid(t *testing.T) {
	t.Parallel()
	bounded := MetaData("pds", Field{Name: "a", Type: ua.TypeIDString, MaxStringLength: 4})
	for _, tc := range []struct {
		name string
		md   *ua.DataSetMetaDataType
		mask ua.UADPDataSetMessageContentMask
		val  *ua.DataValue
		err  string
	}{
		{"no MaxStringLength", MetaData("pds", Field{Name: "a", Type: ua.TypeIDString}), ua.UADPDataSetMessageContentMaskStatus, statusValue("x", ua.StatusGood), "MaxStringLength"},
		{"too long", bounded, ua.UADPDataSetMessageContentMaskStatus, statusValue("12345", ua.StatusGood), "MaxStringLength"},
		{"default value without Status", bounded, 0, statusValue(nil, ua.StatusBadSensorFailure), "no Status"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			url := memURL(t)
			pds := PublishedDataItems("pds", Var("a", nodeA, ua.TypeIDString))
			pds.DataSetMetaData = tc.md
			other := PublishedDataItems("other", Var("a", nodeB, ua.TypeIDInt32))
			w, o := DataSetWriter("w", 1, "pds"), DataSetWriter("o", 2, "other")
			w.DataSetFieldContentMask = ua.DataSetFieldContentMaskRawData
			w.MessageSettings = ua.NewExtensionObject(&ua.UADPDataSetWriterMessageDataType{DataSetMessageContentMask: tc.mask})
			p := newRuntime(t, NewConfiguration([]*ua.PublishedDataSetDataType{pds, other}, AttachWriterGroups(memConnection("pub", url, uint16(1)), WriterGroup("wg", 1, time.Hour, w, o))),
				WithDataSource(DataSourceFunc(func(_ context.Context, items []*ua.PublishedVariableDataType) []*ua.DataValue {
					if items[0].PublishedVariable.Equal(nodeB) {
						return []*ua.DataValue{statusValue(int32(7), ua.StatusGood)}
					}
					return []*ua.DataValue{tc.val}
				})))
			waitSentTo(t, url, 1)
			nm := decoded(t, url)[0]
			require.Len(t, nm.Messages, 2)
			require.False(t, nm.Messages[0].Valid)
			require.True(t, nm.Messages[1].Valid)
			require.Eventually(t, func() bool { return counters(t, p).EncodeErrors == 1 }, 5*time.Second, time.Millisecond)
			require.Equal(t, uint64(1), counters(t, p).DataSetMessagesSent)
			require.Contains(t, errString(p), tc.err)
		})
	}
}

// TestRawDataEvents: "The fields of Event DataSetMessages shall be encoded as
// Variant" (Part 14 §7.2.4.5.7).
func TestRawDataEvents(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	es := &fakeEvents{}
	events := &ua.PublishedDataSetDataType{
		Name: "events",
		DataSetSource: ua.NewExtensionObject(&ua.PublishedEventsDataType{
			EventNotifier:  ua.NewNumericNodeID(0, 2253),
			SelectedFields: []*ua.SimpleAttributeOperand{{BrowsePath: []*ua.QualifiedName{{Name: "Severity"}}, AttributeID: ua.AttributeIDValue}},
		}),
	}
	w := DataSetWriter("w", 1, "events")
	w.KeyFrameCount = 0
	w.DataSetFieldContentMask = ua.DataSetFieldContentMaskRawData
	newRuntime(t, NewConfiguration([]*ua.PublishedDataSetDataType{events}, AttachWriterGroups(memConnection("pub", url, uint16(1)), WriterGroup("wg", 1, 10*time.Millisecond, w))), WithEventSource(es))
	require.Eventually(t, es.subscribed, 5*time.Second, time.Millisecond)
	es.emit(ua.MustVariant(uint16(5)))
	waitSentTo(t, url, 1)
	m := decoded(t, url)[0].Messages[0]
	require.Equal(t, message.DataSetMessageEvent, m.Type)
	require.Equal(t, message.FieldEncodingVariant, m.FieldEncoding)
	require.Equal(t, uint16(5), m.Fields[0].Value.Value.Value())
}

// TestJSONEvents: "For MessageType "ua-event", only Variant or RawData encoding
// shall be allowed. If bits for DataValue encoding are set, the Variant
// encoding shall be used" (Part 14 §7.2.5.4.1).
func TestJSONEvents(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		mask ua.DataSetFieldContentMask
		want string
	}{
		"Variant":               {0, `"Severity":{"UaType":5,"Value":5}`},
		"RawData":               {ua.DataSetFieldContentMaskRawData, `"Severity":{"Value":5}`},
		"DataValue":             {ua.DataSetFieldContentMaskStatusCode | ua.DataSetFieldContentMaskSourceTimestamp, `"Severity":{"UaType":5,"Value":5}`},
		"DataValue and RawData": {ua.DataSetFieldContentMaskStatusCode | ua.DataSetFieldContentMaskRawData, `"Severity":{"UaType":5,"Value":5}`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			url := memURL(t)
			es := &fakeEvents{}
			w := DataSetWriter("w", 1, "events")
			w.DataSetFieldContentMask = tc.mask
			// In the VerboseEncoding a Variant of any ValueRank has its UaType
			// (§7.2.5.4.3), which RawData has not (Table 186).
			events := severityEvents("events")
			events.DataSetMetaData.Fields[0].ValueRank = -2
			newRuntime(t, NewConfiguration([]*ua.PublishedDataSetDataType{events},
				AttachWriterGroups(brokerConnection("pub", url, "p", MappingJSON), JSONWriterGroup("wg", 1, 10*time.Millisecond, "q", w))), WithEventSource(es))
			require.Eventually(t, es.subscribed, 5*time.Second, time.Millisecond)
			es.emit(ua.MustVariant(uint16(5)))
			waitSentTo(t, url, 1)
			require.Contains(t, string(bus.sentTo(url)[0].Payload), tc.want)
		})
	}
}

// severityEvents is a PublishedDataSet of events with their Severity.
func severityEvents(name string) *ua.PublishedDataSetDataType {
	return &ua.PublishedDataSetDataType{
		Name:            name,
		DataSetMetaData: &ua.DataSetMetaDataType{Fields: []*ua.FieldMetaData{{Name: "Severity", BuiltInType: uint8(ua.TypeIDUint16), DataType: ua.NewNumericNodeID(0, 5), ValueRank: -1}}},
		DataSetSource: ua.NewExtensionObject(&ua.PublishedEventsDataType{
			EventNotifier:  ua.NewNumericNodeID(0, 2253),
			SelectedFields: []*ua.SimpleAttributeOperand{{BrowsePath: []*ua.QualifiedName{{Name: "Severity"}}, AttributeID: ua.AttributeIDValue}},
		}),
	}
}

// TestUnreadRawData: a DataSetMessage that cannot be decoded costs the readers
// that take it only: "A Subscriber can skip DataSetMessages" it does not expect
// (Part 14 §7.2.4.5.2).
func TestUnreadRawData(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	ds := NewMemoryDataSource()
	require.NoError(t, ds.Set(nodeA, int32(1)))
	require.NoError(t, ds.Set(nodeB, strings.Repeat("x", 4)))
	require.NoError(t, ds.Set(nodeC, int32(3)))
	long := PublishedDataItems("b", Var("v", nodeB, ua.TypeIDString))
	long.DataSetMetaData.Fields[0].MaxStringLength = 4
	var ws []*ua.DataSetWriterDataType
	for i, n := range []string{"a", "b", "c"} {
		w := DataSetWriter(n, uint16(i+1), n)
		w.DataSetFieldContentMask = ua.DataSetFieldContentMaskRawData
		ws = append(ws, w)
	}
	int32s := func(n string, id *ua.NodeID) *ua.PublishedDataSetDataType {
		return PublishedDataItems(n, Var("v", id, ua.TypeIDInt32))
	}
	// The reader of b knows another type; nobody reads c.
	rec := &recorder{}
	rb := DataSetReader("rb", uint16(1), 1, 2, DataSetMetaDataOf(PublishedDataItems("b", Var("v", nodeB, ua.TypeIDGUID))))
	sub := newRuntime(t, NewConfiguration(nil, AttachReaderGroups(memConnection("sub", url, nil),
		ReaderGroup("rg", DataSetReader("ra", uint16(1), 1, 1, DataSetMetaDataOf(int32s("a", nodeA))), rb))),
		WithDataSetHandler(rec.handler), WithDiscovery(DiscoveryOptions{Disabled: true}))
	require.Eventually(t, func() bool { return bus.subscribers(url) > 0 }, 10*time.Second, time.Millisecond)
	newRuntime(t, NewConfiguration([]*ua.PublishedDataSetDataType{int32s("a", nodeA), long, int32s("c", nodeC)},
		AttachWriterGroups(memConnection("pub", url, uint16(1)), WriterGroup("wg", 1, time.Hour, ws...))), WithDataSource(ds))
	require.Eventually(t, func() bool { return len(rec.dataSets()) == 1 && counters(t, sub).DecodeErrors == 1 }, 10*time.Second, time.Millisecond)
	require.Equal(t, "ra", rec.dataSets()[0].ReaderName)
	require.Equal(t, int32(1), rec.dataSets()[0].Fields[0].Value.Value.Value())
	require.Equal(t, uint64(1), counters(t, sub).DataSetMessagesReceived)
}

// TestPublisherIDTypes: "PublisherIds are only equal if they have the same
// DataTypes and equal values" (Part 14 §7.2.4.4.2 Table 154); JSON carries them
// as strings.
func TestPublisherIDTypes(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	ds := NewMemoryDataSource()
	require.NoError(t, ds.Set(nodeA, int32(1)))
	pds := PublishedDataItems("pds", Var("a", nodeA, ua.TypeIDInt32))
	rec := &recorder{}
	reader := func(name string, pub any) *ua.DataSetReaderDataType {
		return DataSetReader(name, pub, 1, 1, DataSetMetaDataOf(pds))
	}
	newRuntime(t, NewConfiguration(nil, AttachReaderGroups(memConnection("sub", url, nil), ReaderGroup("rg",
		reader("UInt16", uint16(7)), reader("Byte", byte(7)), reader("UInt32", uint32(7)), reader("UInt64", uint64(7)), reader("String", "7"), reader("any", nil)))),
		WithDataSetHandler(rec.handler), WithDiscovery(DiscoveryOptions{Disabled: true}))
	require.Eventually(t, func() bool { return bus.subscribers(url) > 0 }, 10*time.Second, time.Millisecond)
	newRuntime(t, NewConfiguration([]*ua.PublishedDataSetDataType{pds}, AttachWriterGroups(memConnection("pub", url, uint16(7)), WriterGroup("wg", 1, time.Hour, DataSetWriter("w", 1, "pds")))), WithDataSource(ds))
	require.Eventually(t, func() bool { return len(rec.dataSets()) == 2 }, 10*time.Second, time.Millisecond)
	names := []string{rec.dataSets()[0].ReaderName, rec.dataSets()[1].ReaderName}
	require.ElementsMatch(t, []string{"UInt16", "any"}, names)

	num, err := message.PublisherIDFromVariant(ua.MustVariant(uint16(7)))
	require.NoError(t, err)
	str, err := message.PublisherIDFromVariant(ua.MustVariant("7"))
	require.NoError(t, err)
	require.False(t, samePublisher(num, str, encUADP))
	require.True(t, samePublisher(num, str, encJSON))
}

// TestReservedBits: a NetworkMessage with a reserved bit is skipped and
// counted; one in DataSetFlags2 costs its DataSetMessage.
func TestReservedBits(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	pds := PublishedDataItems("pds", Var("a", nodeA, ua.TypeIDInt32))
	rec := &recorder{}
	sub := newRuntime(t, NewConfiguration(nil, AttachReaderGroups(memConnection("sub", url, nil), ReaderGroup("rg", DataSetReader("r", uint16(1), 1, 1, DataSetMetaDataOf(pds))))),
		WithDataSetHandler(rec.handler), WithDiscovery(DiscoveryOptions{Disabled: true}))
	require.Eventually(t, func() bool { return bus.subscribers(url) > 0 }, 5*time.Second, time.Millisecond)
	id, err := message.PublisherIDFromVariant(ua.MustVariant(uint16(1)))
	require.NoError(t, err)
	b, err := uadp.Encode(&message.NetworkMessage{
		Type: message.NetworkMessageDataSet, PublisherID: id,
		UADPMask:    ua.UADPNetworkMessageContentMaskPublisherID | ua.UADPNetworkMessageContentMaskGroupHeader | ua.UADPNetworkMessageContentMaskWriterGroupID | ua.UADPNetworkMessageContentMaskPayloadHeader,
		GroupHeader: message.GroupHeader{WriterGroupID: 1},
		Messages: []*message.DataSetMessage{{DataSetWriterID: 1, Valid: true, Type: message.DataSetMessageKeyFrame,
			Fields: []*message.Field{{Value: statusValue(int32(1), ua.StatusGood)}}}},
	}, nil)
	require.NoError(t, err)
	bus.inject(url, "", b)
	require.Eventually(t, func() bool { return len(rec.dataSets()) == 1 }, 10*time.Second, time.Millisecond)
	broken := append([]byte(nil), b...)
	broken[4] |= 0x80 // GroupFlags, behind UADPVersion/Flags, ExtendedFlags1 and the PublisherId
	bus.inject(url, "", broken)
	require.Eventually(t, func() bool { return counters(t, sub).DecodeErrors == 1 }, 10*time.Second, time.Millisecond)
	require.Len(t, rec.dataSets(), 1)
}

// TestPublisherIDTypeOfResponder: the ActionMetaData of a Responder is not the
// one of a PublisherId of another DataType.
func TestPublisherIDTypeOfResponder(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	resp := startReal(t, responderConfig(url, 50*time.Millisecond, ua.MessageSecurityModeNone))
	req := startReal(t, requestorConfig(url))
	waitRunning(t, resp, "Responder")
	waitRunning(t, req, "Requestor")
	waitResponder(t, resp)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	other := calcTarget()
	other.PublisherID, other.Timeout = uint32(1), time.Minute
	got := make(chan error, 1)
	go func() {
		_, err := req.DiscoverAction(ctx, other)
		got <- err
	}()
	c := req.comps[mustID(t, req, KindConnection, Root, "Requestor")].(*connection)
	require.Eventually(t, func() bool {
		req.lock()
		defer req.unlock()
		return len(c.act.waiters) == 1
	}, 5*time.Second, time.Millisecond)
	_, err := req.DiscoverAction(ctx, calcTarget())
	require.NoError(t, err)
	cancel()
	require.Error(t, <-got)
}

// TestPublisherIDTypeOfProbe: a probe for another PublisherId is none for the
// readers of a connection.
func TestPublisherIDTypeOfProbe(t *testing.T) {
	t.Parallel()
	p, err := New(nil)
	require.NoError(t, err)
	num, err := message.PublisherIDFromVariant(ua.MustVariant(uint16(7)))
	require.NoError(t, err)
	wide, err := message.PublisherIDFromVariant(ua.MustVariant(uint32(7)))
	require.NoError(t, err)
	r := &dataSetReader{running: true, hasPub: true, pub: num, cfg: &ua.DataSetReaderDataType{}, meta: probing{info: message.InformationDataSetMetaData}}
	c := &connection{rgs: []*readerGroup{{readers: []*dataSetReader{r}}}}
	nm := &message.NetworkMessage{PublisherID: wide, UADPMask: ua.UADPNetworkMessageContentMaskPublisherID, Request: &message.DiscoveryRequest{
		Layout: message.DiscoveryLayoutSpec, ProbeType: message.ProbePublisherInformation, InformationType: message.InformationDataSetMetaData}}
	now := time.Now()
	p.markProbeSeen(c, nm, now)
	require.Zero(t, r.meta.seen)
	nm.PublisherID = num
	p.markProbeSeen(c, nm, now)
	require.Equal(t, now, r.meta.seen)
}
