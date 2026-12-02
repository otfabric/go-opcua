// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// requireSameEncoding: the message that is sent again has the UA Binary and
// the JSON encoding of the one that was sent.
func requireSameEncoding(t *testing.T, want, got *ua.NotificationMessage) {
	t.Helper()
	wb, err := ua.Encode(want)
	require.NoError(t, err)
	gb, err := ua.Encode(got)
	require.NoError(t, err)
	require.Equal(t, wb, gb)
	wj, err := ua.EncodeJSON(want)
	require.NoError(t, err)
	gj, err := ua.EncodeJSON(got)
	require.NoError(t, err)
	require.JSONEq(t, string(wj), string(gj))
}

// richMessage is a message with data changes and events of many types.
func richMessage(seq uint32) *ua.NotificationMessage {
	now := time.Date(2026, 12, 2, 10, 11, 12, 123456789, time.UTC)
	values := []any{
		true, int8(-1), byte(2), int16(-3), uint16(4), int32(-5), uint32(6), int64(-7), uint64(8),
		float32(1.5), 2.25, "text", now, []byte{1, 2, 3}, ua.NewStringNodeID(2, "n"),
		ua.NewNumericExpandedNodeID(3, 4), ua.StatusBadNodeIDUnknown,
		&ua.QualifiedName{NamespaceIndex: 1, Name: "q"}, &ua.LocalizedText{Locale: "en", Text: "t", EncodingMask: ua.LocalizedTextLocale | ua.LocalizedTextText},
		ua.NewExtensionObject(&ua.Range{Low: 1, High: 2}), []int32{1, 2, 3}, []string{"a", ""},
		[][]int32{{1, 2}, {3, 4}}, &ua.GUID{Data1: 1, Data4: []byte{1, 2, 3, 4, 5, 6, 7, 8}},
	}
	var items []*ua.MonitoredItemNotification
	for i, v := range values {
		items = append(items, &ua.MonitoredItemNotification{ClientHandle: uint32(i), Value: &ua.DataValue{
			EncodingMask: ua.DataValueValue | ua.DataValueSourceTimestamp | ua.DataValueServerTimestamp |
				ua.DataValueSourcePicoseconds | ua.DataValueStatusCode,
			Value: ua.MustVariant(v), Status: ua.StatusUncertain, SourceTimestamp: now, ServerTimestamp: now,
			SourcePicoseconds: 7,
		}})
	}
	items = append(items, &ua.MonitoredItemNotification{ClientHandle: 99, Value: &ua.DataValue{
		EncodingMask: ua.DataValueStatusCode, Status: ua.StatusBadUserAccessDenied,
	}})
	events := []*ua.EventFieldList{
		{ClientHandle: 1, EventFields: []*ua.Variant{ua.MustVariant([]byte("id")), ua.MustVariant("msg"), ua.MustVariant(uint16(500)), ua.MustVariant(now), {}}},
		{ClientHandle: 2, EventFields: []*ua.Variant{}},
	}
	return &ua.NotificationMessage{SequenceNumber: seq, PublishTime: now, NotificationData: []*ua.ExtensionObject{
		ua.NewExtensionObject(&ua.DataChangeNotification{MonitoredItems: items, DiagnosticInfos: []*ua.DiagnosticInfo{}}),
		ua.NewExtensionObject(&ua.EventNotificationList{Events: events}),
	}}
}

// compacted returns msg as the queue keeps it once it is compact.
func compacted(msg *ua.NotificationMessage) sentMessage {
	return sentMessage{seq: msg.SequenceNumber, publishTime: msg.PublishTime, data: compactData(msg)}
}

// TestRetransmissionQueue_CompactEncoding: a compact message is sent again
// with the encoding it was sent with.
func TestRetransmissionQueue_CompactEncoding(t *testing.T) {
	msg := richMessage(7)
	m := compacted(msg)
	require.Nil(t, m.data[0].eo)
	require.NotNil(t, m.data[0].body)
	require.True(t, m.data[1].events)
	got := m.message()
	require.NotSame(t, msg, got)
	require.IsType(t, &ua.DataChangeNotification{}, got.NotificationData[0].Value)
	require.IsType(t, &ua.EventNotificationList{}, got.NotificationData[1].Value)
	requireSameEncoding(t, msg, got)

	for _, msg := range []*ua.NotificationMessage{
		{SequenceNumber: 1},
		{SequenceNumber: 2, NotificationData: []*ua.ExtensionObject{}},
	} {
		got := compacted(msg).message()
		require.Equal(t, msg, got)
		requireSameEncoding(t, msg, got)
	}
}

// TestRetransmissionQueue_CompactKeepsObjects: an object that is not a data
// change or event list, or that cannot be encoded, is kept as it was sent.
func TestRetransmissionQueue_CompactKeepsObjects(t *testing.T) {
	deep := &ua.DiagnosticInfo{}
	for range ua.MaxBinaryNestingDepth + 1 {
		deep = &ua.DiagnosticInfo{EncodingMask: ua.DiagnosticInfoInnerDiagnosticInfo, InnerDiagnosticInfo: deep}
	}
	unencodable := ua.NewExtensionObject(&ua.DataChangeNotification{DiagnosticInfos: []*ua.DiagnosticInfo{deep}})
	_, err := ua.Encode(unencodable.Value)
	require.Error(t, err, "the encoder refuses it")
	xml := ua.XMLElement("<a/>")
	keep := []*ua.ExtensionObject{
		nil,
		ua.NewExtensionObject(&ua.StatusChangeNotification{Status: ua.StatusBadTimeout}),
		ua.NewExtensionObject(&xml),
		{TypeID: ua.NewTwoByteExpandedNodeID(1), EncodingMask: ua.ExtensionObjectBinary, Value: (*ua.DataChangeNotification)(nil)},
		{TypeID: ua.NewTwoByteExpandedNodeID(1), EncodingMask: ua.ExtensionObjectBinary, Value: (*ua.EventNotificationList)(nil)},
		unencodable,
	}
	msg := &ua.NotificationMessage{SequenceNumber: 3, NotificationData: keep}
	got := compacted(msg).message()
	for i, eo := range keep {
		require.Same(t, eo, got.NotificationData[i], "object %d", i)
	}
}

// TestRetransmissionQueue_Compact: the messages older than the keptDecoded
// newest ones of the queue are compact; all stay available, in order.
func TestRetransmissionQueue_Compact(t *testing.T) {
	sess := newTestServer().sb.NewSession()
	a, b := sessionSub(sess, 1), sessionSub(sess, 2)
	var sent []*ua.NotificationMessage
	for seq := range uint32(keptDecoded + 3) {
		msg := richMessage(seq + 1)
		sent = append(sent, msg)
		if seq%2 == 0 {
			a.storeSentMessage(msg, nil)
		} else {
			b.storeSentMessage(msg, nil)
		}
	}
	q := &sess.retransmission
	require.Len(t, q.msgs, keptDecoded+3)
	for i, m := range q.msgs {
		require.Equal(t, i < 3, m.msg == nil, "message %d", i)
		require.False(t, m.compacting)
	}
	require.Equal(t, []uint32{1, 3, 5, 7, 9, 11, 13}, a.availableSequenceNumbers())
	require.Equal(t, []uint32{2, 4, 6, 8, 10, 12}, b.availableSequenceNumbers())
	for i, msg := range sent {
		sub := a
		if i%2 == 1 {
			sub = b
		}
		m, ok := sub.sentMessage(msg.SequenceNumber)
		require.True(t, ok)
		requireSameEncoding(t, msg, m.message())
		if i >= 3 {
			require.Same(t, msg, m.message(), "kept as it was sent")
		}
	}
}

// TestRetransmissionQueue_CompactMoved: a message that leaves the queue while
// it is encoded stays as it is; the queue it went to compacts it.
func TestRetransmissionQueue_CompactMoved(t *testing.T) {
	srv := newTestServer()
	from, to := srv.sb.NewSession(), srv.sb.NewSession()
	moved, gone := sessionSub(from, 1), sessionSub(from, 2)
	first, second := richMessage(1), richMessage(1)
	from.retransmission.add(newSentMessage(moved, first, nil))
	from.retransmission.add(newSentMessage(gone, second, nil))
	for seq := range uint32(keptDecoded - 1) {
		from.retransmission.add(newSentMessage(gone, &ua.NotificationMessage{SequenceNumber: seq + 2}, nil))
	}
	old := from.retransmission.takeOld()
	require.Equal(t, []*ua.NotificationMessage{first}, old)
	require.Empty(t, from.retransmission.takeOld(), "being encoded")

	moved.Mu.Lock()
	moved.moveLocked(to)
	moved.Mu.Unlock()
	from.retransmission.putCompact(first, compactData(first))
	require.Same(t, first, to.retransmission.msgs[0].msg, "it left the queue")
	require.False(t, to.retransmission.msgs[0].compacting)

	for seq := range uint32(keptDecoded) {
		moved.storeSentMessage(&ua.NotificationMessage{SequenceNumber: seq + 2}, nil)
	}
	require.Nil(t, to.retransmission.msgs[0].msg, "compact in the queue it went to")
	m, ok := moved.sentMessage(1)
	require.True(t, ok)
	requireSameEncoding(t, first, m.message())
}

// TestKeptItems: a value item that follows a value of it is kept once, which
// checks the same access rights in the same order.
func TestKeptItems(t *testing.T) {
	a, b := &MonitoredItem{}, &MonitoredItem{}
	ev := &BaseEvent{}
	sent := []sentItem{{item: a}, {item: a}, {item: a, event: ev}, {item: a, event: ev}, {item: a}, {item: b}, {item: b}, {item: a}}
	got := keptItems(sent)
	require.Equal(t, []sentItem{{item: a}, {item: a, event: ev}, {item: a, event: ev}, {item: a}, {item: b}, {item: a}}, got)
	require.Equal(t, len(got), cap(got))
	require.Nil(t, keptItems(nil))
	require.Nil(t, keptItems([]sentItem{}))
}

// TestRepublish_AccessRightsCompact: the access rights are checked again
// when a compact message is sent again.
func TestRepublish_AccessRightsCompact(t *testing.T) {
	f, ac := accessFixture(t)
	svc := f.srv.SubscriptionService
	svc.Subs[f.sub.ID] = f.sub
	node := f.node("rw_int32")
	f.add(1, node, nil)
	republish := func(seq uint32) (*ua.NotificationMessage, ua.StatusCode) {
		resp, err := svc.Republish(context.Background(), nil, &ua.RepublishRequest{
			RequestHeader:  &ua.RequestHeader{AuthenticationToken: f.sub.Session.AuthTokenID},
			SubscriptionID: f.sub.ID, RetransmitSequenceNumber: seq,
		}, 1)
		require.NoError(t, err)
		r := resp.(*ua.RepublishResponse)
		return r.NotificationMessage, r.ResponseHeader.ServiceResult
	}
	f.set(node, int32(1))
	out, from, _ := f.svc.drainReadable(f.sub.ID, 0, messageLimits{})
	require.Len(t, out, 1)
	msg := &ua.NotificationMessage{SequenceNumber: 1, PublishTime: time.Now(), NotificationData: []*ua.ExtensionObject{
		ua.NewExtensionObject(&ua.DataChangeNotification{MonitoredItems: out}),
	}}
	f.sub.storeSentMessage(msg, sentValues(out, from))
	for seq := range uint32(keptDecoded) {
		f.sub.storeSentMessage(&ua.NotificationMessage{SequenceNumber: seq + 2}, nil)
	}
	m, ok := f.sub.sentMessage(1)
	require.True(t, ok)
	require.Nil(t, m.msg, "compact")

	got, status := republish(1)
	require.Equal(t, ua.StatusOK, status)
	requireSameEncoding(t, msg, got)

	ac.set(ua.StatusBadUserAccessDenied)
	_, status = republish(1)
	require.Equal(t, ua.StatusBadMessageNotAvailable, status)
	ac.set(ua.StatusOK)
	_, status = republish(1)
	require.Equal(t, ua.StatusBadMessageNotAvailable, status, "it is gone")
	_, status = republish(2)
	require.Equal(t, ua.StatusOK, status)
}
