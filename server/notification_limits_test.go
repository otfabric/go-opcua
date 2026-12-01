// SPDX-License-Identifier: MIT

package server

import (
	"math"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uacp"
)

// TestNotificationMessageLimit: a NotificationMessage has a bounded number of
// bytes; the rest follows with MoreNotifications. Part 4 §5.14.5.2.
func TestNotificationMessageLimit(t *testing.T) {
	runMove(t, func(f *moveFixture, begin time.Time) {
		f.srv.eventItems.register(2, &EventMonitoredItem{SelectClauses: []*ua.SimpleAttributeOperand{
			{BrowsePath: []*ua.QualifiedName{{Name: "Comment"}}, AttributeID: ua.AttributeIDValue},
		}})
		comment := ua.MustVariant(ua.NewLocalizedText(strings.Repeat("x", 60_000)))
		for range 40 {
			f.srv.emitEvent(ua.NewNumericNodeID(0, id.Server), &BaseEvent{
				EventType: ua.NewNumericNodeID(0, id.BaseEventType), Fields: map[string]*ua.Variant{"Comment": comment},
			}, false)
		}
		f.items.set(f.node, int32(7))
		for id := range uint32(5) {
			f.publish(f.from, id)
		}
		f.at(begin, 150)
		var events, values, messages int
		for id := range uint32(5) {
			msg := f.got(id)
			if msg == nil {
				break
			}
			messages++
			size := 0
			for _, eo := range msg.NotificationData {
				b, err := eo.Encode()
				require.NoError(t, err)
				size += len(b)
				switch n := eo.Value.(type) {
				case *ua.DataChangeNotification:
					values += len(n.MonitoredItems)
				case *ua.EventNotificationList:
					events += len(n.Events)
				}
			}
			require.LessOrEqual(t, size, maxNotificationBytes)
			require.Equal(t, events < 40, f.resp[id].(*ua.PublishResponse).MoreNotifications)
		}
		require.Equal(t, 40, events)
		require.Equal(t, 1, values)
		require.Equal(t, 3, messages)

		// What the client takes is what it gets.
		f.from.maxResponse = 100_000
		for range 3 {
			f.srv.emitEvent(ua.NewNumericNodeID(0, id.Server), &BaseEvent{
				EventType: ua.NewNumericNodeID(0, id.BaseEventType), Fields: map[string]*ua.Variant{"Comment": comment},
			}, false)
		}
		f.at(begin, 350)
		for id := uint32(3); id < 5; id++ {
			require.Len(t, f.got(id).NotificationData[0].Value.(*ua.EventNotificationList).Events, 1)
		}
	})
}

// TestNotificationMessageLimit_Values: so have the values of the data items, of
// which the first is always in the message.
func TestNotificationMessageLimit_Values(t *testing.T) {
	f := newSamplerFixture(t)
	node := f.node("rw_int32")
	for i := range uint32(3) {
		item := f.add(i+1, node, nil)
		item.queue = append(item.queue, &ua.MonitoredItemNotification{Value: &ua.DataValue{Value: ua.MustVariant(make([]byte, 1000))}}, &ua.MonitoredItemNotification{})
	}
	take := func(total int) int {
		out, from, more := f.svc.drain(1, 0, messageLimits{total: total})
		require.Len(t, from, len(out))
		require.Equal(t, f.svc.PendingReportableNotifications(1), more)
		return len(out)
	}
	require.Equal(t, 1, take(10))
	require.Equal(t, 3, take(1200))
	require.Equal(t, 2, take(2000))
}

// TestMessageLimits: the limits are those of the client.
func TestMessageLimits(t *testing.T) {
	require.Equal(t, messageLimits{total: maxNotificationBytes, event: uacp.DefaultMaxMessageSize - 16<<10}, limitsFor(0, false))
	require.Equal(t, messageLimits{total: 6144, event: 6144}, limitsFor(8192, false))
	require.Equal(t, messageLimits{total: 768, event: 768}, limitsFor(8192, true))
	require.Equal(t, messageLimits{total: maxNotificationBytes, event: 100<<20 - 16<<10}, limitsFor(100<<20, false))

	srv := newTestServer()
	sub, _ := newItemTestSub(t, srv, 1)
	sc := scNone()
	sess := sub.Session
	require.Equal(t, limitsFor(0, false), sub.messageLimits(sess, sc))
	sess.maxResponse = 50_000
	require.Equal(t, limitsFor(50_000, false), sub.messageLimits(sess, sc))

	conn := helloConn(t, 40_000, 2)
	srv.cb.addWriter(sc, newChannelWriter(sc, conn, nil, 0, 0))
	chunks := 2 * int(conn.SendBufSize()) / 4 * 3
	require.Equal(t, limitsFor(min(40_000, chunks), false), sub.messageLimits(sess, sc))
	sess.maxResponse = 0
	require.Equal(t, limitsFor(min(40_000, chunks), false), sub.messageLimits(sess, sc))
	sess.maxResponse = 1000
	require.Equal(t, limitsFor(1000, false), sub.messageLimits(sess, sc))
}

// helloConn returns the connection of a server to a client with the limits
// given in its Hello.
func helloConn(t *testing.T, maxMessageSize, maxChunkCount uint32) *uacp.Conn {
	t.Helper()
	l, err := uacp.Listen(t.Context(), "opc.tcp://127.0.0.1:0", nil)
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = l.Close() })
	accepted := make(chan *uacp.Conn, 1)
	go func() {
		c, _ := l.Accept(t.Context())
		accepted <- c
	}()
	_, port, err := net.SplitHostPort(l.Addr().String())
	require.NoError(t, err)
	d := &uacp.Dialer{ClientACK: &uacp.Acknowledge{ReceiveBufSize: 8192, SendBufSize: 8192, MaxMessageSize: maxMessageSize, MaxChunkCount: maxChunkCount}}
	c, err := d.Dial(t.Context(), "opc.tcp://127.0.0.1:"+port)
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = c.Close() })
	conn := <-accepted
	require.NotNil(t, conn)
	cleanup.Register(t, func() { _ = conn.Close() })
	return conn
}

// TestLargeEvent: an event that is too large for its client loses its largest
// fields (Part 4 §7.22.3: "the event field shall contain a StatusCode that
// indicates the reason for the unavailability").
func TestLargeEvent(t *testing.T) {
	srv := newTestServer()
	sub, hdr := newItemTestSub(t, srv, 1)
	item := newEventItem(t, srv, hdr, 1, 10, true)
	large := ua.MustVariant(strings.Repeat("x", 3<<20))
	ef := &ua.EventFieldList{ClientHandle: 1, EventFields: []*ua.Variant{ua.MustVariant("a"), large, ua.MustVariant("b"), large}}
	sub.queueEvent(item, ef, false, nil)
	evs, _, more := sub.takeEvents(math.MaxInt, limitsFor(0, false), 0)
	require.False(t, more)
	require.Len(t, evs, 1)
	refused := ua.MustVariant(ua.StatusBadResponseTooLarge)
	require.Equal(t, []*ua.Variant{ua.MustVariant("a"), refused, ua.MustVariant("b"), refused}, evs[0].EventFields)
	require.Equal(t, large, ef.EventFields[1], "the event of the others is as it was")
	require.Less(t, eventSize(messageLimits{event: 4 << 20}.fit(ef)), 4<<20)
	require.Equal(t, large, messageLimits{event: 4 << 20}.fit(ef).EventFields[3])
	require.Same(t, ef, messageLimits{}.fit(ef))
}

// TestValueSize: the sizes are about those of the binary encoding.
func TestValueSize(t *testing.T) {
	now := time.Now()
	for _, v := range []any{
		nil, true, int8(1), uint16(2), int64(3), float32(1), 2.5, "text", []byte{1, 2, 3}, now,
		ua.NewLocalizedTextWithLocale("text", "en"), (*ua.LocalizedText)(nil), ua.XMLElement("<a/>"),
		ua.NewStringNodeID(1, "node"), (*ua.NodeID)(nil), &ua.QualifiedName{Name: "name"}, ua.StatusBad,
		[]string{"a", "bc"}, []int32{1, 2}, []time.Time{now}, [][]int32{{1, 2}, {3, 4}}, [][]byte{{1}},
		[]*ua.LocalizedText{ua.NewLocalizedText("a")}, []*ua.Variant{ua.MustVariant("x"), ua.MustVariant(int32(1))},
		ua.NewExtensionObject(&ua.Argument{Name: "a"}),
	} {
		x, err := ua.NewVariant(v)
		if err != nil {
			continue
		}
		b, err := x.Encode()
		require.NoError(t, err)
		require.InDelta(t, len(b), variantSize(x), 24, "%T", v)
	}
	require.Equal(t, 1, variantSize(nil))
	require.Equal(t, 1, valueSize((*ua.LocalizedText)(nil), 0))
	require.Equal(t, 1, valueSize((*ua.NodeID)(nil), 0))
	require.Zero(t, valueSize(make(chan int), 0))
	require.Positive(t, valueSize(ua.MustVariant("x"), maxValueDepth))
}
