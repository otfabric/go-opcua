// SPDX-License-Identifier: MIT

package server

import (
	"strings"
	"testing"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// queueLetters queues an event for item for each word of what: "r1" is an
// event of a ConditionRefresh, "u1" an audit event of a request before
// authentication, "x1" another audit event.
func queueLetters(item *MonitoredItem, what string) {
	for _, w := range strings.Fields(what) {
		ev := &BaseEvent{EventType: ua.NewNumericNodeID(0, id.BaseEventType)}
		switch w[0] {
		case 'u':
			ev.class = classUnauth
			ev.EventType = ua.NewNumericNodeID(0, id.AuditCreateSessionEventType)
		case 'x':
			ev.EventType = ua.NewNumericNodeID(0, id.AuditWriteUpdateEventType)
			ev.audit = true
		}
		item.Sub.queueEvent(item, &ua.EventFieldList{EventFields: []*ua.Variant{ua.MustVariant(w)}}, w[0] == 'r', ev)
	}
}

// letters are the events in the queue of item, "!" for the overflow event.
func letters(item *MonitoredItem) string {
	var got []string
	for _, e := range item.events {
		if e.overflow {
			got = append(got, "!")
			continue
		}
		got = append(got, e.ef.EventFields[0].Value().(string))
	}
	return strings.Join(got, " ")
}

// TestSetEventQueue: a new QueueSize discards the events beyond it by the
// discard policy of the item, keeps the events of a ConditionRefresh and the
// overflow event, which do not count for the size (Part 4 §5.13.1.5), marks the
// loss, and counts the audit events that are lost.
func TestSetEventQueue(t *testing.T) {
	for _, c := range []struct {
		name          string
		queue         string
		from, to      uint32
		discardOldest bool
		want          string
		auditsLost    int
	}{
		{"larger, lost before", "a r1 r2 r3 r4 b c", 2, 3, true, "! r1 r2 r3 r4 b c", 0},
		{"larger, lost before, keep oldest", "a r1 r2 r3 r4 b c", 2, 3, false, "a r1 r2 r3 r4 b !", 0},
		{"smaller", "a b r1 r2 c d", 10, 2, true, "! r1 r2 c d", 0},
		{"smaller, keep oldest", "a b r1 r2 c d", 10, 2, false, "a b r1 r2 !", 0},
		{"smaller, marked before", "a b c d", 3, 1, true, "! d", 0},
		{"smaller, marked before, keep oldest", "a b c d", 3, 1, false, "a !", 0},
		{"nothing to discard", "r1 r2 r3 a", 5, 1, true, "r1 r2 r3 a", 0},
		{"audits before authentication first", "a u1 b u2 c", 10, 3, true, "! a b c", 2},
		{"audits before authentication first, keep oldest", "a u1 b u2 c", 10, 3, false, "a b c !", 2},
		{"audit events", "x1 x2 x3", 10, 1, true, "! x3", 2},
		{"audit events, keep oldest", "x1 x2 x3", 10, 1, false, "x1 !", 2},
		{"default size", "a b", 10, 0, true, "a b", 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			srv := newTestServer()
			r := recordLimits(srv)
			_, hdr := newItemTestSub(t, srv, 1)
			item := newEventItem(t, srv, hdr, 1, c.from, c.discardOldest)
			queueLetters(item, c.queue)
			item.setEventQueue(c.to, c.discardOldest)
			require.Equal(t, c.want, letters(item))
			requireLimit(t, srv, r, LimitSecurityEventLost, "", c.auditsLost)
		})
	}
	(&MonitoredItem{}).setEventQueue(1, true) // without a subscription
}

// TestTrimQueue: a new QueueSize discards the values beyond it as if they had
// met it when they were queued, with the Overflow bit on the value after the
// gap, and none with a size of 1 (Part 4 §5.13.1.5).
func TestTrimQueue(t *testing.T) {
	for _, discardOldest := range []bool{true, false} {
		for size := uint32(1); size <= 5; size++ {
			fill := func(size uint32) *MonitoredItem {
				item := &MonitoredItem{Sub: NewSubscription(), queueSize: size, discardOldest: discardOldest}
				for i := range 5 {
					item.enqueue(&ua.MonitoredItemNotification{Value: DataValueFromValue(int32(i))})
				}
				return item
			}
			want, got := fill(size), fill(10)
			got.queueSize = size
			got.trimQueue()
			values := func(item *MonitoredItem) (out []any) {
				for _, n := range item.queue {
					out = append(out, n.Value.Value.Value(), n.Value.Status)
				}
				return out
			}
			require.Equal(t, values(want), values(got), "size %d, DiscardOldest %v", size, discardOldest)
			require.Equal(t, want.queueWeight, got.queueWeight)
		}
	}
}

// TestNewestEvent_None: a queue that holds the overflow event only has no real
// event.
func TestNewestEvent_None(t *testing.T) {
	item := &MonitoredItem{events: []queuedEvent{{overflow: true}, {refresh: true}}}
	require.Equal(t, -1, item.newestLocked())
	item.events = append(item.events, queuedEvent{}, queuedEvent{overflow: true})
	require.Equal(t, 2, item.newestLocked())
}
