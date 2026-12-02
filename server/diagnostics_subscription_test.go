// SPDX-License-Identifier: MIT

package server

import (
	"math"
	"testing"

	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// TestDiagnostics_DiscardedMessages: DiscardedMessageCount is "the number of
// messages that were discarded before they were acknowledged" (Part 5 §12.15):
// by an overflow of the retransmission queue (Part 4 §5.14.1.1), also that of
// another subscription of the session. A message the session may not receive
// any more is in TestEventAccess_ReceiveEvents.
func TestDiagnostics_DiscardedMessages(t *testing.T) {
	srv := newTestServer()
	r := recordLimits(srv)
	svc, a, _ := newTestSubscription(srv)
	b := sessionSub(a.Session, a.ID+1)
	b.srv = svc
	srv.diag.subCounters(a.ID)
	srv.diag.subCounters(b.ID)
	discarded := func(sub *Subscription) uint32 {
		return srv.diag.subscriptionDiagnostics(sub).DiscardedMessageCount
	}
	size := a.Session.retransmission.size()
	sendSeqs(a, 1, 2, 3)
	require.True(t, a.dropSentMessage(1), "acknowledged")
	for i := range size - 2 {
		sendSeqs(b, uint32(i+1))
	}
	require.Zero(t, discarded(a))
	sendSeqs(b, 1000)
	require.Equal(t, uint32(1), discarded(a))
	require.Zero(t, discarded(b))
	sendSeqs(b, 1001, 1002)
	require.Equal(t, uint32(2), discarded(a))
	require.Equal(t, uint32(1), discarded(b))
	require.Equal(t, uint32(size), srv.diag.subscriptionDiagnostics(b).UnacknowledgedMessageCount)

	// A transfer to a session whose queue is full.
	other := srv.sb.NewSession()
	c := sessionSub(other, a.ID+2)
	for i := range size {
		sendSeqs(c, uint32(i+1))
	}
	b.Mu.Lock()
	b.moveLocked(other)
	b.Mu.Unlock()
	require.Equal(t, uint32(1+size), discarded(b), "they were sent before those of the other session")
	requireLimit(t, srv, r, LimitRetransmissionDiscarded, "", 3+size)

	// Not while diagnostics are disabled; enabling resets.
	srv.SetServerDiagnosticsEnabled(false)
	sendSeqs(b, 5001)
	require.Equal(t, uint32(1+size), discarded(b))
	srv.SetServerDiagnosticsEnabled(true)
	require.Zero(t, discarded(b))
}

// TestDiagnostics_SubscriptionStates: LatePublishRequestCount and
// CurrentKeepAliveCount count the entries of the LATE and the KEEPALIVE state
// (Part 5 §12.15).
func TestDiagnostics_SubscriptionStates(t *testing.T) {
	srv := newTestServer()
	_, sub, _ := newTestSubscription(srv)
	srv.diag.subCounters(sub.ID)
	for _, st := range []publishState{publishNormal, publishKeepAlive, publishKeepAlive, publishLate, publishLate,
		publishKeepAlive, publishLate, publishNormal, publishLate} {
		sub.enter(st)
	}
	d := srv.diag.subscriptionDiagnostics(sub)
	require.Equal(t, uint32(3), d.LatePublishRequestCount)
	require.Equal(t, uint32(2), d.CurrentKeepAliveCount)

	// The sequence number rolls over to 1 (Part 4 §5.14.1.1).
	sub.seq.Store(math.MaxUint32)
	require.Equal(t, uint32(1), srv.diag.subscriptionDiagnostics(sub).NextSequenceNumber)

	// A subscription without counters, without a server.
	srv.diag.pruneSubCounters(nil)
	sub.enter(publishNormal)
	sub.enter(publishLate)
	srv.diag = nil
	sub.countDiscarded()
	(&Subscription{}).countDiscarded()
	(&Subscription{srv: &SubscriptionService{}}).countDiscarded()
	(*Subscription)(nil).countDiscarded()
}

// TestDiagnostics_QueueOverflows: MonitoringQueueOverflowCount is "the number
// of DataValue Notifications that have been discarded [...] when the queue
// size of a MonitoredItem is greater than one", EventQueueOverflowCount "the
// number of times a monitored item in the subscription has generated an Event
// of type EventQueueOverflowEventType" (Part 5 §12.15).
func TestDiagnostics_QueueOverflows(t *testing.T) {
	srv := newTestServer()
	r := recordLimits(srv)
	_, sub, _ := newTestSubscription(srv)
	srv.diag.subCounters(sub.ID)
	diag := func() *ua.SubscriptionDiagnosticsDataType { return srv.diag.subscriptionDiagnostics(sub) }
	item := func(size uint32, oldest bool) *MonitoredItem {
		return &MonitoredItem{Sub: sub, queueSize: size, discardOldest: oldest, evQueueSize: size, evDiscardOldest: oldest}
	}
	queue := func(m *MonitoredItem, n int) {
		for i := range n {
			m.enqueue(&ua.MonitoredItemNotification{Value: DataValueFromValue(int32(i))})
		}
	}
	queue(item(1, true), 5)
	require.Zero(t, diag().MonitoringQueueOverflowCount, "a queue size of one")
	queue(item(2, true), 5)
	require.Equal(t, uint32(3), diag().MonitoringQueueOverflowCount)
	queue(item(2, false), 3)
	require.Equal(t, uint32(4), diag().MonitoringQueueOverflowCount)

	for _, oldest := range []bool{true, false} {
		m := item(2, oldest)
		for range 5 {
			sub.queueEvent(m, &ua.EventFieldList{}, false, &BaseEvent{})
		}
	}
	require.Equal(t, uint32(2), diag().EventQueueOverflowCount, "one event of a queue, whatever it has lost")
	requireLimit(t, srv, r, LimitQueueOverflow, "", 4+2)
}
