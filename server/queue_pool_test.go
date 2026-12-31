// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// useUp makes the shared part of the budget of srv used up, and returns what
// gives it back.
func useUp(srv *Server) func() {
	var held atomic.Int64
	n := srv.qpool.floor + srv.qpool.sharedLimit
	srv.qpool.charge(&held, n)
	return func() { srv.qpool.charge(&held, -n) }
}

// requirePool checks that the budget of srv holds what subs hold, and that
// those hold want.
func requirePool(t *testing.T, srv *Server, want int64, subs ...*Subscription) {
	t.Helper()
	var sum int64
	for _, s := range subs {
		sum += s.poolBytes.Load()
	}
	require.Equal(t, want, sum)
	require.Equal(t, want, srv.qpool.total.Load())
}

// TestQueuePool: the floor of each subscription is always free to it, the rest
// is shared, and what is given back is free again.
func TestQueuePool(t *testing.T) {
	p := newQueuePool(1600, 10)
	require.EqualValues(t, 10, p.floor)
	require.EqualValues(t, 1500, p.sharedLimit)

	var a, b atomic.Int64
	require.True(t, p.fits(0, 10))
	p.charge(&a, 10)
	require.Zero(t, p.shared.Load(), "the floor")
	p.charge(&a, 1500)
	require.EqualValues(t, 1500, p.shared.Load())
	require.EqualValues(t, 1510, p.total.Load())
	require.True(t, p.usedUp())
	require.False(t, p.fits(a.Load(), 1))
	require.True(t, p.fits(b.Load(), 10), "the floor of another")
	require.False(t, p.fits(b.Load(), 11))
	require.True(t, p.fits(a.Load(), -5))

	p.charge(&a, -1510)
	p.charge(&a, 0)
	require.Zero(t, p.shared.Load())
	require.Zero(t, p.total.Load())
	require.False(t, p.usedUp())

	q := newQueuePool(160, 0)
	require.EqualValues(t, 10, q.floor)
	require.EqualValues(t, 150, q.sharedLimit)
	require.False(t, (*queuePool)(nil).usedUp())

	var none *Subscription
	none.poolCharge(1)
	require.True(t, none.poolFits(1))
	require.True(t, NewSubscription().poolFits(1<<40), "a subscription without a server")
}

// TestWithMaxQueuedBytes: zero or a negative value selects the default, which
// ResourceUsage reports.
func TestWithMaxQueuedBytes(t *testing.T) {
	for _, n := range []int64{0, -1} {
		cfg := &serverConfig{}
		require.NoError(t, WithMaxQueuedBytes(n)(cfg))
		require.Equal(t, int64(defaultMaxQueuedBytes), cfg.queuedBytesLimit())
	}
	cfg := &serverConfig{}
	require.NoError(t, WithMaxQueuedBytes(1<<20)(cfg))
	require.EqualValues(t, 1<<20, cfg.queuedBytesLimit())

	srv := newTestServer()
	u := srv.ResourceUsage()
	require.Zero(t, u.QueuedBytes)
	require.Equal(t, int64(defaultMaxQueuedBytes), u.QueuedBytesLimit)
	used, limit := (&Server{cfg: cfg}).queuedBytes()
	require.Zero(t, used, "a server without a budget")
	require.Zero(t, limit)

	srv, err := New(WithMaxQueuedBytes(1<<20), WithMaxSubscriptions(4))
	require.NoError(t, err)
	require.EqualValues(t, 1<<20/poolFloorShare/4, srv.qpool.floor)
	require.EqualValues(t, 1<<20, srv.ResourceUsage().QueuedBytesLimit)
}

// TestQueuePool_Queues: a queue overflows as a full one does when the budget
// of the server has no room, though that of the session has.
func TestQueuePool_Queues(t *testing.T) {
	f, _ := budgetFixture(t, 1<<20)
	f.srv.qpool = newQueuePool(80_000, 1) // a floor of 5000 bytes
	r := recordLimits(f.srv)
	node := f.node("rw_string")
	item := f.add(1, node, func(mi *MonitoredItem) { mi.queueSize = 100 })
	for _, c := range []string{"a", "b", "c"} {
		f.set(node, text(300, c))
	}
	require.Len(t, f.queued(item), 3)
	requirePool(t, f.srv, 3*302*poolBytesPerField, f.sub)
	require.False(t, f.srv.qpool.usedUp())

	f.set(node, text(300, "d"))
	require.Equal(t, []any{text(300, "b"), text(300, "c"), text(300, "d")}, f.queued(item))
	f.svc.Mu.Lock()
	require.True(t, item.queue[0].Value.Status.HasOverflow())
	f.svc.Mu.Unlock()
	requireLimit(t, f.srv, r, LimitQueueOverflow, "", 1)
	requirePool(t, f.srv, 3*302*poolBytesPerField, f.sub)

	f.svc.DeleteMonitoredItem(1)
	requirePool(t, f.srv, 0, f.sub)
}

// TestQueuePool_Admission: while the budget is used up, CreateSubscription and
// the items of CreateMonitoredItems are Bad_OutOfMemory; the items take from
// the budget, and give it back when they are deleted.
func TestQueuePool_Admission(t *testing.T) {
	r := &limitRecorder{}
	srv, newSession := limitServer(t, WithMetrics(r))
	hdr, err := newSession()
	require.NoError(t, err)
	subID, err := createSubscription(srv, hdr)
	require.NoError(t, err)
	node := ua.NewNumericNodeID(0, id.ServerServerStatusCurrentTime)

	free := useUp(srv)
	_, err = createSubscription(srv, hdr)
	require.ErrorIs(t, err, ua.StatusBadOutOfMemory)
	requireLimit(t, srv, r, LimitAdmissionRejected, "", 1)
	require.Equal(t, []ua.StatusCode{ua.StatusBadOutOfMemory, ua.StatusBadOutOfMemory}, createItemsN(t, srv, hdr, subID, node, 2))
	requireLimit(t, srv, r, LimitAdmissionRejected, "", 3)
	require.Zero(t, r.total(LimitSubscriptionRejected))
	require.Zero(t, r.total(LimitMonitoredItemRejected))

	free()
	require.Equal(t, []ua.StatusCode{ua.StatusOK, ua.StatusOK}, createItemsN(t, srv, hdr, subID, node, 2))
	sub := srv.SubscriptionService.Subs[subID]
	requirePool(t, srv, 2*monitoredItemBytes, sub)
	require.EqualValues(t, 2*monitoredItemBytes, srv.ResourceUsage().QueuedBytes)
	_, err = srv.SubscriptionService.DeleteSubscriptions(context.Background(), scNone(), &ua.DeleteSubscriptionsRequest{
		RequestHeader: hdr, SubscriptionIDs: []uint32{subID},
	}, 2)
	require.NoError(t, err)
	requirePool(t, srv, 0, sub)
	_, err = createSubscription(srv, hdr)
	require.NoError(t, err)
}

// poolSub is a subscription of sess on srv that does not run.
func poolSub(srv *Server, sess *session, id uint32) *Subscription {
	sub := sessionSub(sess, id)
	sub.srv = srv.SubscriptionService
	return sub
}

// queuedMessages returns what the messages of q hold.
func queuedMessages(q *retransmissionQueue) int64 {
	q.mu.Lock()
	defer q.mu.Unlock()
	var n int64
	for _, m := range q.msgs {
		n += m.bytes
	}
	return n
}

// TestQueuePool_Retransmission: the messages kept for Republish take from the
// budget as long as they are kept, compact ones what their encoding takes, and
// a subscription keeps what it holds when it is transferred or its session
// ends.
func TestQueuePool_Retransmission(t *testing.T) {
	srv := newTestServer()
	from, to := srv.sb.NewSession(), srv.sb.NewSession()
	a, b := poolSub(srv, from, 1), poolSub(srv, from, 2)

	a.storeSentMessage(richMessage(1), nil)
	one := a.poolBytes.Load()
	var want int64
	for _, eo := range richMessage(1).NotificationData {
		want += notificationBytes(eo)
	}
	require.Equal(t, want, one)
	requirePool(t, srv, one, a, b)

	// Older messages are compact, and take less.
	for i := range keptDecoded {
		a.storeSentMessage(richMessage(uint32(i+2)), nil)
	}
	require.Less(t, a.poolBytes.Load(), (keptDecoded+1)*one)
	require.Equal(t, queuedMessages(&from.retransmission), a.poolBytes.Load())

	// An acknowledged one gives back what it held.
	held := a.poolBytes.Load()
	require.True(t, a.dropSentMessage(keptDecoded+1))
	require.False(t, a.dropSentMessage(keptDecoded+1))
	require.Equal(t, held-one, a.poolBytes.Load())

	// So does one the full queue discards.
	for i := range from.retransmission.size() {
		b.storeSentMessage(&ua.NotificationMessage{SequenceNumber: uint32(i + 1)}, nil)
	}
	require.Empty(t, a.availableSequenceNumbers())
	require.Zero(t, a.poolBytes.Load())
	require.Equal(t, queuedMessages(&from.retransmission), b.poolBytes.Load())
	requirePool(t, srv, b.poolBytes.Load(), a, b)

	// A transferred subscription, and one whose session ended, keep theirs.
	a.storeSentMessage(richMessage(100), nil)
	held = a.poolBytes.Load() + b.poolBytes.Load()
	a.Mu.Lock()
	a.moveLocked(to)
	a.Mu.Unlock()
	requirePool(t, srv, held, a, b)
	a.Mu.Lock()
	a.moveLocked(nil)
	a.Mu.Unlock()
	requirePool(t, srv, held, a, b)
	require.Equal(t, []uint32{100}, a.availableSequenceNumbers())

	// A deleted subscription gives back everything.
	a.Mu.Lock()
	a.forgetSentLocked()
	a.Mu.Unlock()
	b.Mu.Lock()
	b.forgetSentLocked()
	b.Mu.Unlock()
	requirePool(t, srv, 0, a, b)
}

// TestNotificationBytes: what NotificationData of other types, and compact
// ones, take.
func TestNotificationBytes(t *testing.T) {
	require.EqualValues(t, sentDataBytes, notificationBytes(nil))
	raw := &ua.ExtensionObject{EncodingMask: ua.ExtensionObjectBinary, RawBody: make([]byte, 100)}
	require.EqualValues(t, sentDataBytes+100, notificationBytes(raw))
	require.EqualValues(t, sentDataBytes+100, sentData{eo: raw}.bytes())
	require.EqualValues(t, sentDataBytes+7, sentData{body: make([]byte, 7)}.bytes())
	events := ua.NewExtensionObject(&ua.EventNotificationList{Events: []*ua.EventFieldList{nil, {EventFields: []*ua.Variant{ua.MustVariant(int32(1))}}}})
	require.EqualValues(t, sentDataBytes+poolBytesPerField, notificationBytes(events))
	data := ua.NewExtensionObject(&ua.DataChangeNotification{MonitoredItems: []*ua.MonitoredItemNotification{nil, {Value: DataValueFromValue(int32(1))}}})
	require.EqualValues(t, sentDataBytes+dataNotificationWeight*poolBytesPerField, notificationBytes(data))
}

// TestQueuePool_MessageLimits: while the budget is used up, a message takes at
// most pressureMessageBytes of notifications.
func TestQueuePool_MessageLimits(t *testing.T) {
	srv := newTestServer()
	sub, _ := newItemTestSub(t, srv, 1)
	sc := scNone()
	require.Equal(t, limitsFor(0, false), sub.messageLimits(sub.Session, sc))
	free := useUp(srv)
	l := sub.messageLimits(sub.Session, sc)
	require.Equal(t, pressureMessageBytes, l.total)
	require.Equal(t, limitsFor(0, false).event, l.event)
	free()
	require.Equal(t, limitsFor(0, false), sub.messageLimits(sub.Session, sc))
}

// TestDefaultMaxQueuedBytes: the default budget has room beyond the floors for
// as many monitored items as WithMaxMonitoredItems allows by default, each with
// a full queue of numbers, as the budget counts them (about 1.7 GiB).
func TestDefaultMaxQueuedBytes(t *testing.T) {
	p := newQueuePool(defaultMaxQueuedBytes, defaultMaxSubscriptions)
	full := int64(defaultMaxMonitoredItems) * (maxMonitoredItemQueueSize*dataNotificationWeight*poolBytesPerField + monitoredItemBytes)
	require.Less(t, full, p.sharedLimit)
	require.Greater(t, full, int64(1600<<20))
}
