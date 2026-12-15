// SPDX-License-Identifier: MIT

package opcua

import (
	"context"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"

	"github.com/otfabric/go-opcua/ua"
)

// DeliveryPolicy is how the client hands the notifications of a Subscription
// to the channel the application gave [Client.Subscribe]. It is chosen with
// [SubscriptionParameters].Delivery when the subscription is created and does
// not change after that.
//
// Whatever the policy, the client processes the Publish responses as it
// receives them: it acknowledges each NotificationMessage with the next
// Publish request, tracks the sequence numbers and fills a gap with Republish
// (OPC 10000-4 §5.14.5, §5.14.6). It queues the notifications of each
// subscription for one goroutine of the subscription, which decodes them and
// hands them to the channel in the order they were received: a consumer that
// does not keep up holds up only its own subscription. A notification that a
// delivery queue drops is lost in the client only: the server is not told,
// nothing is republished for it, and it is not reported as a lost
// NotificationMessage.
type DeliveryPolicy uint8

const (
	// DeliveryBlock, the default, never drops a notification in the client.
	// Its queue holds DeliveryQueueSize NotificationMessages (by default
	// four times the headroom below), and keeps a headroom for those that
	// can still arrive once the server is asked to stop: two per Publish
	// request the client may keep outstanding ([MaxPublishRequests]), one
	// for a Republish and one more. When the free room falls below the
	// headroom, the client suspends the publishing of the subscription on
	// the server (SetPublishingMode, OPC 10000-4 §5.14.4); when the queue
	// has drained to half of the room above the headroom, it enables it
	// again, unless the application disabled it with SetPublishingMode.
	// While publishing is suspended the monitored items of the server keep
	// sampling into their queues, which may overflow there, under the rules
	// of the specification (not always signalled: a queue of size one
	// replaces its value). The delivery is lossless in the client, not end
	// to end.
	//
	// If the queue fills nevertheless (the server did not stop in time, or
	// refused), the delivery of the subscription fails: what is queued and
	// what arrives later is discarded and counted, the failure is reported
	// ([Subscription.DeliveryState], [DeliveryStats].Failures,
	// [WithDeliveryHandler]), and the subscription is deleted on the server.
	// The application creates it again.
	DeliveryBlock DeliveryPolicy = iota

	// DeliveryDropNewest queues up to DeliveryQueueSize notifications. A
	// notification that does not fit is dropped and counted.
	DeliveryDropNewest

	// DeliveryDropOldest is DeliveryDropNewest, except that a notification
	// that does not fit takes the place of the oldest one in the queue, which
	// is dropped and counted.
	DeliveryDropOldest
)

// String returns the name of the policy.
func (p DeliveryPolicy) String() string {
	switch p {
	case DeliveryBlock:
		return "DeliveryBlock"
	case DeliveryDropNewest:
		return "DeliveryDropNewest"
	case DeliveryDropOldest:
		return "DeliveryDropOldest"
	default:
		return fmt.Sprintf("DeliveryPolicy(%d)", uint8(p))
	}
}

// DeliveryState is the state of the delivery of a subscription with
// [DeliveryBlock], see [Subscription.DeliveryState].
type DeliveryState uint8

const (
	// DeliveryActive: notifications are queued and delivered.
	DeliveryActive DeliveryState = iota
	// DeliverySuspended: the queue is short of its headroom, and the client
	// suspends the publishing of the subscription on the server.
	DeliverySuspended
	// DeliveryFailed: the queue filled; the subscription is deleted and
	// delivers nothing more. This state is final.
	DeliveryFailed
)

// String returns the name of the state.
func (s DeliveryState) String() string {
	switch s {
	case DeliveryActive:
		return "DeliveryActive"
	case DeliverySuspended:
		return "DeliverySuspended"
	case DeliveryFailed:
		return "DeliveryFailed"
	default:
		return fmt.Sprintf("DeliveryState(%d)", uint8(s))
	}
}

// DeliveryEvent reports a change of the [DeliveryState] of a subscription,
// see [WithDeliveryHandler].
type DeliveryEvent struct {
	SubscriptionID uint32
	State          DeliveryState
	// Queued is the number of notifications queued when the state changed.
	Queued int
	// Discarded is DeliveryStats.Discarded when the state changed.
	Discarded uint64
}

// DeliveryStats describes the delivery of the notifications of a
// Subscription to its channel, see [Subscription.DeliveryStats]. The
// counters only grow; Queued is the current value.
type DeliveryStats struct {
	// Policy and QueueSize are the delivery the subscription was created with;
	// with DeliveryBlock QueueSize counts NotificationMessages, otherwise
	// notifications.
	Policy    DeliveryPolicy
	QueueSize int

	// Queued is the number of notifications in the queue now, not counting
	// one that is being handed to the channel. With DeliveryBlock it counts
	// notifications too, not the NotificationMessages of QueueSize.
	Queued int

	// Delivered is the number of notifications the channel has taken.
	Delivered uint64

	// Dropped is the number of notifications the overflow policy dropped
	// because the queue was full. With DeliveryBlock it counts the error
	// notifications that a later error replaced before the channel took
	// them: one error at a time waits in a place of its own.
	Dropped uint64

	// Discarded is the number of notifications that were not delivered
	// because the subscription was cancelled, the client was closed, the
	// channel was closed (a send on it panicked) or the delivery failed
	// before the channel took them.
	Discarded uint64

	// Suspensions is the number of times the client suspended the
	// publishing of the subscription (DeliveryBlock).
	Suspensions uint64

	// Failures is 1 once the delivery failed (DeliveryBlock), else 0.
	Failures uint64
}

// deliveryHeadroom returns the headroom of a DeliveryBlock queue, in
// NotificationMessages: one per outstanding Publish request and per message
// held while a gap is filled (at most one more than the outstanding Publish
// requests), one for a Republish under way and one more.
func (cfg *Config) deliveryHeadroom() int {
	return 2*cfg.publishRequestBound() + 2
}

// checkDelivery returns an error unless the delivery of p is one the client
// supports: a queue that drops needs a positive size, and a DeliveryBlock
// queue with a size must be larger than its headroom.
func (p *SubscriptionParameters) checkDelivery(headroom int) error {
	switch p.Delivery {
	case DeliveryBlock:
		if p.DeliveryQueueSize != 0 && p.DeliveryQueueSize <= headroom {
			return fmt.Errorf("opcua: SubscriptionParameters: DeliveryQueueSize %d of DeliveryBlock must be larger than its headroom of %d NotificationMessages", p.DeliveryQueueSize, headroom)
		}
		return nil
	case DeliveryDropNewest, DeliveryDropOldest:
		if p.DeliveryQueueSize <= 0 {
			return fmt.Errorf("opcua: SubscriptionParameters: %v needs a positive DeliveryQueueSize, not %d", p.Delivery, p.DeliveryQueueSize)
		}
		return nil
	default:
		return fmt.Errorf("opcua: SubscriptionParameters: unknown %v", p.Delivery)
	}
}

// entry is what a delivery queue holds: the notifications of one
// NotificationMessage with DeliveryBlock, one notification otherwise.
type entry struct {
	one  *PublishNotificationData
	many []*PublishNotificationData
}

func (e entry) len() int {
	if e.one != nil {
		return 1
	}
	return len(e.many)
}

// deliveryQueue holds the notifications of a Subscription for its channel
// and hands them over on a goroutine of its own, which decodes them first.
type deliveryQueue struct {
	sub    *Subscription
	policy DeliveryPolicy
	size   int // entries
	// headroom and lowWater are those of DeliveryBlock, in entries: the
	// publishing is suspended when fewer than headroom places are free, and
	// enabled again when at most lowWater entries are queued.
	headroom, lowWater int

	// mu guards the ring buf, items, errSlot, stopped, failed and warned.
	// The queue holds the n entries from buf[head] on, oldest first; buf
	// grows up to size as it is needed. items counts their notifications.
	mu      sync.Mutex
	buf     []entry
	head, n int
	items   int
	errSlot *PublishNotificationData // DeliveryBlock: the error that waits
	stopped bool                     // nothing is delivered any more
	failed  bool                     // DeliveryBlock: the queue filled
	warned  bool                     // the first drop was logged

	// suspended is set while the client wants the publishing of the
	// subscription suspended; changed under mu.
	suspended atomic.Bool

	wake chan struct{} // a notification was queued
	done chan struct{} // closed when the goroutine has ended

	delivered, dropped, discarded, suspensions atomic.Uint64
}

func newDeliveryQueue(sub *Subscription, policy DeliveryPolicy, size, headroom int) *deliveryQueue {
	q := &deliveryQueue{
		sub:    sub,
		policy: policy,
		size:   size,
		wake:   make(chan struct{}, 1),
		done:   make(chan struct{}),
	}
	if policy == DeliveryBlock {
		if q.size == 0 {
			q.size = 4 * headroom
		}
		q.headroom, q.lowWater = headroom, (q.size-headroom)/2
	}
	return q
}

// push queues the notifications of one NotificationMessage. It never
// blocks and never waits for the channel.
func (q *deliveryQueue) push(items []*PublishNotificationData) {
	if len(items) == 0 {
		return // a keep-alive: nothing to deliver
	}
	if q.policy == DeliveryBlock {
		q.pushBlock(items)
		return
	}
	for _, d := range items {
		q.pushDrop(d)
	}
}

// pushBlock queues the notifications of one NotificationMessage with
// DeliveryBlock, suspends the publishing when the headroom is reached and
// fails the delivery when the queue is full.
func (q *deliveryQueue) pushBlock(items []*PublishNotificationData) {
	q.mu.Lock()
	if q.stopped {
		q.mu.Unlock()
		q.discarded.Add(uint64(len(items)))
		return
	}
	if q.n >= q.size {
		n := q.items + len(items)
		if q.errSlot != nil {
			n++
		}
		q.buf, q.head, q.n, q.items, q.errSlot = nil, 0, 0, 0, nil
		q.stopped, q.failed = true, true
		q.suspended.Store(false)
		q.discarded.Add(uint64(n))
		// Reported under mu: the events of the queue keep their order.
		q.sub.reportDelivery(DeliveryFailed, 0)
		q.mu.Unlock()
		q.sub.deliveryFailed()
		return
	}
	q.put(entry{many: items})
	q.items += len(items)
	// Suspended while the free room still holds the headroom: every
	// message that can still arrive fits.
	if !q.suspended.Load() && q.size-q.n <= q.headroom {
		q.suspended.Store(true)
		q.suspensions.Add(1)
		q.sub.reportDelivery(DeliverySuspended, q.items)
	}
	q.mu.Unlock()
	q.signal()
	q.sub.applyPublishingMode()
}

// pushDrop queues d with a policy that drops. It never blocks.
func (q *deliveryQueue) pushDrop(d *PublishNotificationData) {
	q.mu.Lock()
	if q.stopped {
		q.mu.Unlock()
		q.discarded.Add(1)
		return
	}
	if q.n < q.size {
		q.put(entry{one: d})
		q.items++
		q.mu.Unlock()
		q.signal()
		return
	}
	q.dropped.Add(1)
	first := !q.warned
	q.warned = true
	if q.policy == DeliveryDropOldest {
		// The queue is full, so buf has size places and the oldest
		// notification's is where the newest one goes.
		q.buf[q.head] = entry{one: d}
		q.head = (q.head + 1) % len(q.buf)
	}
	q.mu.Unlock()
	if first {
		q.sub.c.cfg.logger.Warn("the delivery queue of a subscription is full, notifications are dropped",
			"sub_id", q.sub.id(), "policy", q.policy.String(), "queue_size", q.size)
	}
}

// pushError queues an error notification of the subscription. With
// DeliveryBlock it waits in a place of its own, in place of one that still
// waits there, which is dropped and counted; otherwise it is queued like
// any notification.
func (q *deliveryQueue) pushError(d *PublishNotificationData) {
	if q.policy != DeliveryBlock {
		q.pushDrop(d)
		return
	}
	q.mu.Lock()
	if q.stopped {
		q.mu.Unlock()
		q.discarded.Add(1)
		return
	}
	if q.errSlot != nil {
		q.dropped.Add(1)
	}
	q.errSlot = d
	q.mu.Unlock()
	q.signal()
}

// put appends e to the queue, which has room for it, and grows buf when it
// is full. mu is held.
func (q *deliveryQueue) put(e entry) {
	if q.n == len(q.buf) {
		buf := make([]entry, min(max(2*len(q.buf), 16), q.size))
		for i := range q.n {
			buf[i] = q.buf[(q.head+i)%len(q.buf)]
		}
		q.buf, q.head = buf, 0
	}
	q.buf[(q.head+q.n)%len(q.buf)] = e
	q.n++
}

// signal wakes the goroutine up. It never blocks.
func (q *deliveryQueue) signal() {
	select {
	case q.wake <- struct{}{}:
	default:
	}
}

// pop takes the error that waits, or else the oldest entry, from the queue.
// resume reports that the queue drained to its low-water mark while the
// publishing was suspended.
func (q *deliveryQueue) pop() (e entry, ok, resume bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.errSlot != nil {
		e, q.errSlot = entry{one: q.errSlot}, nil
		return e, true, false
	}
	if q.n == 0 {
		return entry{}, false, false
	}
	e = q.buf[q.head]
	q.buf[q.head] = entry{}
	q.head = (q.head + 1) % len(q.buf)
	q.n--
	q.items -= e.len()
	if q.suspended.Load() && q.n <= q.lowWater {
		q.suspended.Store(false)
		q.sub.reportDelivery(DeliveryActive, q.items)
		resume = true
	}
	return e, true, resume
}

// stop ends the delivery: the notifications in the queue, inFlight more, and
// those pushed later are discarded and counted.
func (q *deliveryQueue) stop(inFlight int) {
	q.mu.Lock()
	n := q.items + inFlight
	if q.errSlot != nil {
		n++
	}
	q.buf, q.head, q.n, q.items, q.errSlot = nil, 0, 0, 0, nil
	q.stopped = true
	q.mu.Unlock()
	q.discarded.Add(uint64(n))
}

// run hands the queued notifications to the channel of the subscription,
// oldest first, until the subscription is cancelled or ctx (the client's) is
// done. It decodes them first: the types of new structures are resolved here,
// on the goroutine of the subscription, never on the one that processes the
// Publish responses.
func (q *deliveryQueue) run(ctx context.Context) {
	for {
		e, ok, resume := q.pop()
		if resume {
			q.sub.applyPublishingMode()
		}
		if !ok {
			select {
			case <-q.wake:
				continue
			case <-ctx.Done():
			case <-q.sub.cancelled:
			}
			q.stop(0)
			return
		}
		if e.one != nil {
			if !q.deliver(ctx, e.one) {
				q.stop(1)
				return
			}
			continue
		}
		for i, d := range e.many {
			if !q.deliver(ctx, d) {
				q.stop(len(e.many) - i)
				return
			}
		}
	}
}

// deliver decodes d and hands it to the channel.
func (q *deliveryQueue) deliver(ctx context.Context, d *PublishNotificationData) bool {
	if n, ok := d.Value.(ua.Notification); ok {
		// The types of new structures are resolved in a session that is
		// up; during a recovery the resolved ones are used.
		c := q.sub.c
		c.decodeResponse(ctx, n, c.State() == Connected && !c.publishRecoveryInProgress())
	}
	return q.send(ctx, d)
}

// send hands d to the channel. It returns false when the subscription was
// cancelled or the client closed first, or when the send panicked because the
// application closed the channel; that panic is recovered and stops the
// subscription (notifsSendPanicked).
func (q *deliveryQueue) send(ctx context.Context, d *PublishNotificationData) (sent bool) {
	defer func() {
		if r := recover(); r != nil {
			q.sub.notifsSendPanicked(r)
			sent = false
		}
	}()
	select {
	case q.sub.Notifs <- d:
		q.delivered.Add(1)
		return true
	case <-ctx.Done():
		return false
	case <-q.sub.cancelled:
		return false
	}
}

// state returns the DeliveryState of the queue.
func (q *deliveryQueue) state() DeliveryState {
	q.mu.Lock()
	defer q.mu.Unlock()
	switch {
	case q.failed:
		return DeliveryFailed
	case q.suspended.Load():
		return DeliverySuspended
	default:
		return DeliveryActive
	}
}

// stats returns the counters of the queue.
func (q *deliveryQueue) stats() DeliveryStats {
	q.mu.Lock()
	queued, failed := q.items, q.failed
	q.mu.Unlock()
	st := DeliveryStats{
		Policy:      q.policy,
		QueueSize:   q.size,
		Queued:      queued,
		Delivered:   q.delivered.Load(),
		Dropped:     q.dropped.Load(),
		Discarded:   q.discarded.Load(),
		Suspensions: q.suspensions.Load(),
	}
	if failed {
		st.Failures = 1
	}
	return st
}

// DeliveryStats returns how the notifications of the subscription have been
// delivered to its channel so far: the delivery it was created with and the
// counters of its queue. See [DeliveryPolicy].
func (s *Subscription) DeliveryStats() DeliveryStats {
	return s.delivery.stats()
}

// DeliveryState returns the state of the delivery of the subscription. It
// is always DeliveryActive with a policy that drops.
func (s *Subscription) DeliveryState() DeliveryState {
	return s.delivery.state()
}

// reportDelivery tells the DeliveryHandler that the delivery of the
// subscription is now in state st. The queue calls it under its lock, so
// that the events keep the order of the changes; it never blocks.
func (s *Subscription) reportDelivery(st DeliveryState, queued int) {
	s.c.obs.push(observerEvent{delivery: &DeliveryEvent{
		SubscriptionID: s.id(),
		State:          st,
		Queued:         queued,
		Discarded:      s.delivery.discarded.Load(),
	}})
}

// deliveryFailed stops the subscription whose DeliveryBlock queue filled:
// the notifications were discarded and counted, and the failure reported,
// by the queue; the failure is logged, and the subscription is cancelled on
// a goroutine of its own, which deletes it on the server.
func (s *Subscription) deliveryFailed() {
	s.cancelOnce.Do(func() { close(s.cancelled) })
	s.c.cfg.logger.Error("the delivery queue of a subscription filled although its publishing was suspended; the subscription is cancelled",
		"sub_id", s.id(), "queue_size", s.delivery.size)
	go s.cancelStopped("the delivery failed")
}

// The application owns the channel of a subscription and must not close it
// while the client can send on it (see [Client.Subscribe]). A send on a
// closed channel panics. The client recovers that panic, and only that one,
// where it sends, on the goroutine of the delivery queue, and stops the
// subscription, see notifsClosedStop; the other
// subscriptions and the publish loop are not affected. The client never
// closes the channel and reports nothing on it.

// sendOnClosedChannel reports whether r, a recovered panic, is that of a
// send on a closed channel.
func sendOnClosedChannel(r any) bool {
	err, ok := r.(runtime.Error)
	return ok && err.Error() == "send on closed channel"
}

// notifsSendPanicked handles the panic r, recovered from a send on Notifs:
// the channel was closed, and the subscription is stopped. Any other panic
// is raised again.
func (s *Subscription) notifsSendPanicked(r any) {
	if !sendOnClosedChannel(r) {
		panic(r)
	}
	s.notifsClosedStop(r)
}

// notifsClosedStop stops the subscription after a send on its channel
// panicked with r because the application closed the channel. The first time
// only, it
//
//   - releases the goroutines that wait to hand a notification to the
//     channel, and ends the delivery queue, as Cancel does: what is not
//     delivered yet, and what arrives later, is discarded and counted
//     ([Subscription.DeliveryStats]);
//   - logs the error;
//   - cancels the subscription, on a goroutine of its own: it is forgotten by
//     the client and deleted on the server (DeleteSubscriptions, OPC 10000-4
//     §5.14.8), so that the server does not go on sending notifications
//     nobody can receive, and a recovery does not recreate it. Cancel cannot
//     run where the send failed: it waits for the delivery queue, and it
//     sends a request, which the goroutine that processes the Publish
//     responses must not wait for.
//
// The NotificationMessages were acknowledged as they were received, as with
// every policy (see [DeliveryPolicy]); nothing is republished for them.
func (s *Subscription) notifsClosedStop(r any) {
	if !s.notifsClosed.CompareAndSwap(false, true) {
		return
	}
	s.cancelOnce.Do(func() { close(s.cancelled) })
	s.c.cfg.logger.Error("the application closed the notification channel of a subscription while it was in use; the subscription is cancelled",
		"sub_id", s.id(), "policy", s.delivery.policy.String(), "panic", fmt.Sprint(r))
	go s.cancelStopped("the notification channel was closed")
}

// cancelStopped cancels a subscription that delivers nothing any more, for
// why, without waiting longer than a request, nor after the client is
// closed.
func (s *Subscription) cancelStopped(why string) {
	ctx, cancel := context.WithTimeout(s.c.mctx, s.c.cfg.sechan.RequestTimeout)
	defer cancel()
	if err := s.Cancel(ctx); err != nil {
		s.c.cfg.logger.Warn("deleting a subscription that delivers nothing any more failed",
			"sub_id", s.id(), "reason", why, "error", err)
	}
}

// startDelivery starts the goroutine of the delivery queue q, if the client
// is not closed. It runs until the subscription is cancelled or the client
// closed; a function that ends its goroutine does not end it (goWorker).
func (c *Client) startDelivery(q *deliveryQueue) {
	c.deliveryMu.Lock()
	defer c.deliveryMu.Unlock()
	if c.deliveryClosed {
		q.stop(0)
		close(q.done)
		return
	}
	if c.deliveries == nil {
		c.deliveries = make(map[*deliveryQueue]struct{})
	}
	c.deliveries[q] = struct{}{}
	c.goWorker(c.mctx, "the delivery queue of a subscription", q.done, q.run)
}

// endDelivery waits until the goroutine of the delivery queue q has ended,
// or ctx is done, and forgets q.
func (c *Client) endDelivery(ctx context.Context, q *deliveryQueue) {
	select {
	case <-q.done:
	case <-ctx.Done():
		return
	}
	c.deliveryMu.Lock()
	delete(c.deliveries, q)
	c.deliveryMu.Unlock()
}

// closeDeliveries stops the delivery queues from starting and waits until
// those that run have ended, or ctx is done. The context of the publish loop
// must be cancelled first.
func (c *Client) closeDeliveries(ctx context.Context) {
	c.deliveryMu.Lock()
	c.deliveryClosed = true
	queues := make([]*deliveryQueue, 0, len(c.deliveries))
	for q := range c.deliveries {
		queues = append(queues, q)
	}
	c.deliveryMu.Unlock()
	for _, q := range queues {
		c.endDelivery(ctx, q)
	}
}
