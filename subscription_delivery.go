// SPDX-License-Identifier: MIT

package opcua

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
)

// DeliveryPolicy is how the client hands the notifications of a Subscription
// to the channel the application gave [Client.Subscribe]. It is chosen with
// [SubscriptionParameters].Delivery when the subscription is created and does
// not change after that.
//
// Whatever the policy, the client processes the Publish responses as it
// receives them: it acknowledges each NotificationMessage with the next
// Publish request, tracks the sequence numbers and fills a gap with Republish
// (OPC 10000-4 §5.14.5, §5.14.6). A notification that a delivery queue drops
// is lost in the client only: the server is not told, nothing is republished
// for it, and it is not reported as a lost NotificationMessage.
type DeliveryPolicy uint8

const (
	// DeliveryBlock, the default, hands each notification to the channel on
	// the goroutine that processes the Publish response, and waits until the
	// channel takes it, until the subscription is cancelled or the client is
	// closed. While it waits, no Publish response of the client is
	// processed, for any of its subscriptions: a consumer that does not keep
	// up holds up every subscription of the client. Nothing is dropped.
	DeliveryBlock DeliveryPolicy = iota

	// DeliveryDropNewest queues up to DeliveryQueueSize notifications for one
	// goroutine of the subscription, which hands them to the channel in the
	// order they were received. A notification that does not fit is dropped
	// and counted. The Publish responses of the client are never held up by
	// the channel.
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

// DeliveryStats describes the delivery of the notifications of a
// Subscription to its channel, see [Subscription.DeliveryStats]. The counters
// are those of the delivery queue: with [DeliveryBlock] there is none, and
// they are 0.
type DeliveryStats struct {
	// Policy and QueueSize are the delivery the subscription was created with.
	Policy    DeliveryPolicy
	QueueSize int

	// Queued is the number of notifications in the queue now, not counting
	// one that is being handed to the channel.
	Queued int

	// Delivered is the number of notifications the channel has taken.
	Delivered uint64

	// Dropped is the number of notifications the overflow policy dropped
	// because the queue was full.
	Dropped uint64

	// Discarded is the number of notifications that were not delivered
	// because the subscription was cancelled, the client was closed or the
	// channel was closed (a send on it panicked) before the channel took
	// them.
	Discarded uint64
}

// checkDelivery returns an error unless the delivery of p is one the client
// supports: a queue needs a policy that drops, and a positive size.
func (p *SubscriptionParameters) checkDelivery() error {
	switch p.Delivery {
	case DeliveryBlock:
		if p.DeliveryQueueSize != 0 {
			return fmt.Errorf("opcua: SubscriptionParameters: DeliveryQueueSize %d needs DeliveryDropNewest or DeliveryDropOldest", p.DeliveryQueueSize)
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

// deliveryQueue holds the notifications of a Subscription for its channel,
// at most size of them, and hands them over on a goroutine of its own. It is
// only made for a subscription created with a policy that drops.
type deliveryQueue struct {
	sub    *Subscription
	policy DeliveryPolicy
	size   int

	// mu guards the ring buf, stopped and warned. The queue holds the n
	// notifications from buf[head] on, oldest first; buf grows up to size
	// as it is needed.
	mu      sync.Mutex
	buf     []*PublishNotificationData
	head, n int
	stopped bool // nothing is delivered any more
	warned  bool // the first drop was logged

	wake chan struct{} // a notification was queued
	done chan struct{} // closed when the goroutine has ended

	delivered, dropped, discarded atomic.Uint64
}

func newDeliveryQueue(sub *Subscription, policy DeliveryPolicy, size int) *deliveryQueue {
	return &deliveryQueue{
		sub:    sub,
		policy: policy,
		size:   size,
		wake:   make(chan struct{}, 1),
		done:   make(chan struct{}),
	}
}

// push queues d. It never blocks and never waits for the channel.
func (q *deliveryQueue) push(d *PublishNotificationData) {
	q.mu.Lock()
	if q.stopped {
		q.mu.Unlock()
		q.discarded.Add(1)
		return
	}
	if q.n < q.size {
		q.put(d)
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
		q.buf[q.head] = d
		q.head = (q.head + 1) % len(q.buf)
	}
	q.mu.Unlock()
	if first {
		q.sub.c.cfg.logger.Warn("the delivery queue of a subscription is full, notifications are dropped",
			"sub_id", q.sub.id(), "policy", q.policy.String(), "queue_size", q.size)
	}
}

// put appends d to the queue, which has room for it, and grows buf when it
// is full. mu is held.
func (q *deliveryQueue) put(d *PublishNotificationData) {
	if q.n == len(q.buf) {
		buf := make([]*PublishNotificationData, min(max(2*len(q.buf), 16), q.size))
		for i := range q.n {
			buf[i] = q.buf[(q.head+i)%len(q.buf)]
		}
		q.buf, q.head = buf, 0
	}
	q.buf[(q.head+q.n)%len(q.buf)] = d
	q.n++
}

// signal wakes the goroutine up. It never blocks.
func (q *deliveryQueue) signal() {
	select {
	case q.wake <- struct{}{}:
	default:
	}
}

// pop takes the oldest notification from the queue.
func (q *deliveryQueue) pop() (*PublishNotificationData, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.n == 0 {
		return nil, false
	}
	d := q.buf[q.head]
	q.buf[q.head] = nil
	q.head = (q.head + 1) % len(q.buf)
	q.n--
	return d, true
}

// stop ends the delivery: the notifications in the queue, inFlight more, and
// those pushed later are discarded and counted.
func (q *deliveryQueue) stop(inFlight int) {
	q.mu.Lock()
	n := q.n + inFlight
	q.buf, q.head, q.n = nil, 0, 0
	q.stopped = true
	q.mu.Unlock()
	q.discarded.Add(uint64(n))
}

// run hands the queued notifications to the channel of the subscription,
// oldest first, until the subscription is cancelled or ctx (the client's) is
// done.
func (q *deliveryQueue) run(ctx context.Context) {
	for {
		d, ok := q.pop()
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
		if !q.send(ctx, d) {
			q.stop(1)
			return
		}
	}
}

// send hands d to the channel. It returns false when the subscription was
// cancelled or the client closed first, or when the send panicked because the
// application closed the channel; the panic is recovered and logged.
func (q *deliveryQueue) send(ctx context.Context, d *PublishNotificationData) (sent bool) {
	defer func() {
		if r := recover(); r != nil {
			q.sub.c.logCallbackPanic("the notification channel of a Subscription", r)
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

// stats returns the counters of the queue.
func (q *deliveryQueue) stats() DeliveryStats {
	q.mu.Lock()
	queued := q.n
	q.mu.Unlock()
	return DeliveryStats{
		Policy:    q.policy,
		QueueSize: q.size,
		Queued:    queued,
		Delivered: q.delivered.Load(),
		Dropped:   q.dropped.Load(),
		Discarded: q.discarded.Load(),
	}
}

// DeliveryStats returns how the notifications of the subscription have been
// delivered to its channel so far: the delivery it was created with and, for
// a delivery queue, its counters. See [DeliveryPolicy].
func (s *Subscription) DeliveryStats() DeliveryStats {
	if s.delivery == nil {
		return DeliveryStats{Policy: DeliveryBlock}
	}
	return s.delivery.stats()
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
