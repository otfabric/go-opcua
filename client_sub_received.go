// SPDX-License-Identifier: MIT

package opcua

import (
	"context"
	"sync/atomic"

	"github.com/otfabric/go-opcua/ua"
)

// receivedPublish is a Publish request and the response the client received
// to it.
type receivedPublish struct {
	sentIn *atomic.Pointer[Session]          // the session the request was sent in, see withSentIn
	acks   []*ua.SubscriptionAcknowledgement // the acknowledgements it carried

	// res is the response, nil until it is received. It is guarded by
	// Client.receivedMu until then; once set it does not change.
	res *ua.PublishResponse
	// abandoned: the request failed, a response received later is dropped.
	// Guarded by Client.receivedMu.
	abandoned bool

	// The fields below are guarded by Client.deliverMu.

	// processed: the response was delivered, dropped, or is held by a gap.
	processed bool
	// orphan is the id of the subscription of the response when a failed
	// CreateSubscription request left it behind on the server.
	orphan uint32
	// wait is set when the gap that holds the response holds so many that
	// the publish loop is not to ask for more.
	wait *subscriptionGap
}

// receivePublish puts the response res to p in the queue of those to process.
// The secure channel calls it as it receives the response, so that the
// responses are processed in the order they were received whatever order
// the goroutines that wait for them run in. It does not block.
func (c *Client) receivePublish(p *receivedPublish, res ua.Response) {
	pub, ok := res.(*ua.PublishResponse)
	if !ok {
		return
	}
	c.receivedMu.Lock()
	defer c.receivedMu.Unlock()
	if p.res != nil || p.abandoned {
		return
	}
	p.res = pub
	c.received = append(c.received, p)
}

// abandonPublish returns whether no response to p was received. One received
// from now on is dropped: the request has failed.
func (c *Client) abandonPublish(p *receivedPublish) bool {
	c.receivedMu.Lock()
	defer c.receivedMu.Unlock()
	p.abandoned = p.res == nil
	return p.abandoned
}

// nextReceived takes the response received first from the queue of those to
// process, nil when there is none.
func (c *Client) nextReceived() *receivedPublish {
	c.receivedMu.Lock()
	defer c.receivedMu.Unlock()
	if len(c.received) == 0 {
		return nil
	}
	p := c.received[0]
	c.received[0] = nil
	c.received = c.received[1:]
	return p
}

// deliverReceived processes the response to p, which was received, and every
// response received before it. It updates the acknowledgement and sequence
// number bookkeeping and hands the notifications to their subscriptions.
//
// It returns the id of the subscription of the response if that is one a
// failed CreateSubscription request left behind on the server, which the
// caller is to delete, and 0 otherwise.
func (c *Client) deliverReceived(ctx context.Context, p *receivedPublish) (orphan uint32) {
	// deliverMu orders this delivery with the republishing done by the
	// reconnect logic, which delivers to the same subscriptions.
	c.deliverMu.Lock()
	var gaps []*subscriptionGap
	if !p.processed {
		gaps = c.processReceived(ctx)
	}
	orphan, wait := p.orphan, p.wait
	c.deliverMu.Unlock()

	c.fillGaps(ctx, gaps)
	if wait != nil {
		select {
		case <-wait.done:
		case <-ctx.Done():
		}
	}
	return orphan
}

// deliverAllReceived processes every response received so far, as
// deliverReceived does for the goroutine of one of them.
func (c *Client) deliverAllReceived(ctx context.Context) {
	c.deliverMu.Lock()
	gaps := c.processReceived(ctx)
	c.deliverMu.Unlock()
	c.fillGaps(ctx, gaps)
}

// fillGaps fills gaps, and those found while it does. deliverMu is not held.
func (c *Client) fillGaps(ctx context.Context, gaps []*subscriptionGap) {
	for len(gaps) > 0 {
		gaps = append(gaps[1:], c.fillGap(ctx, gaps[0])...)
	}
}

// processReceived processes the responses in the queue, in the order they
// were received, and returns the gaps it found in the sequence numbers of
// subscriptions, which the caller is to fill with fillGap. deliverMu is held.
func (c *Client) processReceived(ctx context.Context) (gaps []*subscriptionGap) {
	for p := c.nextReceived(); p != nil; p = c.nextReceived() {
		if g := c.processResponse(ctx, p); g != nil {
			gaps = append(gaps, g)
		}
		p.processed = true
	}
	return gaps
}

// processResponse processes the response to p. It returns the gap in the
// sequence numbers of its subscription when it shows one; the response is
// then held by the gap. deliverMu is held.
func (c *Client) processResponse(ctx context.Context, p *receivedPublish) *subscriptionGap {
	res := p.res
	// The response belongs to a request that was sent before a recovery
	// started. The recovery republishes everything from the subscription's
	// next expected sequence number on, including this message, so
	// delivering it here as well would duplicate it or, worse, deliver it
	// after newer ones. It has not been acknowledged, so the server keeps it.
	if c.publishRecoveryInProgress() {
		c.cfg.logger.Debug("publish: response arrived during recovery, leaving it to republish", "sub_id", res.SubscriptionID)
		c.subMux.Lock()
		c.handleAcksNeedsSubMuxLock(p.acks, res.Results)
		c.subMux.Unlock()
		return nil
	}

	c.subMux.Lock()
	// handle the acks the request carried
	c.handleAcksNeedsSubMuxLock(p.acks, res.Results)

	sub, ok := c.subs[res.SubscriptionID]
	if !ok {
		isOrphan := c.orphanSubscriptionNeedsSubMuxLock()
		c.subMux.Unlock()
		// Subscription may have been deleted between PublishRequest and PublishResponse.
		// Returning is correct — the warning log is sufficient.
		c.cfg.logger.Debug("publish: unknown subscription", "sub_id", res.SubscriptionID)
		if isOrphan {
			p.orphan = res.SubscriptionID
		}
		return nil
	}
	next := sub.nextSeq
	c.subMux.Unlock()

	// The subscription waits for a message that is being republished.
	if g := c.gaps[res.SubscriptionID]; g != nil {
		g.held = append(g.held, p)
		if len(g.held) > c.cfg.publishRequestBound() {
			p.wait = g
		}
		return nil
	}

	// Notification messages the client did not receive (Subscription
	// Client Republish of OPC 10000-7: "Evaluate the sequence number in
	// Notifications to detect lost Notifications. Use Republish to request
	// missing Notifications"): get them from the retransmission queue of
	// the server first, so that they are delivered in order.
	if !subscriptionTransferred(res.NotificationMessage) && len(missingSequenceNumbers(next, res)) > 0 {
		g := &subscriptionGap{id: res.SubscriptionID, sub: sub, held: []*receivedPublish{p}, done: make(chan struct{})}
		c.gaps[g.id] = g
		return g
	}
	c.deliverInOrder(ctx, sub, p)
	return nil
}

// deliverInOrder delivers the response to p to its subscription sub, whose
// messages before it have been delivered. deliverMu is held.
func (c *Client) deliverInOrder(ctx context.Context, sub *Subscription, p *receivedPublish) {
	res := p.res
	c.subMux.Lock()

	// Good_SubscriptionTransferred (Part 4 §5.14.7.1): the subscription has
	// left the session the request was sent in. When the client had put it
	// there, another session (of this application or another) took it: it
	// is no longer this client's, and recreating it would duplicate it.
	// Otherwise the client moved it away itself (its reconnect, or the
	// application, transferred it), possibly long before the session was
	// used again: nothing changes, and the message, which carries the
	// subscription's next sequence number, must not be taken for a
	// notification of it.
	if subscriptionTransferred(res.NotificationMessage) {
		if sub.session.Load() != p.sentIn.Load() {
			c.subMux.Unlock()
			c.cfg.logger.Debug("publish: subscription transferred from a session the client has left", "sub_id", res.SubscriptionID)
			return
		}
		c.forgetSubscriptionNeedsSubMuxLock(ctx, res.SubscriptionID)
		c.subMux.Unlock()
		c.cfg.logger.Debug("publish: subscription transferred to another session, forgetting it", "sub_id", res.SubscriptionID)
		c.notifySubscription(ctx, sub, res.NotificationMessage)
		return
	}

	// A notification message the subscription delivered already, once more.
	// The recovery republishes from the subscription's next sequence number
	// while a Publish response with the same message, received before the
	// recovery began, waits for deliverMu. When the recovery is over by the
	// time it gets its turn, the check in processResponse lets it pass:
	// without this one the consumer would receive the message twice, the
	// second time after newer values. It is acknowledged again and dropped.
	// So is a message received after a newer one whose gap was filled
	// meanwhile, see fillGap.
	if msg := res.NotificationMessage; len(msg.NotificationData) > 0 && sub.lastSeq != 0 && seqBefore(msg.SequenceNumber, sub.nextSeq) {
		c.pendingAcks = append(c.pendingAcks, &ua.SubscriptionAcknowledgement{
			SubscriptionID: res.SubscriptionID,
			SequenceNumber: msg.SequenceNumber,
		})
		c.subMux.Unlock()
		c.cfg.logger.Debug("publish: notification message was delivered already, dropping it", "sub_id", res.SubscriptionID, "seq_num", msg.SequenceNumber)
		return
	}

	// handle the publish response for a specific subscription
	c.handleNotificationNeedsSubMuxLock(sub, res)

	// The server announces the end of a subscription (typically BadTimeout,
	// its lifetime expired because no Publish request reached the server in
	// time) with a StatusChangeNotification. Nothing more will ever arrive
	// for it, so have it recreated. The notification itself is still
	// delivered to the consumer below.
	ended := c.cfg.sechan.AutoReconnect && subscriptionEnded(res.NotificationMessage)
	if ended {
		sub.needsRecreate = true
	}
	c.subMux.Unlock()

	c.notifySubscription(ctx, sub, res.NotificationMessage)
	c.cfg.logger.Debug("publish: notification received", "seq_num", res.NotificationMessage.SequenceNumber)

	if ended {
		c.cfg.logger.Debug("publish: subscription ended on the server, scheduling its recreation", "sub_id", res.SubscriptionID)
		c.requestSubscriptionRecovery()
	}
}
