// SPDX-License-Identifier: MIT

package opcua

import (
	"context"
	"slices"
	"time"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/internal/receipt"
	"github.com/otfabric/go-opcua/ua"
)

// seqBefore reports whether sequence number a comes before b: it is less
// than half the number space behind, so that the numbers may wrap.
func seqBefore(a, b uint32) bool {
	d := b - a
	return d != 0 && d < 1<<31
}

// compareSeq orders sequence numbers as seqBefore does.
func compareSeq(a, b uint32) int {
	switch {
	case a == b:
		return 0
	case seqBefore(a, b):
		return -1
	default:
		return 1
	}
}

// missingSequenceNumbers returns the sequence numbers of the notification
// messages of a subscription that a Publish response shows the client did
// not receive, and that the server still holds, in order. next is the
// sequence number the client expects next.
//
// A message with data carries its own sequence number, a keep-alive "the
// sequence number of the next NotificationMessage that is to be sent" (OPC
// 10000-4 §5.14.1.1): the messages from next up to that number are missing.
// Of those the server can retransmit only the ones in its retransmission
// queue, which availableSequenceNumbers lists (§5.14.5.2); a server without a
// retransmission queue lists none, and nothing can be republished.
func missingSequenceNumbers(next uint32, res *ua.PublishResponse) []uint32 {
	msg := res.NotificationMessage
	if msg == nil || !seqBefore(next, msg.SequenceNumber) {
		return nil
	}
	var missing []uint32
	for _, seq := range res.AvailableSequenceNumbers {
		if !seqBefore(seq, next) && seqBefore(seq, msg.SequenceNumber) {
			missing = append(missing, seq)
		}
	}
	slices.SortFunc(missing, compareSeq)
	return slices.Compact(missing)
}

// subscriptionGap is a gap in the sequence numbers of a subscription that is
// being filled with Republish. The messages of the subscription received
// meanwhile wait in held; those of the other subscriptions are delivered.
type subscriptionGap struct {
	id  uint32 // of the subscription
	sub *Subscription
	// held are the responses for the subscription that wait, the one that
	// showed the gap first. It is guarded by deliverMu.
	held []*receivedPublish
	// done is closed when the gap is filled, or given up.
	done chan struct{}
}

// holds reports whether the message with data and the sequence number seq is
// among those held. deliverMu is held.
func (g *subscriptionGap) holds(seq uint32) bool {
	return slices.ContainsFunc(g.held, func(p *receivedPublish) bool {
		msg := p.res.NotificationMessage
		return len(msg.NotificationData) > 0 && msg.SequenceNumber == seq
	})
}

// fillGap asks the server to retransmit the notification messages missing
// before the ones held ("Clients may ask for retransmission of selected
// NotificationMessages using the Republish Service", OPC 10000-4 §5.14.1.1),
// and delivers and acknowledges each one it gets, and then those held, in the
// order of their sequence numbers.
//
// Only a message that was not received is republished: each is looked for
// among the messages received meanwhile, before its Republish and after it.
// A message the server no longer has (Bad_MessageNotAvailable, §5.14.6.3) is
// lost; any other error ends the republishing. Neither keeps the messages
// that were received from being delivered.
//
// It returns the gaps in other subscriptions that it found. deliverMu is not
// held, and it is released while a Republish is under way.
func (c *Client) fillGap(ctx context.Context, g *subscriptionGap) (gaps []*subscriptionGap) {
	var (
		failed  error
		asked   = map[uint32]bool{} // the sequence numbers asked for
		first   *receivedPublish    // the response missing is of
		missing []uint32
	)
	c.deliverMu.Lock()
	for len(g.held) > 0 {
		// A response with an older message can be received after one with a
		// newer (opc.https: each has a connection of its own).
		slices.SortStableFunc(g.held, func(a, b *receivedPublish) int {
			return compareSeq(a.res.NotificationMessage.SequenceNumber, b.res.NotificationMessage.SequenceNumber)
		})
		next, ok := c.nextSequenceNumberOf(g.id, g.sub)
		if !ok {
			break // cancelled, or recreated with another id
		}
		if first != g.held[0] {
			first = g.held[0]
			missing = missingSequenceNumbers(next, first.res)
		}
		if failed == nil {
			missing = slices.DeleteFunc(missing, func(seq uint32) bool {
				return asked[seq] || seqBefore(seq, next)
			})
			if len(missing) > 0 {
				seq := missing[0]
				asked[seq] = true
				var msg *ua.NotificationMessage
				msg, failed = c.republishForGap(ctx, g, seq)
				gaps = append(gaps, c.processReceived(ctx)...)
				if msg != nil && !g.holds(seq) {
					c.deliverRepublished(ctx, g, msg)
				}
				continue
			}
		}
		g.held = g.held[1:]
		c.deliverInOrder(ctx, g.sub, first)
	}
	if c.gaps[g.id] == g {
		delete(c.gaps, g.id)
	}
	c.deliverMu.Unlock()
	close(g.done)

	if errors.Is(failed, ua.StatusBadSubscriptionIDInvalid) {
		c.subscriptionGone(ctx, g, failed)
	}
	return gaps
}

// awaitGap waits for a gap of the subscription id that is being filled,
// before the subscription is recreated: the messages the gap holds were
// received, and are delivered to the consumer before those of the new
// subscription. It waits as long as a Republish may take.
func (c *Client) awaitGap(ctx context.Context, id uint32) {
	c.deliverMu.Lock()
	g := c.gaps[id]
	c.deliverMu.Unlock()
	if g == nil {
		return
	}
	t := time.NewTimer(c.cfg.sechan.RequestTimeout)
	defer t.Stop()
	select {
	case <-g.done:
	case <-t.C:
	case <-ctx.Done():
	}
}

// nextSequenceNumberOf returns the next expected sequence number of sub, and
// whether sub is the subscription id of the client.
func (c *Client) nextSequenceNumberOf(id uint32, sub *Subscription) (uint32, bool) {
	c.subMux.RLock()
	defer c.subMux.RUnlock()
	return sub.nextSeq, c.subs[id] == sub
}

// republishForGap sends a Republish request for the message seq of the
// subscription of g. It returns no message and no error for one the server
// does not have. deliverMu is held, and released while the request is under
// way.
//
// Bad_SubscriptionIdInvalid is kept from the connection monitor, which would
// transfer every subscription of the session: the connection and the session
// are fine, and only this subscription is gone, see subscriptionGone. The
// other code of the service, Bad_MessageNotAvailable (§5.14.6.3), is not one
// the monitor acts on. The faults it does act on say that the session or the
// secure channel is gone, and are reported as those of any other request.
func (c *Client) republishForGap(ctx context.Context, g *subscriptionGap, seq uint32) (*ua.NotificationMessage, error) {
	c.deliverMu.Unlock()
	defer c.deliverMu.Lock()

	logger := c.cfg.logger.With("sub_id", g.id, "seq_num", seq)
	logger.Debug("publish: notification message missing, republishing it")
	ctx = receipt.With(ctx, receipt.Options{CallerFault: func(status ua.StatusCode) bool {
		return status == ua.StatusBadSubscriptionIDInvalid
	}})
	// A ServiceResult other than Good comes back as the error.
	res, err := c.Republish(ctx, g.id, seq)
	switch {
	case errors.Is(err, ua.StatusBadMessageNotAvailable):
		logger.Warn("publish: notification message lost, the server no longer has it")
		c.observeLost(g.id, seq, seq, "a missing notification message could not be republished")
		return nil, nil
	case err != nil:
		logger.Warn("publish: republishing a missing notification message failed", "error", err)
		return nil, err
	case res.NotificationMessage == nil || res.NotificationMessage.SequenceNumber != seq:
		logger.Warn("publish: republish answered without the requested message")
		return nil, nil
	}
	return res.NotificationMessage, nil
}

// deliverRepublished delivers and acknowledges a message republished for g,
// unless it was delivered meanwhile (by the republishing of a reconnect), or
// the subscription is not the client's any more. deliverMu is held.
func (c *Client) deliverRepublished(ctx context.Context, g *subscriptionGap, msg *ua.NotificationMessage) {
	c.subMux.Lock()
	if c.subs[g.id] != g.sub || seqBefore(msg.SequenceNumber, g.sub.nextSeq) {
		c.subMux.Unlock()
		return
	}
	g.sub.lastSeq = msg.SequenceNumber
	g.sub.nextSeq = msg.SequenceNumber + 1
	c.addAcksNeedsSubMuxLock(&ua.SubscriptionAcknowledgement{SubscriptionID: g.id, SequenceNumber: msg.SequenceNumber})
	c.subMux.Unlock()
	c.notifySubscription(ctx, g.sub, msg)
	c.cfg.logger.Debug("publish: republished missing notification message", "sub_id", g.id, "seq_num", msg.SequenceNumber)
}

// subscriptionGone handles a Republish that found the subscription of g gone
// on the server (Bad_SubscriptionIdInvalid), after everything received for
// it was delivered: it is recreated or, without AutoReconnect, its consumer
// is told.
func (c *Client) subscriptionGone(ctx context.Context, g *subscriptionGap, err error) {
	c.subMux.Lock()
	ours := c.subs[g.id] == g.sub
	if ours && c.cfg.sechan.AutoReconnect {
		g.sub.needsRecreate = true
	}
	c.subMux.Unlock()
	switch {
	case !ours:
		// cancelled, or recreated already: the server announced its end
	case c.cfg.sechan.AutoReconnect:
		c.cfg.logger.Debug("publish: subscription gone on the server, scheduling its recreation", "sub_id", g.id)
		c.requestSubscriptionRecovery()
	default:
		g.sub.notify(ctx, &PublishNotificationData{SubscriptionID: g.id, Error: err})
	}
}
