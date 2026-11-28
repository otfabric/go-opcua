// SPDX-License-Identifier: MIT

package opcua

import (
	"context"
	"slices"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/ua"
)

// seqBefore reports whether sequence number a comes before b: it is less
// than half the number space behind, so that the numbers may wrap.
func seqBefore(a, b uint32) bool {
	d := b - a
	return d != 0 && d < 1<<31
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
		if !seqBefore(seq, next) && seqBefore(seq, msg.SequenceNumber) && !slices.Contains(missing, seq) {
			missing = append(missing, seq)
		}
	}
	slices.SortFunc(missing, func(a, b uint32) int {
		if seqBefore(a, b) {
			return -1
		}
		return 1
	})
	return missing
}

// republishMissing asks the server to retransmit the notification messages
// of sub with the sequence numbers missing ("Clients may ask for
// retransmission of selected NotificationMessages using the Republish
// Service", OPC 10000-4 §5.14.1.1), and delivers and acknowledges each one it
// gets, in order. A message the server no longer has
// (Bad_MessageNotAvailable, §5.14.6.3) is lost; any other error ends the
// republishing, and the messages left are lost too.
//
// It is called with deliverMu held and subMux not held.
func (c *Client) republishMissing(ctx context.Context, sub *Subscription, missing []uint32) {
	id := sub.id()
	c.cfg.logger.Debug("publish: notification messages missing, republishing them", "sub_id", id, "seq_nums", missing)
	for _, seq := range missing {
		// A ServiceResult other than Good comes back as the error.
		res, err := c.Republish(ctx, id, seq)
		switch {
		case errors.Is(err, ua.StatusBadMessageNotAvailable):
			c.cfg.logger.Warn("publish: notification message lost, the server no longer has it", "sub_id", id, "seq_num", seq)
			continue
		case err != nil:
			c.cfg.logger.Warn("publish: republishing missing notification messages failed", "sub_id", id, "seq_num", seq, "error", err)
			return
		case res.NotificationMessage == nil || res.NotificationMessage.SequenceNumber != seq:
			c.cfg.logger.Warn("publish: republish answered without the requested message", "sub_id", id, "seq_num", seq)
			continue
		}

		c.subMux.Lock()
		if c.subs[id] != sub {
			// cancelled meanwhile
			c.subMux.Unlock()
			return
		}
		sub.lastSeq = seq
		sub.nextSeq = seq + 1
		c.pendingAcks = append(c.pendingAcks, &ua.SubscriptionAcknowledgement{SubscriptionID: id, SequenceNumber: seq})
		c.subMux.Unlock()
		c.notifySubscription(ctx, sub, res.NotificationMessage)
		c.cfg.logger.Debug("publish: republished missing notification message", "sub_id", id, "seq_num", seq)
	}
}
