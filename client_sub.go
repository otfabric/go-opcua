// SPDX-License-Identifier: MIT

package opcua

import (
	"context"
	"fmt"
	"io"
	"slices"
	"sync/atomic"
	"time"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/internal/receipt"
	"github.com/otfabric/go-opcua/internal/stats"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// Subscribe creates a new OPC-UA subscription with the given parameters.
//
// The subscription receives data change and event notifications from the
// server. Notifications are delivered to notifyCh, each NotificationData of a
// NotificationMessage in the order received, and so are errors of the
// subscription.
//
// By default ([DeliveryBlock]) the client waits until notifyCh takes each
// notification, and until then processes no other Publish response, of this
// subscription or another one of the client: a consumer that does not keep
// up holds up every subscription of the client, and the server keeps the
// NotificationMessages it is not asked for. No notification is dropped. The
// wait ends when the subscription is cancelled or the client is closed. The
// errors that Publish responses report for the subscription do not hold up
// the client: they are handed to notifyCh one at a time, and an error that
// arrives while one waits for notifyCh replaces the one waiting after it,
// which is counted as dropped ([Subscription.DeliveryStats]). Give notifyCh a
// buffer and read it promptly, or choose a delivery queue with
// [SubscriptionParameters].Delivery and DeliveryQueueSize: one goroutine of
// the subscription then hands the notifications to notifyCh, the client never
// waits for it, and what does not fit in the queue is dropped by the chosen
// policy and counted ([Subscription.DeliveryStats]). The goroutine ends with
// [Subscription.Cancel] and [Client.Close]. Do not close notifyCh while the
// subscription is in use. The client never closes it. If the application
// closes it anyway, the send that fails does not panic: the client logs an
// error, discards that notification and the later ones (counted in
// [Subscription.DeliveryStats]) and cancels the subscription as
// [Subscription.Cancel] does, deleting it on the server. A later Cancel by the
// application then returns the error the server answers for a subscription
// it does not know. The other subscriptions are not affected.
//
// Parameters that have not been set use their defaults:
//   - Interval: 100ms
//   - LifetimeCount: 10000
//   - MaxKeepAliveCount: 3000
//   - MaxNotificationsPerPublish: 10000
//   - Delivery: DeliveryBlock
//
// A delivery that is not supported (a queue without a positive size, or a
// size without a policy that drops) is an error, and nothing is sent to the
// server.
//
// The caller must call [Subscription.Cancel] when done to clean up resources.
// For a fluent builder API, see [Client.NewSubscription].
//
// See OPC-UA Part 4, Section 5.14.2 for the specification.
func (c *Client) Subscribe(ctx context.Context, params *SubscriptionParameters, notifyCh chan<- *PublishNotificationData) (*Subscription, error) {
	stats.Client().Add("Subscribe", 1)

	if params == nil {
		params = &SubscriptionParameters{}
	}
	if err := params.checkDelivery(); err != nil {
		return nil, err
	}

	params.setDefaults()
	req := &ua.CreateSubscriptionRequest{
		RequestedPublishingInterval: float64(params.Interval / time.Millisecond),
		RequestedLifetimeCount:      params.LifetimeCount,
		RequestedMaxKeepAliveCount:  params.MaxKeepAliveCount,
		PublishingEnabled:           true,
		MaxNotificationsPerPublish:  params.MaxNotificationsPerPublish,
		Priority:                    params.Priority,
	}

	// Until the subscription is registered below, a Publish response for it
	// is a response for a subscription the client does not know yet. It must
	// not be taken for one that was left behind, see
	// orphanSubscriptionNeedsSubMuxLock.
	c.subCreating.Add(1)
	defer c.subCreating.Add(-1)

	res, in, err := c.createSubscription(ctx, req)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("connection closed while creating subscription (server may not support subscriptions): %w", err)
		}
		return nil, err
	}
	if res.ResponseHeader.ServiceResult != ua.StatusOK {
		return nil, res.ResponseHeader.ServiceResult
	}

	stats.Subscription().Add("Count", 1)

	sub := &Subscription{
		SubscriptionID:            res.SubscriptionID,
		RevisedPublishingInterval: time.Duration(res.RevisedPublishingInterval) * time.Millisecond,
		RevisedLifetimeCount:      res.RevisedLifetimeCount,
		RevisedMaxKeepAliveCount:  res.RevisedMaxKeepAliveCount,
		Notifs:                    notifyCh,
		items:                     make(map[uint32]*monitoredItem),
		params:                    params,
		nextSeq:                   1,
		c:                         c,
		cancelled:                 make(chan struct{}),
	}
	if params.Delivery != DeliveryBlock {
		sub.delivery = newDeliveryQueue(sub, params.Delivery, params.DeliveryQueueSize)
	}

	c.subMux.Lock()
	defer c.subMux.Unlock()

	if sub.id() == 0 || c.subs[sub.id()] != nil {
		// this should not happen and is usually indicative of a server bug
		// see: Part 4 Section 5.14.2.2, Table 82 – CreateSubscription Service Parameters
		return nil, ua.StatusBadSubscriptionIDInvalid
	}

	c.subs[sub.id()] = sub
	c.subGen++
	sub.session.Store(in)
	c.updatePublishTimeoutNeedsSubMuxLock()
	if sub.delivery != nil {
		c.startDelivery(sub.delivery)
	}

	// Start the publish loop if it isn't already running. This is done while
	// holding subMux, after the subscription is registered, so that it is
	// ordered with the pause issued when the last subscription is forgotten:
	// a concurrent Cancel of another subscription either still sees it (and
	// pauses before this resume) or sees the new one (and does not pause).
	// It never blocks, see setPublishPaused.
	c.setPublishPaused(false)
	return sub, nil
}

// createSubscription sends a CreateSubscription request.
//
// A request that fails says nothing about what the server did: it may have
// created the subscription and the response got lost with the connection, or
// the caller gave up waiting for it. Such a subscription belongs to the
// session, so it lives on when the client reconnects and takes the session up
// again, kept alive by the Publish requests for the other subscriptions, and
// nobody knows its id. The failure is counted so that the subscription is
// deleted when it shows up in a Publish response, see
// orphanSubscriptionNeedsSubMuxLock.
func (c *Client) createSubscription(ctx context.Context, req *ua.CreateSubscriptionRequest) (res *ua.CreateSubscriptionResponse, in *Session, err error) {
	ctx, sentIn := c.withSentIn(ctx)
	res, err = send[ua.CreateSubscriptionResponse](ctx, c, req)
	if err != nil {
		c.subCreatesLost.Add(1)
	}
	return res, sentIn.Load(), err
}

// orphanSubscriptionNeedsSubMuxLock reports whether a Publish response for a subscription
// the client does not know is to be answered by deleting that subscription:
// a CreateSubscription request failed without telling whether the server
// created the subscription, and no subscription is being created right now
// whose first notification could have overtaken its registration.
//
// It must be called with subMux held, which orders it with the registration
// of the subscriptions.
func (c *Client) orphanSubscriptionNeedsSubMuxLock() bool {
	return c.subCreatesLost.Load() > 0 && c.subCreating.Load() == 0
}

// deleteOrphanSubscription deletes a subscription of the session that the
// client does not know. Failing is fine: the subscription shows up again
// with its next keep-alive message.
func (c *Client) deleteOrphanSubscription(ctx context.Context, id uint32) {
	res, err := send[ua.DeleteSubscriptionsResponse](ctx, c, &ua.DeleteSubscriptionsRequest{SubscriptionIDs: []uint32{id}})
	if err != nil {
		c.cfg.logger.Debug("publish: deleting unknown subscription failed", "sub_id", id, "error", err)
		return
	}
	if len(res.Results) != 1 || res.Results[0] != ua.StatusOK {
		// Not there any more: it was a subscription the caller cancelled.
		return
	}
	c.cfg.logger.Warn("publish: deleted a subscription that a failed CreateSubscription request left behind", "sub_id", id)
	// One request left at most one subscription behind.
	for {
		n := c.subCreatesLost.Load()
		if n <= 0 || c.subCreatesLost.CompareAndSwap(n, n-1) {
			return
		}
	}
}

// SubscriptionIDs gets a list of subscriptionIDs.
func (c *Client) SubscriptionIDs() []uint32 {
	c.subMux.RLock()
	defer c.subMux.RUnlock()

	var ids []uint32
	for id := range c.subs {
		ids = append(ids, id)
	}
	return ids
}

// partitionSubscriptions splits the registered subscriptions into those that
// are expected to exist on the server and those whose last recreation failed
// and that therefore have to be recreated from scratch.
func (c *Client) partitionSubscriptions() (intact, broken []uint32) {
	c.subMux.RLock()
	defer c.subMux.RUnlock()

	for id, sub := range c.subs {
		if sub.needsRecreate {
			broken = append(broken, id)
		} else {
			intact = append(intact, id)
		}
	}
	return intact, broken
}

// recreateSubscription creates a new subscription with the same
// parameters, publishing mode, monitored items and triggering links to
// replace the previous one. err is set when the subscription could not be
// recreated; missing is set when it was, but the server did not create all
// of its triggering links again.
//
// subMux is held only to take the subscription out of the client and to put
// it back, not across the round trips (DeleteSubscriptions,
// CreateSubscription, CreateMonitoredItems, the triggering links). Meanwhile
// the subscription is counted as being created (subCreating), so that a
// Publish response for its new id is not taken for one a lost
// CreateSubscription left behind, and a Cancel of it ends the recreation
// (recreateCreate checks it under subMux when it registers the new id).
func (c *Client) recreateSubscription(ctx context.Context, id uint32) (missing, err error) {
	c.awaitGap(ctx, id)

	c.subMux.Lock()
	sub, ok := c.subs[id]
	if !ok {
		c.subMux.Unlock()
		return nil, ua.StatusBadSubscriptionIDInvalid
	}
	// forgetSubscription pauses the publish loop when this was the last
	// subscription. Resume after a successful recreate so standalone callers
	// (outside the reconnect path) do not leave publishing permanently paused.
	c.forgetSubscriptionNeedsSubMuxLock(ctx, id)
	sub.outForRecreate = true
	c.subCreating.Add(1)
	c.subMux.Unlock()
	defer c.subCreating.Add(-1)

	_ = sub.recreateDelete(ctx)
	if err := sub.recreateCreate(ctx); err != nil {
		c.subMux.Lock()
		sub.outForRecreate = false
		// Do not lose the subscription: without an entry in c.subs no later
		// recovery would ever try again and its consumer would silently
		// stop receiving data. recreateCreate registers the subscription
		// itself once the server has assigned a new id; if it failed before
		// that, put it back under the id it is known by. A cancelled
		// subscription stays gone.
		if _, ok := c.subs[sub.id()]; !ok && !sub.cancelRequested {
			c.subs[sub.id()] = sub
			c.subGen++
			stats.Subscription().Add("Count", 1)
			c.updatePublishTimeoutNeedsSubMuxLock()
		}
		// Whatever exists on the server now is incomplete (for example a
		// subscription without its monitored items).
		sub.needsRecreate = true
		cancelled := sub.cancelRequested
		c.subMux.Unlock()
		// A cancelled subscription has nothing left on the server:
		// recreateDelete deleted the old one, and recreateCreate the new
		// one it registered or found cancelled. Its consumer is told
		// nothing more.
		if !cancelled {
			sub.notifyNotRecreated(ctx, err)
		}
		return nil, err
	}
	c.subMux.Lock()
	sub.needsRecreate = false
	c.subMux.Unlock()
	// A link the server refuses now would be refused by every later
	// attempt as well: the subscription delivers without it rather than
	// being recreated over and over.
	missing = sub.restoreTriggering(ctx)
	c.resumeSubscriptions(ctx)
	return missing, nil
}

// recreatedEvent is the SubscriptionRecoveryEvent of the subscription id
// that recreateSubscription recreated. missing are the triggering links the
// server did not create again: the recovery is then partial.
func recreatedEvent(id uint32, detail string, missing error) SubscriptionRecoveryEvent {
	ev := SubscriptionRecoveryEvent{
		SubscriptionID: id,
		Outcome:        SubscriptionRecoveryRecreated,
		Detail:         detail,
	}
	if missing != nil {
		ev.Outcome = SubscriptionRecoveryPartial
		ev.Detail = detail + "; triggering links not restored: " + missing.Error()
	}
	return ev
}

// Republish requests retransmission of a notification message for a subscription.
//
// The response is returned to the caller without mutating subscription delivery
// state or inserting into notification channels. Automatic reconnect recovery
// uses a separate internal path that may dispatch recovered notifications.
//
// Part 4, Section 5.14.6.
func (c *Client) Republish(ctx context.Context, subscriptionID, sequenceNumber uint32) (*ua.RepublishResponse, error) {
	stats.Client().Add("Republish", 1)

	req := &ua.RepublishRequest{
		SubscriptionID:           subscriptionID,
		RetransmitSequenceNumber: sequenceNumber,
	}
	return send[ua.RepublishResponse](ctx, c, req)
}

// TransferSubscriptions asks the server to transfer the given subscriptions
// to the current session. Returns the full TransferSubscriptionsResponse,
// including per-subscription TransferResults.
//
// Part 4, Section 5.14.7.
func (c *Client) TransferSubscriptions(ctx context.Context, subscriptionIDs []uint32, sendInitialValues bool) (*ua.TransferSubscriptionsResponse, error) {
	stats.Client().Add("TransferSubscriptions", 1)

	req := &ua.TransferSubscriptionsRequest{
		SubscriptionIDs:   subscriptionIDs,
		SendInitialValues: sendInitialValues,
	}
	ctx, in := c.withSentIn(ctx)
	res, err := send[ua.TransferSubscriptionsResponse](ctx, c, req)
	if err == nil && res != nil {
		// The subscriptions of this client that moved now live in the session
		// the request was sent in, and so do those that were there already
		// (Bad_NothingToDo, Part 4 §5.14.7.4): an earlier request moved them,
		// and its response was lost.
		c.subMux.RLock()
		for i, r := range res.Results {
			if i < len(subscriptionIDs) && r != nil && (r.StatusCode == ua.StatusOK || r.StatusCode == ua.StatusBadNothingToDo) {
				if sub := c.subs[subscriptionIDs[i]]; sub != nil {
					sub.session.Store(in.Load())
				}
			}
		}
		c.subMux.RUnlock()
	}
	return res, err
}

// transferSubscriptions is used by reconnect to transfer subscriptions of the
// previous session to the current one without sending initial values.
func (c *Client) transferSubscriptions(ctx context.Context, ids []uint32) (*ua.TransferSubscriptionsResponse, error) {
	return c.TransferSubscriptions(ctx, ids, false)
}

// republishSubscriptions sends republish requests for the given subscription id.
// It returns the republishResult so the caller can emit a SubscriptionRecoveryEvent.
func (c *Client) republishSubscription(ctx context.Context, id uint32, availableSeq []uint32) (republishResult, error) {
	c.subMux.RLock()
	sub := c.subs[id]
	c.subMux.RUnlock()

	if sub == nil {
		return republishResult{}, fmt.Errorf("%w: id=%d", errors.ErrInvalidSubscriptionID, id)
	}

	c.cfg.logger.Debug("republishing subscription", "sub_id", sub.id())
	rr, err := c.sendRepublishRequests(ctx, sub, availableSeq)
	if err != nil {
		switch {
		case errors.Is(err, ua.StatusBadSubscriptionIDInvalid):
			c.cfg.logger.Debug("republish failed, subscription invalid", "sub_id", sub.id())
			return rr, fmt.Errorf("%w: subscription %d is invalid", errors.ErrInvalidSubscriptionID, sub.id())
		default:
			return rr, err
		}
	}
	return rr, nil
}

// republishResult carries the outcome of a sendRepublishRequests call so the
// caller can emit a structured SubscriptionRecoveryEvent.
type republishResult struct {
	// gapDetected is true when the client's expected next sequence number was
	// absent from the server's retransmission buffer (unrecoverable data loss).
	gapDetected bool
	// republishedCount is the number of notifications successfully recovered.
	republishedCount int
}

// sendRepublishRequests sends republish requests for the given subscription
// until it gets a BadMessageNotAvailable which implies that there are no
// more messages to restore. It returns a republishResult describing what
// happened so the caller can surface a SubscriptionRecoveryEvent.
func (c *Client) sendRepublishRequests(ctx context.Context, sub *Subscription, availableSeq []uint32) (republishResult, error) {
	return c.sendRepublishRequestsUpTo(ctx, maxRepublish, sub, availableSeq)
}

func (c *Client) sendRepublishRequestsUpTo(ctx context.Context, limit int, sub *Subscription, availableSeq []uint32) (republishResult, error) {
	var result republishResult

	// Republishing reads and advances the subscription's sequence numbers and
	// delivers to its consumer, just like the publish loop does for a live
	// PublishResponse. deliverMu keeps the two apart, see processResponse. It
	// is not held across the Republish requests: a message is delivered only
	// if the subscription still expects it when the response is there (the
	// gap filling of the publish loop may have delivered it meanwhile, see
	// republishForGap).
	c.deliverMu.Lock()
	// If our expected next sequence number isn't in the server's retransmission queue
	// some notifications may have been lost. We log a warning and continue rather than
	// failing because data loss during reconnection is expected per Part 4 §6.7.
	if retransmissionGap(availableSeq, sub.nextSeq) {
		c.cfg.logger.Warn("next sequence number not in retransmission buffer", "sub_id", sub.id(), "next_seq", sub.nextSeq, "available_seq", availableSeq)
		result.gapDetected = true
		c.observeLost(sub.id(), sub.nextSeq, firstAvailableAfter(availableSeq, sub.nextSeq)-1, "not in the retransmission queue of the server after a reconnect")
	}
	c.deliverMu.Unlock()

	for range limit {
		c.deliverMu.Lock()
		req := &ua.RepublishRequest{
			SubscriptionID:           sub.id(),
			RetransmitSequenceNumber: sub.nextSeq,
		}
		c.deliverMu.Unlock()

		c.cfg.logger.Debug("republishing subscription", "sub_id", req.SubscriptionID, "seq_num", req.RetransmitSequenceNumber)

		s := c.Session()
		if s == nil {
			c.cfg.logger.Debug("republishing subscription aborted", "sub_id", req.SubscriptionID)
			return result, ua.StatusBadSessionClosed
		}

		sc := c.SecureChannel()
		if sc == nil {
			c.cfg.logger.Debug("republishing subscription aborted", "sub_id", req.SubscriptionID)
			return result, ua.StatusBadNotConnected
		}

		var res *ua.RepublishResponse
		err := sc.SendRequest(ctx, req, s.resp.AuthenticationToken, func(v ua.Response) error {
			return assign(v, &res)
		})
		c.cfg.logger.Debug("republish response", "response", res, "error", err)

		switch {
		case errors.Is(err, ua.StatusBadMessageNotAvailable):
			c.cfg.logger.Debug("republishing subscription OK", "sub_id", req.SubscriptionID)
			return result, nil

		case err != nil:
			c.cfg.logger.Debug("republishing subscription failed", "sub_id", req.SubscriptionID, "error", err)
			return result, err

		default:
			status := ua.StatusBad
			if res != nil {
				status = res.ResponseHeader.ServiceResult
			}

			if status != ua.StatusOK {
				c.cfg.logger.Debug("republishing subscription failed", "sub_id", req.SubscriptionID, "status", status)
				return result, status
			}

			// Only the message asked for is a retransmission. A Good response
			// with another one (opcua-asyncio answers a sequence number it
			// does not hold with an empty message, sequence number 0) means
			// the server has no more to retransmit, as BadMessageNotAvailable
			// does: taking its number would rewind the subscription's
			// sequence numbers and ask for the same message again and again.
			if res.NotificationMessage == nil || res.NotificationMessage.SequenceNumber != req.RetransmitSequenceNumber {
				got := uint32(0)
				if res.NotificationMessage != nil {
					got = res.NotificationMessage.SequenceNumber
				}
				c.cfg.logger.Debug("republish answered without the requested message", "sub_id", req.SubscriptionID,
					"seq_num", req.RetransmitSequenceNumber, "got_seq_num", got)
				return result, nil
			}

			// Process the republished notification and advance sequence
			// number, unless it was delivered meanwhile.
			c.deliverMu.Lock()
			if sub.nextSeq == req.RetransmitSequenceNumber {
				c.notifySubscription(ctx, sub, res.NotificationMessage)
				sub.lastSeq = res.NotificationMessage.SequenceNumber
				sub.nextSeq = sub.lastSeq + 1
				result.republishedCount++
				c.cfg.logger.Debug("republished notification", "seq_num", res.NotificationMessage.SequenceNumber, "sub_id", sub.id())
			}
			next := sub.nextSeq
			c.deliverMu.Unlock()

			if len(availableSeq) > 0 && !slices.Contains(availableSeq, next) {
				c.cfg.logger.Debug("republishing subscription complete", "sub_id", sub.id())
				return result, nil
			}
		}

		// more notifications may be buffered: fetch the next one, unless
		// the client is shutting down
		if err := ctx.Err(); err != nil {
			return result, err
		}
	}
	// What the server still has is not asked for.
	c.cfg.logger.Warn("republishing subscription given up", "sub_id", sub.id(), "republished", limit)
	result.gapDetected = true
	return result, nil
}

// maxRepublish is how many notification messages of a subscription are asked for
// in one recovery, more than a server keeps for retransmission.
const maxRepublish = 10_000

// retransmissionGap reports whether notification messages from nextSeq on
// were lost: the server's retransmission queue (the available sequence
// numbers of a TransferResult, Part 4 §5.14.7.2) holds messages sent after
// nextSeq but not nextSeq itself. Numbers below nextSeq are messages the
// client received but has not acknowledged yet; when the queue holds only
// those, the server has sent nothing since and nothing is missing. Sequence
// numbers wrap around, so they are compared as serial numbers: seq comes
// after nextSeq when it is less than half the number space ahead.
func retransmissionGap(availableSeq []uint32, nextSeq uint32) bool {
	if slices.Contains(availableSeq, nextSeq) {
		return false
	}
	for _, seq := range availableSeq {
		if d := seq - nextSeq; d != 0 && d < 1<<31 {
			return true
		}
	}
	return false
}

// registerSubscriptionNeedsSubMuxLock registers a subscription that was
// created in the session in.
func (c *Client) registerSubscriptionNeedsSubMuxLock(sub *Subscription, in *Session) error {
	if sub.id() == 0 {
		return ua.StatusBadSubscriptionIDInvalid
	}

	if _, ok := c.subs[sub.id()]; ok {
		return fmt.Errorf("%w: id=%d", errors.ErrInvalidSubscriptionID, sub.id())
	}

	c.subs[sub.id()] = sub
	c.subGen++
	sub.session.Store(in)
	sub.lastActivity.Store(time.Now().UnixNano())
	return nil
}

// silentSubscriptionFloor is the shortest time without a message after which
// a subscription counts as silent, see markSilentSubscriptions.
const silentSubscriptionFloor = 5 * time.Second

// touchSubscriptions restarts the silence clock of every subscription. It is
// called when publishing (re)starts: what a subscription did not receive
// while nothing was received at all says nothing about it.
func (c *Client) touchSubscriptions() {
	now := time.Now().UnixNano()
	c.lastPublishResponse.Store(now)
	c.subMux.RLock()
	defer c.subMux.RUnlock()
	for _, sub := range c.subs {
		sub.lastActivity.Store(now)
	}
}

// markSilentSubscriptions marks the subscriptions for recreation that the
// server has stopped serving, and returns how many it marked.
//
// A server sends a message for every subscription at least once per
// keep-alive interval (Part 4 §5.14.1.1). A subscription for which nothing
// has arrived for three such intervals (and at least
// silentSubscriptionFloor), while Publish responses for other subscriptions
// of the session did keep arriving all that time, does not exist on the
// server any more, or not in this session: it was deleted behind the
// client's back, or it stayed behind in a session the client has left. No
// error ever tells; without this check the client would report Connected
// with a subscription that never delivers again.
//
// The silence is measured against the last Publish response of any
// subscription, not against the clock: while the publish loop is paused,
// blocked by a consumer that does not read, or the connection is slow,
// nothing arrives for anybody and no subscription is singled out.
func (c *Client) markSilentSubscriptions() int {
	last := c.lastPublishResponse.Load()
	marked := 0
	c.subMux.Lock()
	defer c.subMux.Unlock()
	for _, sub := range c.subs {
		if sub.needsRecreate {
			continue
		}
		sub.paramsMu.Lock()
		limit := 3 * time.Duration(sub.RevisedMaxKeepAliveCount) * sub.RevisedPublishingInterval
		sub.paramsMu.Unlock()
		if limit < silentSubscriptionFloor {
			limit = silentSubscriptionFloor
		}
		seen := sub.lastActivity.Load()
		if seen == 0 {
			// registered without a time stamp: count from now
			sub.lastActivity.Store(time.Now().UnixNano())
			continue
		}
		if time.Duration(last-seen) > limit {
			c.cfg.logger.Warn("subscription is silent although others are served, scheduling its recreation", "sub_id", sub.id(), "silent_for", limit)
			sub.needsRecreate = true
			marked++
		}
	}
	return marked
}

// forgetSubscriptionOf removes sub from the client and returns the id it was
// registered with; recreated reports that recreateSubscription has it out of
// the client right now.
func (c *Client) forgetSubscriptionOf(ctx context.Context, sub *Subscription) (id uint32, recreated bool) {
	c.subMux.Lock()
	defer c.subMux.Unlock()

	id = sub.id()
	if c.subs[id] == sub {
		c.forgetSubscriptionNeedsSubMuxLock(ctx, id)
	}
	sub.cancelRequested = true
	return id, sub.outForRecreate
}

func (c *Client) forgetSubscriptionNeedsSubMuxLock(ctx context.Context, id uint32) {
	delete(c.subs, id)
	c.updatePublishTimeoutNeedsSubMuxLock()
	stats.Subscription().Add("Count", -1)

	if len(c.subs) == 0 {
		// Pause the publish loop. This runs under the subscription mutex and
		// never blocks, see setPublishPaused.
		c.setPublishPaused(true)
	}
}

func (c *Client) updatePublishTimeoutNeedsSubMuxLock() {
	maxTimeout := uasc.MaxTimeout
	for _, s := range c.subs {
		if d := s.publishTimeout(); d < maxTimeout {
			maxTimeout = d
		}
	}
	c.setPublishTimeout(maxTimeout)
}

func (c *Client) notifySubscriptionOfError(ctx context.Context, subID uint32, err error) {
	c.subMux.RLock()
	s := c.subs[subID]
	c.subMux.RUnlock()

	if s == nil {
		return
	}
	s.notifyError(ctx, &PublishNotificationData{Error: err})
}

func (c *Client) notifyAllSubscriptionsOfError(ctx context.Context, err error) {
	c.subMux.RLock()
	defer c.subMux.RUnlock()

	for _, s := range c.subs {
		s.notifyError(ctx, &PublishNotificationData{Error: err})
	}
}

func (c *Client) notifySubscription(ctx context.Context, sub *Subscription, notif *ua.NotificationMessage) {
	// Note: Publish ACK results are already handled in handleAcksNeedsSubMuxLock().
	// See https://github.com/otfabric/go-opcua/issues/337 for discussion.

	if notif == nil {
		sub.notify(ctx, &PublishNotificationData{
			SubscriptionID: sub.id(),
			Error:          errors.ErrEmptyResponse,
		})
		return
	}

	// Part 4, 7.26 NotificationMessage
	for _, data := range notif.NotificationData {
		// Part 4, 7.25 NotificationData parameters
		if data == nil || data.Value == nil {
			sub.notify(ctx, &PublishNotificationData{
				SubscriptionID: sub.id(),
				Error:          errors.ErrEmptyResponse,
			})
			continue
		}

		switch v := data.Value.(type) {
		// Part 4, 7.25.2 DataChangeNotification parameter
		// Part 4, 7.25.3 EventNotificationList parameter
		// Part 4, 7.25.4 StatusChangeNotification parameter
		case ua.Notification:
			// The types of new structures are resolved in a session
			// that is up; during a recovery the resolved ones are used.
			c.decodeResponse(ctx, v, c.State() == Connected && !c.publishRecoveryInProgress())
			sub.notify(ctx, &PublishNotificationData{
				SubscriptionID: sub.id(),
				Value:          v,
			})

		// Error
		default:
			sub.notify(ctx, &PublishNotificationData{
				SubscriptionID: sub.id(),
				Error:          fmt.Errorf("%w: %T", errors.ErrInvalidResponseType, data.Value),
			})
		}
	}
}

// The publish loop is controlled by a piece of state, publishPaused, rather
// than by the order in which pause and resume signals arrive: the signals
// travel on two separate channels, so their relative order is lost, and a
// pause that overtakes a later resume would leave the loop paused for good
// while subscriptions exist. pausech and resumech only wake the loop up so
// that it looks at the state again.

// setPublishRecovering marks the start and the end of a connection recovery.
// While a recovery is in progress the publish loop is held regardless of
// publishPaused: the recovery republishes missed notifications, and a live
// PublishResponse delivered at the same time would break their order. A
// plain pause would not do, because Subscribe (which can succeed as soon as
// the new session is up) resumes publishing.
func (c *Client) setPublishRecovering(recovering bool) {
	c.publishMu.Lock()
	c.publishRecovering = recovering
	c.publishMu.Unlock()

	ch := c.resumech
	if recovering {
		ch = c.pausech
	}
	select {
	case ch <- struct{}{}:
	default:
	}
}

// publishRecoveryInProgress reports whether a connection recovery is in
// progress.
func (c *Client) publishRecoveryInProgress() bool {
	c.publishMu.Lock()
	defer c.publishMu.Unlock()
	return c.publishRecovering
}

// setPublishPaused sets whether the publish loop should be paused and wakes
// it up. It never blocks: if the wake-up buffer is full the loop is already
// going to re-read the state.
func (c *Client) setPublishPaused(paused bool) {
	c.publishMu.Lock()
	c.publishPaused = paused
	if !paused {
		// A new generation invalidates the pause a failing publish attempt
		// that started earlier is about to request, see pausePublishIfGen.
		c.publishGen++
	}
	c.publishMu.Unlock()

	ch := c.resumech
	if paused {
		ch = c.pausech
	}
	select {
	case ch <- struct{}{}:
	default:
	}
}

// publishState returns whether the publish loop has to hold (it is paused or
// a recovery is in progress) and the current resume generation.
func (c *Client) publishState() (paused bool, gen uint64) {
	c.publishMu.Lock()
	defer c.publishMu.Unlock()
	return c.publishPaused || c.publishRecovering, c.publishGen
}

// pausePublishIfGen pauses the publish loop after a failed publish attempt
// unless the loop was resumed since the attempt started. Such a resume means
// that whatever made the attempt fail (typically a lost connection) has
// already been repaired, and pausing now would never be undone.
func (c *Client) pausePublishIfGen(gen uint64) {
	c.publishMu.Lock()
	if c.publishGen == gen {
		c.publishPaused = true
	}
	c.publishMu.Unlock()
}

// pauseSubscriptions suspends the publish loop.
// It has no effect if the publish loop is already paused.
func (c *Client) pauseSubscriptions(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	c.setPublishPaused(true)
}

// resumeSubscriptions restarts the publish loop.
// It has no effect if the publish loop is not paused.
func (c *Client) resumeSubscriptions(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	c.setPublishPaused(false)
}

// monitorSubscriptions sends publish requests and handles publish responses
// for all active subscriptions.
//
// It keeps publishRequestTarget Publish requests outstanding, each sent and
// answered by a goroutine of its own, and waits for them before it returns.
func (c *Client) monitorSubscriptions(ctx context.Context) {
	defer c.cfg.logger.Debug("monitorSubscriptions: done")

	done := make(chan struct{}, c.cfg.publishRequestBound())
	inflight := 0
	defer func() {
		for ; inflight > 0; inflight-- {
			<-done
		}
	}()

	for {
		if ctx.Err() != nil {
			c.cfg.logger.Debug("monitorSubscriptions: ctx.Done()")
			return
		}

		paused, gen := c.publishState()
		if paused || inflight >= c.publishRequestTarget() {
			if paused {
				c.cfg.logger.Debug("monitorSubscriptions: pause")
			}
			select {
			case <-ctx.Done():
			case <-c.resumech:
			case <-c.pausech:
			case <-done:
				inflight--
			}
			continue
		}

		// drop wake-ups that are already reflected in the state
		select {
		case <-c.resumech:
		default:
		}
		select {
		case <-c.pausech:
		default:
		}

		inflight++
		go func() {
			// Deferred: a callback that ends the goroutine
			// (runtime.Goexit, ClientMetrics) gives the place back too.
			defer func() { done <- struct{}{} }()
			if err := c.publish(ctx); err != nil {
				c.cfg.logger.Debug("monitorSubscriptions: error", "error", err)
				c.pausePublishIfGen(gen)
			}
		}()
	}
}

// sessionPublishLimit is the number of Publish requests a server takes in a
// session, learnt from its Bad_TooManyPublishRequests.
type sessionPublishLimit struct {
	session *Session
	limit   int
}

// publishRequestTarget returns how many Publish requests the publish loop
// keeps outstanding: one per Subscription and one more, so that the server
// holds a request for every publishing timer that expires while a response
// is on its way (the ConformanceUnits Subscription Client Basic and
// Subscription Client Publish Multiple of OPC 10000-7; OPC 10000-4
// §5.14.5.1). It is at most the MaxPublishRequests bound, and at most the
// limit the server set in the current session.
func (c *Client) publishRequestTarget() int {
	c.subMux.RLock()
	n := len(c.subs) + 1
	c.subMux.RUnlock()
	n = min(n, c.cfg.publishRequestBound())
	if l := c.publishLimit.Load(); l != nil && l.session == c.Session() {
		n = min(n, l.limit)
	}
	return max(n, 1)
}

// lowerPublishLimit is the answer to Bad_TooManyPublishRequests for one of
// outstanding Publish requests sent in session: "The Server has reached the
// maximum number of queued Publish requests" (OPC 10000-4 §5.14.5.3), so it
// holds the others, and the client "shall not issue another Publish request
// before one of its outstanding Publish requests is returned from the
// Server" (§5.14.5.1). The session gets no more than those others from now
// on, and at least one.
func (c *Client) lowerPublishLimit(session *Session, outstanding int) {
	limit := max(outstanding-1, 1)
	for {
		cur := c.publishLimit.Load()
		if cur != nil && cur.session == session && cur.limit <= limit {
			return
		}
		if c.publishLimit.CompareAndSwap(cur, &sessionPublishLimit{session: session, limit: limit}) {
			c.cfg.logger.Debug("publish: the server takes fewer Publish requests", "limit", limit)
			return
		}
	}
}

// publish sends a publish request and handles the response.
func (c *Client) publish(ctx context.Context) error {
	// The request takes the pending acknowledgements along; the response
	// answers for them (handleAcksNeedsSubMuxLock), and a request that
	// fails gives them back for the next one.
	c.subMux.Lock()
	acks := c.pendingAcks
	c.pendingAcks = []*ua.SubscriptionAcknowledgement{}
	gen := c.subGen
	c.subMux.Unlock()
	c.cfg.logger.Debug("publish: acks", "acks", acks)

	// send the next publish request
	// note that res contains data even if an error was returned
	sendCtx, sentIn := c.withSentIn(ctx)
	p := &receivedPublish{sentIn: sentIn, acks: acks}
	outstanding := int(c.publishOutstanding.Add(1))
	res, err := c.sendPublishRequest(receipt.With(sendCtx, receipt.Options{
		Received: func(res ua.Response) { c.receivePublish(p, res) },
	}), acks)
	c.publishOutstanding.Add(-1)
	switch {
	case err == nil:
		c.receivePublish(p, res) // unless the secure channel did
	case !c.abandonPublish(p):
		// The request timed out or was given up just as its response was
		// received: it is in the queue, and takes the acknowledgements.
		err = nil
	}
	stats.RecordError(err)
	if err != nil {
		c.restorePendingAcks(acks)
	}
	session := sentIn.Load()
	left := session != c.Session() || session != nil && session == c.leaving.Load()
	switch {
	case err != nil && left && (staleSessionError(err) || errors.Is(err, ua.StatusBadNoSubscription)):
		// The request was sent in a session the client has left in the
		// meantime (the application activated another one, or the reconnect
		// logic replaced it), and the server says that this session is
		// gone, or that it has no subscriptions left: the reconnect logic
		// has just transferred them to the new session, and the server
		// answers the Publish requests of the old one with
		// Bad_NoSubscription (Part 4 §5.14.5.3). That is no news and says
		// nothing about the session the client has now: carry on publishing
		// there. Returning the error would pause the publish loop, and
		// nothing would resume it; marking the subscriptions broken would
		// recreate the ones that were just transferred, losing their
		// notifications.
		c.cfg.logger.Debug("publish: error for a session the client has left, ignoring", "error", err)
	case errors.Is(err, io.EOF):
		c.cfg.logger.Debug("publish: eof: pausing publish loop")
		return err

	case errors.Is(err, ua.StatusBadSessionNotActivated):
		c.cfg.logger.Debug("publish: session not active, pausing publish loop")
		return err

	case errors.Is(err, ua.StatusBadSessionIDInvalid):
		c.cfg.logger.Debug("publish: session not valid, pausing publish loop")
		return err

	case errors.Is(err, ua.StatusBadServerNotConnected):
		c.cfg.logger.Debug("publish: no connection, pausing publish loop")
		return err

	case errors.Is(err, ua.StatusBadSequenceNumberUnknown):
		c.cfg.logger.Debug("publish: sequence number unknown during ACK", "error", err)

	case errors.Is(err, ua.StatusBadTooManyPublishRequests):
		c.lowerPublishLimit(session, outstanding)
		c.cfg.logger.Debug("publish: too many publish requests, backing off for 1s", "error", err)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}

	case errors.Is(err, ua.StatusBadTimeout):
		c.cfg.logger.Debug("publish: timeout, ignoring", "error", err)

	case errors.Is(err, ua.StatusBadNoSubscription):
		// The session has no subscription on the server. If the client
		// believes it has some that existed when the request was sent, they
		// ended on the server (expired or deleted): recreate them. The
		// responses received before this one may tell of their end, and
		// wait for the goroutines of other Publish requests: a subscription
		// that another session took (Good_SubscriptionTransferred, OPC
		// 10000-4 §5.14.7.1) is not this client's to recreate.
		c.cfg.logger.Debug("publish: no subscriptions but the publishing loop is still running", "error", err)
		c.deliverAllReceived(ctx)
		if c.cfg.sechan.AutoReconnect && c.markSubscriptionsBrokenSince(gen) > 0 {
			c.requestSubscriptionRecovery()
		}
		return err

	case err != nil && res != nil:
		// Irrecoverable error — notify subscribers so they can react.
		// We don't forget the subscription here; the caller is responsible for cleanup.
		if res.SubscriptionID == 0 {
			c.notifyAllSubscriptionsOfError(ctx, err)
		} else {
			c.notifySubscriptionOfError(ctx, res.SubscriptionID, err)
		}
		c.cfg.logger.Debug("publish: publish error", "error", err)
		return err

	case err != nil:
		// The loop pauses, and only a recovery resumes it: tell the
		// subscribers if none follows.
		c.cfg.logger.Debug("publish: unexpected error, pausing publish loop", "error", err)
		if ctx.Err() == nil && c.State() == Connected && endsPublishing(err) {
			c.notifyAllSubscriptionsOfError(ctx, err)
		}
		return err

	default:
		c.publishFaults.Store(0)
		c.subRecoveries.Store(0)
		c.noteActivity(p.res)
		if orphan := c.deliverReceived(ctx, p); orphan != 0 {
			c.deleteOrphanSubscription(ctx, orphan)
		}
	}
	if err != nil && !errors.Is(err, ua.StatusBadTooManyPublishRequests) {
		return c.delayPublish(ctx)
	}
	return nil
}

// delayPublish waits before the Publish request that follows one that failed
// without a pause of the publish loop. The first ones are not held up, a
// server that answers every one with a fault is asked once a second.
func (c *Client) delayPublish(ctx context.Context) error {
	d := publishDelay(c.publishFaults.Add(1))
	if d == 0 {
		return nil
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

// paceSubscriptionRecovery waits before a recovery for Bad_SubscriptionIdInvalid,
// the answer of the server to a Publish request, as delayPublish waits before
// a Publish request: the first recoveries in a row are not held up, then the
// wait doubles up to a second, until a Publish request succeeds. A server that
// answers every Publish request after a recovery so makes the client recover
// at most once a second. It reports false if ctx ended first.
func (c *Client) paceSubscriptionRecovery(ctx context.Context) bool {
	n := c.subRecoveries.Add(1)
	d := publishDelay(n)
	if d == 0 {
		return true
	}
	log := c.cfg.logger.Debug
	if n == publishFreeFaults+1 {
		log = c.cfg.logger.Warn
	}
	log("monitor: the server rejects the subscriptions again before a Publish request succeeded, delaying the recovery",
		"recoveries", n, "delay", d)
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// publishFreeFaults is how many failures in a row delayPublish and
// paceSubscriptionRecovery do not hold up.
const publishFreeFaults = 3

// publishDelay is the delay after faults failed Publish requests in a row.
func publishDelay(faults uint32) time.Duration {
	const free, first = publishFreeFaults, 10 * time.Millisecond
	if faults <= free {
		return 0
	}
	return min(first<<min(faults-free-1, 10), time.Second)
}

// endsPublishing reports whether err is the answer of the server to a Publish
// request, a service fault or an HTTP status, that the connection monitor does
// not recover from. It recovers from the loss of the connection, which is not
// an answer.
func endsPublishing(err error) bool {
	if errors.Is(err, ua.StatusBadCommunicationError) {
		return true
	}
	// The service fault is the code itself; the client wraps its own.
	status, ok := err.(ua.StatusCode)
	return ok && !slices.Contains([]ua.StatusCode{
		ua.StatusBadSecureChannelIDInvalid, ua.StatusBadSecureChannelClosed,
		ua.StatusBadSubscriptionIDInvalid, ua.StatusBadCertificateInvalid,
	}, status)
}

// staleSessionError reports whether err is how a server answers a request of
// a session that was closed or is not known (any more).
func staleSessionError(err error) bool {
	return errors.Is(err, ua.StatusBadSessionClosed) ||
		errors.Is(err, ua.StatusBadSessionIDInvalid) ||
		errors.Is(err, ua.StatusBadSessionNotActivated)
}

// noteActivity notes for markSilentSubscriptions that the response res
// arrived, and for which subscription.
func (c *Client) noteActivity(res *ua.PublishResponse) {
	now := time.Now().UnixNano()
	c.lastPublishResponse.Store(now)
	c.subMux.RLock()
	defer c.subMux.RUnlock()
	if sub, ok := c.subs[res.SubscriptionID]; ok {
		sub.lastActivity.Store(now)
	}
}

// restorePendingAcks gives the acknowledgements of a Publish request that
// failed back, ahead of those collected since, for the next request.
func (c *Client) restorePendingAcks(acks []*ua.SubscriptionAcknowledgement) {
	if len(acks) == 0 {
		return
	}
	c.subMux.Lock()
	defer c.subMux.Unlock()
	collected := c.pendingAcks
	c.pendingAcks = acks
	c.addAcksNeedsSubMuxLock(collected...)
}

// maxPendingAcks is how many acknowledgements wait for the next Publish request.
const maxPendingAcks = 4096

// addAcksNeedsSubMuxLock adds acknowledgements to the pending ones. Of more
// than maxPendingAcks the oldest are dropped: the server keeps the messages of
// these until it needs the room, as those of a client that does not acknowledge.
func (c *Client) addAcksNeedsSubMuxLock(acks ...*ua.SubscriptionAcknowledgement) {
	c.pendingAcks = append(c.pendingAcks, acks...)
	if n := len(c.pendingAcks) - maxPendingAcks; n > 0 {
		for _, ack := range c.pendingAcks[:n] {
			delete(c.ackRetries, ack)
		}
		c.pendingAcks = c.pendingAcks[n:] // a request can still have the array
	}
}

// subscriptionEnded reports whether a notification message carries a
// StatusChangeNotification with a bad status, which means that the server
// has closed the subscription (Part 4 §5.14.1.1 and §7.25.4). A good status
// such as GoodSubscriptionTransferred does not count: the subscription lives
// on, in another session.
func subscriptionEnded(msg *ua.NotificationMessage) bool {
	if msg == nil {
		return false
	}
	for _, data := range msg.NotificationData {
		if data == nil {
			continue
		}
		if sc, ok := data.Value.(*ua.StatusChangeNotification); ok && sc != nil && sc.Status&0x80000000 != 0 {
			return true
		}
	}
	return false
}

// subscriptionTransferred reports whether a notification message carries a
// StatusChangeNotification with Good_SubscriptionTransferred.
func subscriptionTransferred(msg *ua.NotificationMessage) bool {
	if msg == nil {
		return false
	}
	for _, data := range msg.NotificationData {
		if data == nil {
			continue
		}
		if sc, ok := data.Value.(*ua.StatusChangeNotification); ok && sc != nil && sc.Status == ua.StatusGoodSubscriptionTransferred {
			return true
		}
	}
	return false
}

// requestSubscriptionRecovery asks the connection monitor to recreate the
// subscriptions marked with needsRecreate. It never blocks.
func (c *Client) requestSubscriptionRecovery() {
	select {
	case c.subRecoverCh <- struct{}{}:
	default:
	}
}

// recreateSubscriptionLater marks sub for recreation and wakes the connection
// monitor to do it. It never blocks on the network.
func (c *Client) recreateSubscriptionLater(sub *Subscription) {
	c.subMux.Lock()
	sub.needsRecreate = true
	c.subMux.Unlock()
	c.requestSubscriptionRecovery()
}

// markSubscriptionBroken marks the subscription id as one to recreate.
func (c *Client) markSubscriptionBroken(id uint32) {
	c.subMux.Lock()
	defer c.subMux.Unlock()
	if sub := c.subs[id]; sub != nil {
		sub.needsRecreate = true
	}
}

// markSubscriptionsBroken marks every registered subscription as gone on the
// server and returns how many there are.
func (c *Client) markSubscriptionsBroken() int {
	c.subMux.Lock()
	defer c.subMux.Unlock()
	return c.markSubscriptionsBrokenNeedsSubMuxLock()
}

// markSubscriptionsBrokenSince is markSubscriptionsBroken for a Publish
// request that found the session without subscriptions, sent when subGen
// was gen. A subscription registered since then (a recreation completing
// while the request was under way) is not what the server answered about:
// nothing is marked.
func (c *Client) markSubscriptionsBrokenSince(gen uint64) int {
	c.subMux.Lock()
	defer c.subMux.Unlock()
	if c.subGen != gen {
		return 0
	}
	return c.markSubscriptionsBrokenNeedsSubMuxLock()
}

func (c *Client) markSubscriptionsBrokenNeedsSubMuxLock() int {
	for _, sub := range c.subs {
		sub.needsRecreate = true
	}
	return len(c.subs)
}

// recoverBrokenSubscriptions recreates the subscriptions that ended on the
// server although the connection and the session are fine: their lifetime
// expired, or the server deleted them. It is the recreate step of the
// reconnect logic applied to just those subscriptions; the others are not
// touched and keep publishing. The connection state does not change.
//
// It runs on the connection monitor's goroutine, so it cannot overlap with a
// reconnect. A subscription that cannot be recreated stays marked and is
// tried again by the next recovery; its consumer receives the error. One that
// ends right after it was recreated waits for the next recovery too, so that
// a server that ends every subscription is not asked for new ones all the time.
func (c *Client) recoverBrokenSubscriptions(ctx context.Context) {
	_, broken := c.partitionSubscriptions()
	for _, id := range broken {
		if ctx.Err() != nil {
			return
		}
		sub, ended := c.endedAgain(id)
		if ended {
			c.cfg.logger.Debug("subscription ended again, waiting to recreate it", "sub_id", id)
			continue
		}
		missing, err := c.recreateSubscription(ctx, id)
		if err != nil {
			c.cfg.logger.Debug("recreating ended subscription failed", "sub_id", id, "error", err)
			continue
		}
		c.subMux.Lock()
		sub.recreated = time.Now()
		c.subMux.Unlock()
		c.notifyRecoveryFromMonitor(recreatedEvent(id,
			"subscription ended on the server (lifetime expired or deleted); recreated as new, previous notification history lost", missing))
	}
}

// endedAgain returns the subscription id, and reports whether it was recreated
// after it had ended less than ReconnectInterval ago.
func (c *Client) endedAgain(id uint32) (*Subscription, bool) {
	c.subMux.RLock()
	defer c.subMux.RUnlock()
	sub := c.subs[id]
	return sub, sub != nil && !sub.recreated.IsZero() && time.Since(sub.recreated) < c.cfg.sechan.ReconnectInterval
}

// maxAckRetries is how often an acknowledgement the server refused is sent again.
const maxAckRetries = 3

// handleAcksNeedsSubMuxLock handles the results of the acknowledgements sent
// with a Publish request: "The size and order of the list matches the size
// and order of the subscriptionAcknowledgements request parameter" (OPC
// 10000-4 §5.14.5.2). An acknowledgement to try again goes back to the
// pending ones, at most maxAckRetries times.
func (c *Client) handleAcksNeedsSubMuxLock(sent []*ua.SubscriptionAcknowledgement, res []ua.StatusCode) {
	if len(sent) != len(res) {
		c.cfg.logger.Debug("publish: ACK result count mismatch", "got", len(res), "want", len(sent))
		for _, ack := range sent {
			delete(c.ackRetries, ack)
		}
		return
	}

	// find the messages which we have received but which we have not acked.
	var notAcked []*ua.SubscriptionAcknowledgement
	for i, ack := range sent {
		err := res[i]
		switch err {
		case ua.StatusOK:
			// message ack'ed
		case ua.StatusBadSubscriptionIDInvalid:
			// old subscription id -> skip
			c.cfg.logger.Debug("publish: subscription id invalid, skipping", "error", err)
		case ua.StatusBadSequenceNumberUnknown:
			c.cfg.logger.Debug("publish: notification not on server anymore", "sub_id", ack.SubscriptionID, "seq_num", ack.SequenceNumber, "error", err)
		default:
			// otherwise, we try to ack again, but not without end: a
			// server that refuses them all would make every request
			// larger than the one before
			if c.ackRetries[ack] >= maxAckRetries {
				c.cfg.logger.Debug("publish: giving up on ACK", "sub_id", ack.SubscriptionID, "seq_num", ack.SequenceNumber, "error", err)
				break
			}
			c.ackRetries[ack]++
			notAcked = append(notAcked, ack)
			c.cfg.logger.Debug("publish: retrying ACK", "sub_id", ack.SubscriptionID, "seq_num", ack.SequenceNumber, "error", err)
			continue
		}
		delete(c.ackRetries, ack)
	}
	c.addAcksNeedsSubMuxLock(notAcked...)
	c.cfg.logger.Debug("publish: not acked", "not_acked", notAcked)
}

func (c *Client) handleNotificationNeedsSubMuxLock(sub *Subscription, res *ua.PublishResponse) {
	// keep-alive message
	// It carries the sequence number of the next NotificationMessage (Part 4
	// §5.14.1.1): nextSeq is set to the server's value.
	//
	// An older number is not taken: a keep-alive sent before the last
	// message and delivered after it (several Publish requests are
	// outstanding), or one of a server that sends the last sequence number
	// instead of the next.
	if len(res.NotificationMessage.NotificationData) == 0 {
		if !seqBefore(res.NotificationMessage.SequenceNumber, sub.nextSeq) {
			sub.nextSeq = res.NotificationMessage.SequenceNumber
		}
		return
	}

	if res.NotificationMessage.SequenceNumber != sub.nextSeq {
		c.cfg.logger.Debug("publish: unexpected sequence number, data loss?", "sub_id", res.SubscriptionID, "got", res.NotificationMessage.SequenceNumber, "want", sub.nextSeq)
	}

	sub.lastSeq = res.NotificationMessage.SequenceNumber
	sub.nextSeq = sub.lastSeq + 1
	c.addAcksNeedsSubMuxLock(&ua.SubscriptionAcknowledgement{
		SubscriptionID: res.SubscriptionID,
		SequenceNumber: res.NotificationMessage.SequenceNumber,
	})
}

// publishRequestFn, when set, replaces sendPublishRequest. Used by unit tests
// to exercise the publish() error switch without a live SecureChannel. It is
// atomic because the publish loop of a client closed by an earlier test may
// still be on its way out (Close does not wait for it) when a test installs
// the hook.
// The hook gets the acknowledgements of the request; it may send it with
// sendPublishRequestOnWire. The secure channel then reports the response as
// received with the receipt.Options of ctx, which the hook may also do itself.
var publishRequestFn atomic.Pointer[func(ctx context.Context, c *Client, acks []*ua.SubscriptionAcknowledgement) (*ua.PublishResponse, error)]

// sendPublishRequest sends a Publish request with the acknowledgements acks.
func (c *Client) sendPublishRequest(ctx context.Context, acks []*ua.SubscriptionAcknowledgement) (*ua.PublishResponse, error) {
	if fn := publishRequestFn.Load(); fn != nil {
		return (*fn)(ctx, c, acks)
	}
	return c.sendPublishRequestOnWire(ctx, acks)
}

// sendPublishRequestOnWire is sendPublishRequest without the test hook.
func (c *Client) sendPublishRequestOnWire(ctx context.Context, acks []*ua.SubscriptionAcknowledgement) (*ua.PublishResponse, error) {
	req := &ua.PublishRequest{
		SubscriptionAcknowledgements: acks,
	}
	if req.SubscriptionAcknowledgements == nil {
		req.SubscriptionAcknowledgements = []*ua.SubscriptionAcknowledgement{}
	}

	// The request is logged by its fields: SendRequest writes the
	// AuthenticationToken, a secret (Part 4 §7.35), into its header.
	c.cfg.logger.Debug("publish: publish request", "acknowledgements", len(req.SubscriptionAcknowledgements))
	var res *ua.PublishResponse
	err := c.sendWithTimeout(ctx, req, c.publishTimeout(), func(v ua.Response) error {
		return assign(v, &res)
	})
	stats.RecordError(err)
	c.cfg.logger.Debug("publish: publish response", "response", res)
	return res, err
}
