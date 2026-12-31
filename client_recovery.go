// SPDX-License-Identifier: MIT

package opcua

import (
	"context"
	"fmt"
	"io"
	"net"
	"slices"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/internal/unreachable"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uacp"
)

// maxRecoveryAttempts bounds how often a recovery starts over because the
// connection or the session was lost while the same request (ActivateSession,
// the Republish of one message, or TransferSubscriptions) was under way. A
// server that never answers the request, or closes the connection on it, would
// otherwise keep the client from ever being connected again; after the last
// attempt the session is replaced or the subscriptions concerned are recreated.
const maxRecoveryAttempts = 10

// connectionLostStatuses are the StatusCodes of a request that was not
// answered, or not in the secure channel the client has.
var connectionLostStatuses = []ua.StatusCode{
	ua.StatusBadTimeout,
	ua.StatusBadNotConnected,
	ua.StatusBadServerNotConnected,
	ua.StatusBadConnectionClosed,
	ua.StatusBadSecureChannelClosed,
	ua.StatusBadSecureChannelIDInvalid,
}

// recovery is what one connection recovery has to remember when it starts
// over because the connection was lost again.
type recovery struct {
	// activateAttempts counts the ActivateSession requests, of the session
	// the client had, that were not answered.
	activateAttempts int
	// transfer is set while the subscriptions may belong to a session the
	// client has given up: the session was replaced and the server has not
	// answered TransferSubscriptions yet.
	transfer bool
	// transferAttempts counts the TransferSubscriptions requests that were
	// not answered.
	transferAttempts int
	// available are the sequence numbers the server holds for
	// retransmission, per subscription transferred (Part 4 §5.14.7.2).
	available map[uint32][]uint32
	// refused is why the server did not transfer a subscription.
	refused map[uint32]ua.StatusCode
	// republished is what was republished so far, per subscription.
	republished map[uint32]republishResult
	// attempts counts the Republish requests for the next message of a
	// subscription that were not answered.
	attempts map[uint32]int
}

// refuse notes that the server did not transfer the subscription id.
func (r *recovery) refuse(id uint32, st ua.StatusCode) {
	if r.refused == nil {
		r.refused = map[uint32]ua.StatusCode{}
	}
	r.refused[id] = st
}

// recreatedDetail is the Detail of the SubscriptionRecoveryEvent of the
// subscription id that was recreated.
func (r *recovery) recreatedDetail(id uint32) string {
	const detail = "subscription recreated as new; previous notification history lost"
	if st, ok := r.refused[id]; ok {
		return fmt.Sprintf("%s: the server did not transfer it, %v", detail, st)
	}
	return detail
}

// add adds rr to what was republished of the subscription id.
func (r *recovery) add(id uint32, rr republishResult) {
	if r.republished == nil {
		r.republished = map[uint32]republishResult{}
		r.attempts = map[uint32]int{}
	}
	sum := r.republished[id]
	sum.gapDetected = sum.gapDetected || rr.gapDetected
	sum.republishedCount += rr.republishedCount
	r.republished[id] = sum
	if rr.republishedCount > 0 {
		r.attempts[id] = 0
	}
}

// forget drops what is known of the subscription id.
func (r *recovery) forget(id uint32) {
	delete(r.available, id)
	delete(r.republished, id)
	delete(r.attempts, id)
}

// event is the SubscriptionRecoveryEvent of the subscription id that was
// republished.
func (r *recovery) event(id uint32) SubscriptionRecoveryEvent {
	rr := r.republished[id]
	available, transferred := r.available[id]
	ev := SubscriptionRecoveryEvent{SubscriptionID: id, SessionReactivated: !transferred, AvailableSequenceNumbers: available}
	how := "transferred"
	if !transferred {
		how = "kept, its session was reactivated"
	}
	switch {
	case rr.gapDetected && rr.republishedCount > 0:
		ev.Outcome = SubscriptionRecoveryPartial
		ev.Detail = fmt.Sprintf("%s, with gap: %d notifications recovered, next sequence number was missing from retransmission buffer", how, rr.republishedCount)
	case rr.gapDetected:
		ev.Outcome = SubscriptionRecoveryUnrecoverableGap
		ev.Detail = how + ", but next sequence number not in server retransmission buffer; notifications permanently lost"
	case rr.republishedCount > 0:
		ev.Outcome = SubscriptionRecoveryRepublished
		ev.Detail = fmt.Sprintf("%s; %d notifications recovered via Republish", how, rr.republishedCount)
	default:
		ev.Outcome = SubscriptionRecoveryTransferred
		ev.Detail = how + "; no buffered notifications to recover"
	}
	return ev
}

// transferInterrupted notes that TransferSubscriptions for ids was not
// answered. The last attempt gives the subscriptions up: they are recreated.
// err is why.
func (c *Client) transferInterrupted(r *recovery, ids []uint32, err error) {
	if notSent(err) {
		return
	}
	r.transferAttempts++
	if r.transferAttempts < maxRecoveryAttempts {
		return
	}
	for _, id := range ids {
		c.markSubscriptionBroken(id)
		r.forget(id)
	}
}

// republishSubscriptions fetches the notification messages of the
// subscriptions ids that the client missed and reports the outcomes. It
// returns the subscriptions the server refuses to republish, which have to be
// recreated.
//
// ok is false when the connection or the session was lost again: the server
// still has the subscriptions, and the recovery has to start over ("the goal
// is to reconnect without losing information", Part 4 §6.7). Each
// subscription then continues from its next expected sequence number.
func (c *Client) republishSubscriptions(ctx context.Context, r *recovery, ids []uint32) (refused []uint32, ok bool) {
	var recovered []uint32
	for _, id := range ids {
		rr, err := c.republishSubscription(ctx, id, r.available[id])
		r.add(id, rr)
		switch {
		case err == nil:
			recovered = append(recovered, id)

		case c.recoveryInterrupted(ctx, err):
			c.cfg.logger.Debug("monitor: republish of subscription interrupted", "sub_id", id, "error", err)
			if !notSent(err) {
				r.attempts[id]++
			}
			if r.attempts[id] >= maxRecoveryAttempts {
				c.markSubscriptionBroken(id)
				r.forget(id)
			}
			return nil, false

		default:
			c.cfg.logger.Debug("monitor: republish of subscription failed", "sub_id", id, "error", err)
			r.forget(id)
			// The recovery event is emitted when it is recreated.
			refused = append(refused, id)
		}
	}
	for _, id := range recovered {
		c.notifyRecovery(r.event(id))
		r.forget(id)
	}
	return refused, true
}

// activationInterrupted reports whether err, of the ActivateSession request
// that moves the client's session to the new secure channel, is not an answer
// of the server, so that the request has to be sent again on another one: "The
// Client shall only create a new Session if ActivateSession fails" (Part 4
// §6.7). The last attempt gives the session up.
//
// The secure channel has just been opened, so a server that answers with
// Bad_SecureChannelIdInvalid refuses the activation.
func (r *recovery) activationInterrupted(ctx context.Context, err error) bool {
	if ctx.Err() != nil {
		return true
	}
	if staleSessionError(err) || errors.Is(err, ua.StatusBadSecureChannelIDInvalid) || !notAnswered(err) {
		return false
	}
	if notSent(err) {
		return true
	}
	r.activateAttempts++
	return r.activateAttempts < maxRecoveryAttempts
}

// recoveryInterrupted reports whether err, of a request of the recovery,
// means that the connection or the session was lost again, rather than how
// the server answers the request. The client then has to re-establish the
// connection and activate the session once more (Part 4 §6.7).
func (c *Client) recoveryInterrupted(ctx context.Context, err error) bool {
	// The secure channel may notice only after the request failed that its
	// connection is gone. A channel without a connection (opc.https, UA JSON)
	// is never lost, only its requests are.
	return ctx.Err() != nil || c.secureChannelLost() || staleSessionError(err) || notAnswered(err)
}

// notSent reports whether err, of a request, means that the server could not be
// reached, so that it has not seen the request. Where every request dials
// (opc.https, UA JSON) that is how an unreachable server shows; with a
// connection of the channel (opc.tcp) it fails Dial, before any request.
func notSent(err error) bool {
	return errors.Is(err, unreachable.Err)
}

// notAnswered reports whether err, of a request, means that the client has no
// response to it.
func notAnswered(err error) bool {
	var (
		peerErr *uacp.Error // the server closes the connection after it
		netErr  net.Error
		status  ua.StatusCode
	)
	switch {
	case errors.Is(err, io.EOF), errors.Is(err, errors.ErrSecureChannelClosed), errors.As(err, &peerErr), errors.As(err, &netErr):
		return true
	case errors.As(err, &status):
		return slices.Contains(connectionLostStatuses, status)
	}
	return false
}
