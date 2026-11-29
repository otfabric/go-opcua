// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"math"
	"testing"

	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// sessionSub is a subscription of sess that does not run.
func sessionSub(sess *session, id uint32) *Subscription {
	sub := NewSubscription()
	sub.ID, sub.Session = id, sess
	return sub
}

func sendSeqs(sub *Subscription, seqs ...uint32) {
	for _, seq := range seqs {
		sub.storeSentMessage(&ua.NotificationMessage{SequenceNumber: seq}, nil)
	}
}

// TestRetransmissionQueue_Size: "The Session maintains a retransmission queue
// size of at least two times the number of Publish requests per Session the
// Server supports" (Part 4 §5.14.1.1).
func TestRetransmissionQueue_Size(t *testing.T) {
	srv := newTestServer()
	require.Equal(t, 200, srv.sb.NewSession().retransmission.size())
	srv.sb.publishQueue = 151
	sess := srv.sb.NewSession()
	require.Equal(t, 2*cap(sess.PublishRequests), sess.retransmission.size())
	require.Equal(t, 302, sess.retransmission.size())
	require.Equal(t, 200, (&retransmissionQueue{}).size(), "the zero value")
}

// TestRetransmissionQueue_Overflow: the queue is that of the session, and an
// overflow deletes the oldest sent message of any of its subscriptions.
func TestRetransmissionQueue_Overflow(t *testing.T) {
	sess := newTestServer().sb.NewSession()
	a, b := sessionSub(sess, 1), sessionSub(sess, 2)
	sendSeqs(a, 1)
	sendSeqs(b, 1)
	sendSeqs(a, 2)
	for i := 3; i < sess.retransmission.size(); i++ {
		sendSeqs(b, uint32(i))
	}
	require.Equal(t, []uint32{1, 2}, a.availableSequenceNumbers())
	sendSeqs(b, 1000)
	require.Equal(t, []uint32{2}, a.availableSequenceNumbers(), "the oldest sent message")
	require.True(t, b.retransmittable(1))
	sendSeqs(b, 1001)
	require.False(t, b.retransmittable(1))
	require.True(t, a.retransmittable(2))
}

// TestRetransmissionQueue_Rollover: the oldest message is the one sent
// first, not the one with the lowest sequence number: "If the sequence number
// rolls over, it rolls over to 1" (Part 4 §5.14.1.1).
func TestRetransmissionQueue_Rollover(t *testing.T) {
	sub := NewSubscription()
	size := sub.loose.size()
	seq := uint32(math.MaxUint32 - 2)
	var want []uint32
	for range size + 1 {
		want = append(want, seq)
		sendSeqs(sub, seq)
		seq = nextSequenceNumber(seq)
	}
	require.Equal(t, want[1:], sub.availableSequenceNumbers())
	require.Equal(t, uint32(math.MaxUint32-1), want[1])
	require.Equal(t, uint32(1), want[3], "a message sent after the rollover")
}

// TestRetransmissionQueue_Transfer: "If a Subscription is transferred to
// another Session, the queued NotificationMessages for this Subscription are
// moved from the old to the new Session" (Part 4 §5.14.1.1).
func TestRetransmissionQueue_Transfer(t *testing.T) {
	srv := newTestServer()
	from, to := srv.sb.NewSession(), srv.sb.NewSession()
	moved, stays, other := sessionSub(from, 1), sessionSub(from, 2), sessionSub(to, 3)
	sendSeqs(moved, 1)
	sendSeqs(other, 1)
	sendSeqs(stays, 1)
	sendSeqs(moved, 2)
	sendSeqs(other, 2)

	moved.Mu.Lock()
	moved.moveLocked(to)
	moved.Mu.Unlock()
	require.Same(t, to, moved.Session)
	require.Equal(t, []uint32{1, 2}, moved.availableSequenceNumbers())
	require.Equal(t, []uint32{1}, stays.availableSequenceNumbers())
	require.Len(t, from.retransmission.msgs, 1)
	var order []uint32
	for _, m := range to.retransmission.msgs {
		order = append(order, m.sub.ID*10+m.msg.SequenceNumber)
	}
	require.Equal(t, []uint32{11, 31, 12, 32}, order, "in the order they were sent")

	// The messages that come with a subscription count in the new session.
	for i := range to.retransmission.size() {
		sendSeqs(stays, uint32(i+2))
	}
	stays.Mu.Lock()
	stays.moveLocked(to)
	stays.Mu.Unlock()
	require.Len(t, to.retransmission.msgs, to.retransmission.size())
	require.Empty(t, moved.availableSequenceNumbers())
}

// TestRetransmissionQueue_DeletedSubscription: the messages of a deleted
// subscription leave the queue, and none is added after that.
func TestRetransmissionQueue_DeletedSubscription(t *testing.T) {
	srv := newTestServer()
	svc, sub, _ := newTestSubscription(srv)
	sess := sub.Session
	other := sessionSub(sess, 2)
	sendSeqs(sub, 1, 2)
	sendSeqs(other, 1)
	svc.DeleteSubscription(sub.ID)
	require.Len(t, sess.retransmission.msgs, 1)
	sendSeqs(sub, 3)
	require.Len(t, sess.retransmission.msgs, 1)
	require.Equal(t, []uint32{1}, other.availableSequenceNumbers())
}

// TestRetransmissionQueue_RepublishAfterTransfer: the new session gets the
// queued messages with Republish, the old one does not.
func TestRetransmissionQueue_RepublishAfterTransfer(t *testing.T) {
	srv := newTestServer()
	svc, sub, oldHdr := newTestSubscription(srv)
	to := srv.sb.NewSession()
	asAlice(sub.Session)
	asAlice(to)
	sendSeqs(sub, 1, 2)
	newHdr := &ua.RequestHeader{AuthenticationToken: to.AuthTokenID}
	results, left := svc.transfer(&ua.TransferSubscriptionsRequest{SubscriptionIDs: []uint32{sub.ID}}, to, nil)
	require.Len(t, left, 1)
	require.Equal(t, ua.StatusOK, results[0].StatusCode)
	require.Equal(t, []uint32{1, 2}, results[0].AvailableSequenceNumbers)
	republish := func(h *ua.RequestHeader, seq uint32) ua.StatusCode {
		resp, err := svc.Republish(context.Background(), nil, &ua.RepublishRequest{
			RequestHeader: h, SubscriptionID: sub.ID, RetransmitSequenceNumber: seq}, 1)
		require.NoError(t, err)
		return resp.(*ua.RepublishResponse).ResponseHeader.ServiceResult
	}
	require.Equal(t, ua.StatusOK, republish(newHdr, 2))
	require.Equal(t, ua.StatusBadSubscriptionIDInvalid, republish(oldHdr, 2))
	acks := []*ua.SubscriptionAcknowledgement{{SubscriptionID: sub.ID, SequenceNumber: 2}}
	require.Equal(t, []ua.StatusCode{ua.StatusOK}, svc.ackPublishAcknowledgements(to, acks))
	require.Equal(t, []ua.StatusCode{ua.StatusBadSequenceNumberUnknown}, svc.ackPublishAcknowledgements(to, acks))
	require.Equal(t, ua.StatusBadMessageNotAvailable, republish(newHdr, 2))
}
