// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"sync"
	"testing"

	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// publishEndFixture is a session with subscriptions that do not run: nothing
// publishes during the test.
type publishEndFixture struct {
	t      *testing.T
	srv    *Server
	subs   *SubscriptionService
	sess   *session
	hdr    *ua.RequestHeader
	faults *faultLog
}

func newPublishEndFixture(t *testing.T) *publishEndFixture {
	t.Helper()
	srv := newTestServer()
	sess := srv.sb.NewSession()
	sess.activated.Store(true)
	return &publishEndFixture{
		t: t, srv: srv, subs: srv.SubscriptionService, sess: sess, faults: recordFaults(srv),
		hdr: &ua.RequestHeader{RequestHandle: 1, AuthenticationToken: sess.AuthTokenID},
	}
}

func (f *publishEndFixture) subscription(id uint32) *Subscription {
	sub := NewSubscription()
	sub.srv = f.subs
	sub.ID = id
	sub.Session = f.sess
	f.subs.Mu.Lock()
	f.subs.Subs[id] = sub
	f.subs.Mu.Unlock()
	return sub
}

func (f *publishEndFixture) publish(reqID uint32) (ua.Response, error) {
	return f.subs.Publish(context.Background(), scNone(), &ua.PublishRequest{
		RequestHeader: f.hdr, SubscriptionAcknowledgements: []*ua.SubscriptionAcknowledgement{},
	}, reqID)
}

func (f *publishEndFixture) delete(ids ...uint32) {
	f.t.Helper()
	resp, err := f.subs.DeleteSubscriptions(context.Background(), nil, &ua.DeleteSubscriptionsRequest{RequestHeader: f.hdr, SubscriptionIDs: ids}, 9)
	require.NoError(f.t, err)
	require.Len(f.t, resp.(*ua.DeleteSubscriptionsResponse).Results, len(ids))
}

// TestDeleteSubscriptions_EndsPublishRequests: "If this is the last
// Subscription for the Session, then all Publish requests still queued for
// that Session are de-queued and shall be returned with Bad_NoSubscription"
// (OPC 10000-4 §5.14.8.1).
//
// Regression: they stayed queued until a subscription was created, or timed
// out.
func TestDeleteSubscriptions_EndsPublishRequests(t *testing.T) {
	f := newPublishEndFixture(t)
	f.subscription(1)
	f.subscription(2)
	for _, id := range []uint32{11, 12} {
		resp, err := f.publish(id)
		require.NoError(t, err)
		require.Nil(t, resp)
	}

	f.delete(1, 99)
	require.Equal(t, []uint32{11, 12}, queuedIDs(f.sess), "a subscription is left")
	f.delete(2)
	require.Empty(t, queuedIDs(f.sess))
	require.Equal(t, []uint32{11, 12}, f.faults.faulted())
	require.Equal(t, ua.StatusBadNoSubscription, f.faults.status[11])
	require.Equal(t, ua.StatusBadNoSubscription, f.faults.status[12])
}

// TestDeleteSubscription_EndsPublishRequests: the same for a subscription the
// server ends itself, whose StatusChangeNotification is sent first.
func TestDeleteSubscription_EndsPublishRequests(t *testing.T) {
	f := newPublishEndFixture(t)
	f.subscription(1)
	_, err := f.publish(11)
	require.NoError(t, err)
	_, err = f.publish(12)
	require.NoError(t, err)
	f.sess.addStatusChange(pendingStatusChange{subID: 1, seq: 1, status: ua.StatusBadTimeout})
	f.subs.DeleteSubscription(1)
	require.Empty(t, queuedIDs(f.sess))
	_, kept := f.sess.takeStatusChange()
	require.Equal(t, kept, len(f.faults.faulted()) == 0, "sent with a Publish request, or kept when it could not be sent")

	// A notification that cannot be sent is kept for the next request.
	f.subscription(2)
	f.srv.queuePublishRequest(f.sess, testPubReq(13)) // without a channel
	f.sess.addStatusChange(pendingStatusChange{subID: 2, seq: 1, status: ua.StatusBadTimeout})
	f.subs.DeleteSubscription(2)
	require.Empty(t, queuedIDs(f.sess))
	change, kept := f.sess.takeStatusChange()
	require.True(t, kept)
	require.Equal(t, uint32(2), change.subID)

	f.subs.DeleteSubscription(2) // not there any more
	f.subs.endPublishRequests(nil)
}

// TestDeleteSessionSubscriptions_LeavesPublishRequests: the Publish requests
// of a session that is closed, and of a server that stops, are not answered
// with Bad_NoSubscription.
func TestDeleteSessionSubscriptions_LeavesPublishRequests(t *testing.T) {
	f := newPublishEndFixture(t)
	for name, end := range map[string]func(){
		"session": func() { f.subs.deleteSessionSubscriptions(f.sess.AuthTokenID) },
		"server":  f.subs.deleteAll,
	} {
		t.Run(name, func(t *testing.T) {
			f.subscription(1)
			_, err := f.publish(11)
			require.NoError(t, err)
			end()
			require.Empty(t, f.faults.faulted())
			require.Equal(t, []uint32{11}, queuedIDs(f.sess))
			<-f.sess.PublishRequests
		})
	}
}

// TestPublish_LastSubscriptionLeaves: a Publish request that meets the end of
// the last subscription is answered, whichever is first.
//
// Regression: one that was queued after the queue was emptied waited for its
// timeout.
func TestPublish_LastSubscriptionLeaves(t *testing.T) {
	f := newPublishEndFixture(t)
	for i := range uint32(2000) {
		sub := f.subscription(i + 1)
		var wg sync.WaitGroup
		var err error
		start := make(chan struct{})
		wg.Go(func() {
			<-start
			_, err = f.publish(i + 1)
		})
		wg.Go(func() {
			<-start
			f.subs.DeleteSubscription(sub.ID)
		})
		close(start)
		wg.Wait()
		if err != nil {
			require.ErrorIs(t, err, ua.StatusBadNoSubscription)
		} else {
			require.Contains(t, f.faults.faulted(), i+1)
		}
		require.Empty(t, f.sess.PublishRequests)
	}
}
