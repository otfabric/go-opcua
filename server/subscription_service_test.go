// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newTestSubscription(srv *Server) (*SubscriptionService, *Subscription, *ua.RequestHeader) {
	sess := srv.sb.NewSession()
	sub := NewSubscription()
	sub.srv = srv.SubscriptionService
	sub.Session = sess
	sub.ID = 1
	sub.RevisedPublishingInterval = 100
	sub.RevisedLifetimeCount = 10
	sub.RevisedMaxKeepAliveCount = 3
	sub.running = true

	srv.SubscriptionService.Mu.Lock()
	srv.SubscriptionService.Subs[sub.ID] = sub
	srv.SubscriptionService.Mu.Unlock()

	hdr := &ua.RequestHeader{
		RequestHandle:       1,
		AuthenticationToken: sess.AuthTokenID,
	}
	return srv.SubscriptionService, sub, hdr
}

func TestSubscriptionService_Republish(t *testing.T) {
	srv := newTestServer()
	svc, sub, hdr := newTestSubscription(srv)

	t.Run("republish with no stored messages returns not available", func(t *testing.T) {
		req := &ua.RepublishRequest{
			RequestHeader:            hdr,
			SubscriptionID:           sub.ID,
			RetransmitSequenceNumber: 1,
		}
		resp, err := svc.Republish(context.Background(), nil, req, 1)
		require.NoError(t, err)

		repResp := resp.(*ua.RepublishResponse)
		assert.Equal(t, ua.StatusBadMessageNotAvailable, repResp.ResponseHeader.ServiceResult)
	})

	t.Run("republish returns stored message", func(t *testing.T) {
		msg := &ua.NotificationMessage{
			SequenceNumber: 5,
			PublishTime:    time.Now(),
		}
		sub.storeSentMessage(msg, nil)

		req := &ua.RepublishRequest{
			RequestHeader:            hdr,
			SubscriptionID:           sub.ID,
			RetransmitSequenceNumber: 5,
		}
		resp, err := svc.Republish(context.Background(), nil, req, 2)
		require.NoError(t, err)

		repResp := resp.(*ua.RepublishResponse)
		assert.Equal(t, ua.StatusOK, repResp.ResponseHeader.ServiceResult)
		require.NotNil(t, repResp.NotificationMessage)
		assert.Equal(t, uint32(5), repResp.NotificationMessage.SequenceNumber)
	})

	t.Run("republish unknown subscription", func(t *testing.T) {
		req := &ua.RepublishRequest{
			RequestHeader:            hdr,
			SubscriptionID:           999,
			RetransmitSequenceNumber: 1,
		}
		resp, err := svc.Republish(context.Background(), nil, req, 3)
		require.NoError(t, err)

		repResp := resp.(*ua.RepublishResponse)
		assert.Equal(t, ua.StatusBadSubscriptionIDInvalid, repResp.ResponseHeader.ServiceResult)
	})

	t.Run("republish after ACK returns not available", func(t *testing.T) {
		msg := &ua.NotificationMessage{SequenceNumber: 8, PublishTime: time.Now()}
		sub.storeSentMessage(msg, nil)
		results := svc.ackPublishAcknowledgements(sub.Session, []*ua.SubscriptionAcknowledgement{
			{SubscriptionID: sub.ID, SequenceNumber: 8},
		})
		require.Equal(t, []ua.StatusCode{ua.StatusOK}, results)

		req := &ua.RepublishRequest{
			RequestHeader:            hdr,
			SubscriptionID:           sub.ID,
			RetransmitSequenceNumber: 8,
		}
		resp, err := svc.Republish(context.Background(), nil, req, 4)
		require.NoError(t, err)
		repResp := resp.(*ua.RepublishResponse)
		assert.Equal(t, ua.StatusBadMessageNotAvailable, repResp.ResponseHeader.ServiceResult)
	})

	t.Run("wrong request type", func(t *testing.T) {
		_, err := svc.Republish(context.Background(), nil, &ua.ReadRequest{RequestHeader: reqHeader()}, 1)
		assert.Error(t, err)
	})
}

func TestSubscriptionService_TransferSubscriptions(t *testing.T) {
	srv := newTestServer()
	svc, sub, ownHdr := newTestSubscription(srv)
	asAlice(sub.Session)
	requester := srv.sb.NewSession()
	asAlice(requester)
	hdr := &ua.RequestHeader{RequestHandle: 1, AuthenticationToken: requester.AuthTokenID}

	t.Run("transfer existing subscription", func(t *testing.T) {
		req := &ua.TransferSubscriptionsRequest{
			RequestHeader:     hdr,
			SubscriptionIDs:   []uint32{sub.ID},
			SendInitialValues: false,
		}
		resp, err := svc.TransferSubscriptions(context.Background(), nil, req, 1)
		require.NoError(t, err)

		transResp := resp.(*ua.TransferSubscriptionsResponse)
		assert.Equal(t, ua.StatusOK, transResp.ResponseHeader.ServiceResult)
		require.Len(t, transResp.Results, 1)
		assert.Equal(t, ua.StatusOK, transResp.Results[0].StatusCode)
	})

	// "This result code is returned if the Subscription is already owned by
	// the Session used to call TransferSubscription" (Part 4 Table 96).
	t.Run("transfer a subscription of the session", func(t *testing.T) {
		for _, tt := range []struct {
			hdr  *ua.RequestHeader
			want ua.StatusCode
		}{{hdr, ua.StatusBadNothingToDo}, {ownHdr, ua.StatusOK}, {ownHdr, ua.StatusBadNothingToDo}, {hdr, ua.StatusOK}} {
			resp, err := svc.TransferSubscriptions(context.Background(), nil, &ua.TransferSubscriptionsRequest{RequestHeader: tt.hdr, SubscriptionIDs: []uint32{sub.ID}}, 1)
			require.NoError(t, err)
			res := resp.(*ua.TransferSubscriptionsResponse).Results
			require.Len(t, res, 1)
			require.Equal(t, tt.want, res[0].StatusCode)
		}
	})

	t.Run("transfer nonexistent subscription", func(t *testing.T) {
		req := &ua.TransferSubscriptionsRequest{
			RequestHeader:     hdr,
			SubscriptionIDs:   []uint32{999},
			SendInitialValues: false,
		}
		resp, err := svc.TransferSubscriptions(context.Background(), nil, req, 2)
		require.NoError(t, err)

		transResp := resp.(*ua.TransferSubscriptionsResponse)
		require.Len(t, transResp.Results, 1)
		assert.Equal(t, ua.StatusBadSubscriptionIDInvalid, transResp.Results[0].StatusCode)
	})

	t.Run("transfer multiple subscriptions mixed", func(t *testing.T) {
		req := &ua.TransferSubscriptionsRequest{
			RequestHeader:     hdr,
			SubscriptionIDs:   []uint32{sub.ID, 999},
			SendInitialValues: false,
		}
		resp, err := svc.TransferSubscriptions(context.Background(), nil, req, 3)
		require.NoError(t, err)

		transResp := resp.(*ua.TransferSubscriptionsResponse)
		require.Len(t, transResp.Results, 2)
		assert.Equal(t, ua.StatusBadNothingToDo, transResp.Results[0].StatusCode)
		assert.Equal(t, ua.StatusBadSubscriptionIDInvalid, transResp.Results[1].StatusCode)
	})

	t.Run("wrong request type", func(t *testing.T) {
		_, err := svc.TransferSubscriptions(context.Background(), nil, &ua.ReadRequest{RequestHeader: reqHeader()}, 1)
		assert.Error(t, err)
	})
}

func TestSubscription_RetransmissionQueue(t *testing.T) {
	sub := NewSubscription()

	t.Run("store and retrieve message", func(t *testing.T) {
		msg := &ua.NotificationMessage{SequenceNumber: 1}
		sub.storeSentMessage(msg, nil)

		got := sub.resendable(1)
		require.NotNil(t, got)
		assert.Equal(t, uint32(1), got.SequenceNumber)
	})

	t.Run("retrieve nonexistent returns nil", func(t *testing.T) {
		got := sub.resendable(999)
		assert.Nil(t, got)
	})

	t.Run("queue evicts oldest when full", func(t *testing.T) {
		sub2 := NewSubscription()
		size := uint32(sub2.loose.size())
		for i := uint32(1); i <= size+5; i++ {
			sub2.storeSentMessage(&ua.NotificationMessage{SequenceNumber: i}, nil)
		}

		nums := sub2.availableSequenceNumbers()
		assert.Len(t, nums, int(size))

		// Oldest messages should have been evicted.
		for i := uint32(1); i <= 5; i++ {
			assert.Nil(t, sub2.resendable(i), "message %d should have been evicted", i)
		}
		// Newest should still be available.
		assert.NotNil(t, sub2.resendable(size+5))
	})
}

// TestDeleteSubscriptions_NilSession verifies that DeleteSubscriptions does not
// panic when the server has no session matching the request token.
func TestDeleteSubscriptions_NilSession(t *testing.T) {
	srv := newTestServer()
	svc, sub, _ := newTestSubscription(srv)

	// Build a header with an auth token that doesn't match any live session.
	badHdr := &ua.RequestHeader{
		RequestHandle:       99,
		AuthenticationToken: ua.NewByteStringNodeID(0, []byte("bad-token")),
	}
	req := &ua.DeleteSubscriptionsRequest{
		RequestHeader:   badHdr,
		SubscriptionIDs: []uint32{sub.ID},
	}

	require.NotPanics(t, func() {
		resp, err := svc.DeleteSubscriptions(context.Background(), nil, req, 1)
		require.NoError(t, err)
		r := resp.(*ua.DeleteSubscriptionsResponse)
		// Session was nil so the subscription ownership check must reject it
		// (Part 4 §5.14.8.4).
		require.Equal(t, ua.StatusBadSubscriptionIDInvalid, r.Results[0])
	})
}

// TestSubscription_Run_NilSession verifies that a subscription goroutine with a
// nil session exits cleanly rather than panicking.
func TestSubscription_Run_NilSession(t *testing.T) {
	srv := newTestServer()
	sub := NewSubscription()
	sub.srv = srv.SubscriptionService
	sub.Session = nil // intentionally nil
	sub.ID = 42
	sub.RevisedPublishingInterval = 10
	sub.RevisedLifetimeCount = 3
	sub.RevisedMaxKeepAliveCount = 2
	sub.running = true

	srv.SubscriptionService.Mu.Lock()
	srv.SubscriptionService.Subs[sub.ID] = sub
	srv.SubscriptionService.Mu.Unlock()

	// run() should return promptly (nil session early-exit) without panicking.
	done := make(chan struct{})
	go func() {
		defer close(done)
		sub.run()
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("sub.run() did not exit within 1s for nil session")
	}
}

// TestSubscription_Keepalive_NilChannel verifies that keepalive returns an
// error rather than panicking when Channel is nil.
func TestSubscription_Keepalive_NilChannel(t *testing.T) {
	srv := newTestServer()
	sess := srv.sb.NewSession()
	sub := NewSubscription()
	sub.srv = srv.SubscriptionService
	sub.Session = sess
	sub.Channel = nil // intentionally nil
	sub.ID = 43

	pubreq := PubReq{
		Req: &ua.PublishRequest{RequestHeader: &ua.RequestHeader{RequestHandle: 1}},
		ID:  1,
	}
	err := sub.keepalive(pubreq)
	require.Error(t, err, "keepalive with nil channel must return an error, not panic")
}

func TestAckPublishAcknowledgements(t *testing.T) {
	srv := newTestServer()
	svc, sub, _ := newTestSubscription(srv)

	msg := &ua.NotificationMessage{SequenceNumber: 7}
	sub.storeSentMessage(msg, nil)
	require.Contains(t, sub.availableSequenceNumbers(), uint32(7))

	results := svc.ackPublishAcknowledgements(sub.Session, []*ua.SubscriptionAcknowledgement{
		{SubscriptionID: sub.ID, SequenceNumber: 7},
		{SubscriptionID: sub.ID, SequenceNumber: 99},
		{SubscriptionID: 999, SequenceNumber: 1},
	})
	require.Equal(t, []ua.StatusCode{
		ua.StatusOK,
		ua.StatusBadSequenceNumberUnknown,
		ua.StatusBadSubscriptionIDInvalid,
	}, results)
	require.NotContains(t, sub.availableSequenceNumbers(), uint32(7))
}

func TestSubscription_LifetimeExpiry(t *testing.T) {
	srv := newTestServer()
	sess := srv.sb.NewSession()
	sub := NewSubscription()
	sub.srv = srv.SubscriptionService
	sub.Session = sess
	// Non-nil Channel passes the run() guard; with an empty PublishRequests
	// queue the lifetime path never calls SendResponse.
	sub.Channel = &uasc.SecureChannel{}
	sub.ID = 77
	sub.RevisedPublishingInterval = 20
	sub.RevisedLifetimeCount = 3
	sub.RevisedMaxKeepAliveCount = 1
	sub.publishingEnabled = true
	sub.running = true

	srv.SubscriptionService.Mu.Lock()
	srv.SubscriptionService.Subs[sub.ID] = sub
	srv.SubscriptionService.Mu.Unlock()

	done := make(chan struct{})
	go func() {
		defer close(done)
		sub.run()
	}()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("subscription did not expire within 3s")
	}

	srv.SubscriptionService.Mu.Lock()
	_, stillThere := srv.SubscriptionService.Subs[sub.ID]
	srv.SubscriptionService.Mu.Unlock()
	require.False(t, stillThere, "expired subscription must be removed")
}

// TestCloseSession_Ended: CloseSession of a session that has ended leaves the
// subscriptions that were kept for a transfer.
func TestCloseSession_Ended(t *testing.T) {
	for name, end := range map[string]func(*Server, *session){
		"closed":   func(s *Server, sess *session) { require.NotNil(t, s.sb.closeID(sess.ID)) },
		"timeout":  func(s *Server, sess *session) { require.Len(t, s.sb.reapExpired(time.Now().Add(time.Hour)), 1) },
		"the same": func(s *Server, sess *session) { require.NoError(t, s.sb.Close(sess.AuthTokenID)) },
	} {
		t.Run(name, func(t *testing.T) {
			srv := newTestServer()
			ss, sub, hdr := newTestSubscription(srv)
			sc := uasc.NewCryptoChannel(&uasc.Config{SecurityMode: ua.MessageSecurityModeSign, SecurityPolicyURI: ua.SecurityPolicyURIBasic256Sha256})
			sub.Session.channel.Store(sc)
			svc := &SessionService{srv: srv}
			closeOn := func(sc *uasc.SecureChannel) error {
				_, err := svc.CloseSession(context.Background(), sc, &ua.CloseSessionRequest{RequestHeader: hdr, DeleteSubscriptions: true}, 1)
				return err
			}
			require.ErrorIs(t, closeOn(scNone()), ua.StatusBadSecureChannelIDInvalid)
			end(srv, sub.Session)
			require.ErrorIs(t, closeOn(scNone()), ua.StatusBadSessionIDInvalid)
			require.ErrorIs(t, closeOn(sc), ua.StatusBadSessionIDInvalid)
			ss.Mu.Lock()
			defer ss.Mu.Unlock()
			require.Contains(t, ss.Subs, sub.ID)
		})
	}
}
