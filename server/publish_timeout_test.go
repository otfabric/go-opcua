// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"testing"
	"time"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// timedPubReq is a queued Publish request with TimeoutHint hint (ms) that
// arrived age ago.
func timedPubReq(id, hint uint32, age time.Duration) PubReq {
	return PubReq{
		Req:      &ua.PublishRequest{RequestHeader: &ua.RequestHeader{RequestHandle: 1000 + id, TimeoutHint: hint}},
		ID:       id,
		received: time.Now().Add(-age),
	}
}

// TestTakePublishRequest_TimeoutHint: "The Server shall check the
// timeoutHint parameter of a Publish request before processing a Publish
// response. If the request timed out, a Bad_Timeout Service result is sent
// and another Publish request is used", and "The value of 0 indicates no
// timeout" (Part 4 §7.32).
func TestTakePublishRequest_TimeoutHint(t *testing.T) {
	srv := newTestServer()
	faults := recordFaults(srv)
	sess := &session{PublishRequests: make(chan PubReq, 8)}
	sess.PublishRequests <- timedPubReq(1, 10, time.Hour)                                                            // timed out
	sess.PublishRequests <- timedPubReq(2, 0, time.Hour)                                                             // no timeout
	sess.PublishRequests <- timedPubReq(3, 10, time.Hour)                                                            // timed out
	sess.PublishRequests <- timedPubReq(4, 3_600_000, time.Minute)                                                   // within its hint
	sess.PublishRequests <- PubReq{Req: &ua.PublishRequest{RequestHeader: &ua.RequestHeader{TimeoutHint: 1}}, ID: 5} // queued without a time

	pr, ok := srv.takePublishRequest(sess)
	require.True(t, ok)
	require.Equal(t, uint32(2), pr.ID)
	require.Equal(t, []uint32{1}, faults.faulted())
	require.Equal(t, ua.StatusBadTimeout, faults.status[1])
	require.Equal(t, uint32(1001), faults.handle[1], "the fault carries the handle of the request it answers")

	pr, ok = srv.takePublishRequest(sess)
	require.True(t, ok)
	require.Equal(t, uint32(4), pr.ID, "the timed-out request before it is answered")
	require.Equal(t, []uint32{1, 3}, faults.faulted())

	pr, ok = srv.takePublishRequest(sess)
	require.True(t, ok)
	require.Equal(t, uint32(5), pr.ID)

	_, ok = srv.takePublishRequest(sess)
	require.False(t, ok, "the queue is empty")

	require.False(t, srv.publishTimedOut(PubReq{received: time.Now().Add(-time.Hour)}), "a request without a header")
	require.Equal(t, []uint32{1, 3}, faults.faulted())
}

// TestPublish_TimedOutRequestNotUsed: a subscription with a notification
// to send skips a queued Publish request whose TimeoutHint has elapsed,
// answers it with Bad_Timeout and uses the next one (Part 4 §7.32).
func TestPublish_TimedOutRequestNotUsed(t *testing.T) {
	srv, err := New(EndPoint("localhost", 0),
		InsecureNoSecurity(),
		EnableAuthMode(ua.UserTokenTypeAnonymous))
	require.NoError(t, err)
	faults := recordFaults(srv)
	ns := NewNodeNameSpace(srv, "timeout")
	n := ns.AddNewVariableStringNode("v", int32(0))
	require.NoError(t, srv.Start(context.Background()))
	cleanup.Register(t, func() { _ = srv.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c, err := opcua.NewClient(srv.Endpoints()[0].EndpointURL, opcua.InsecureNoSecurity(),
		opcua.AutoReconnect(false), opcua.RequestTimeout(30*time.Second))
	require.NoError(t, err)
	require.NoError(t, c.Connect(ctx))
	cleanup.Register(t, func() { _ = c.Close(context.Background()) })

	sub, notes, err := c.NewSubscription().Interval(20 * time.Millisecond).MaxKeepAliveCount(10000).
		LifetimeCount(30000).Monitor(n.ID()).Start(ctx)
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = sub.Cancel(context.Background()) })
	await := func(want int32) {
		t.Helper()
		deadline := time.After(10 * time.Second)
		for {
			select {
			case msg := <-notes:
				require.NoError(t, msg.Error)
				if dcn, ok := msg.Value.(*ua.DataChangeNotification); ok {
					for _, it := range dcn.MonitoredItems {
						if it.Value.Value.Value() == want {
							return
						}
					}
				}
			case <-deadline:
				t.Fatalf("no notification with value %d", want)
			}
		}
	}
	await(0)

	srv.sb.mu.Lock()
	var sess *session
	for _, s := range srv.sb.s {
		sess = s
	}
	srv.sb.mu.Unlock()
	require.NotNil(t, sess)

	// Put a request that timed out in front of the client's next one.
	require.Eventually(t, func() bool { return len(sess.PublishRequests) > 0 }, 10*time.Second, time.Millisecond)
	var live []PubReq
	for len(sess.PublishRequests) > 0 {
		live = append(live, <-sess.PublishRequests)
	}
	stale := timedPubReq(1<<30, 1, time.Hour)
	stale.Channel = scNone()
	sess.PublishRequests <- stale
	for _, pr := range live {
		sess.PublishRequests <- pr
	}

	// The request the client sends for the notification above may have come
	// in front of it meanwhile: then that one is used first.
	timedOut := func() bool {
		faults.mu.Lock()
		defer faults.mu.Unlock()
		return faults.status[1<<30] == ua.StatusBadTimeout
	}
	for v := int32(7); v < 17 && !timedOut(); v++ {
		require.Equal(t, ua.StatusOK, ns.SetAttribute(n.ID(), ua.AttributeIDValue, &ua.DataValue{
			EncodingMask: ua.DataValueValue,
			Value:        ua.MustVariant(v),
		}))
		srv.ChangeNotification(n.ID())
		await(v)
	}
	require.True(t, timedOut())
}

// TestPublish_AcknowledgementsProcessedOnReceipt: "These acknowledgements
// are processed when the Publish request is received" (Part 4 §5.14.1.2),
// so a request answered with Bad_Timeout (§7.32) or
// Bad_TooManyPublishRequests (§5.14.5) has its acknowledgements processed,
// and the response to the others has the results.
func TestPublish_AcknowledgementsProcessedOnReceipt(t *testing.T) {
	srv := newTestServer()
	faults := recordFaults(srv)
	svc, sub, hdr := newTestSubscription(srv)
	for seq := uint32(1); seq <= 3; seq++ {
		sub.storeSentMessage(&ua.NotificationMessage{SequenceNumber: seq}, nil)
	}
	publish := func(id, hint uint32, acks ...uint32) {
		t.Helper()
		req := &ua.PublishRequest{RequestHeader: &ua.RequestHeader{
			AuthenticationToken: hdr.AuthenticationToken, TimeoutHint: hint}}
		for _, seq := range acks {
			req.SubscriptionAcknowledgements = append(req.SubscriptionAcknowledgements,
				&ua.SubscriptionAcknowledgement{SubscriptionID: sub.ID, SequenceNumber: seq})
		}
		resp, err := svc.Publish(context.Background(), scNone(), req, id)
		require.NoError(t, err)
		require.Nil(t, resp, "the request is queued")
	}

	publish(1, 1, 1, 9)
	require.False(t, sub.retransmittable(1), "acknowledged when the request is received")
	require.True(t, sub.retransmittable(2))
	publish(2, 0, 2)
	require.False(t, sub.retransmittable(2))

	require.Eventually(t, func() bool {
		pr := <-sub.Session.PublishRequests
		if !srv.publishTimedOut(pr) {
			sub.Session.PublishRequests <- pr
			return false
		}
		require.Equal(t, uint32(1), pr.ID)
		require.Equal(t, []ua.StatusCode{ua.StatusOK, ua.StatusBadSequenceNumberUnknown}, pr.ackResults())
		return true
	}, 5*time.Second, 2*time.Millisecond)
	require.Equal(t, ua.StatusBadTimeout, faults.status[1])

	pr, ok := srv.takePublishRequest(sub.Session)
	require.True(t, ok)
	require.Equal(t, uint32(2), pr.ID)
	require.Equal(t, []ua.StatusCode{ua.StatusOK}, pr.ackResults())
	require.Nil(t, pr.Req.SubscriptionAcknowledgements, "a queued request does not keep its acknowledgements")
	require.Equal(t, hdr.AuthenticationToken, pr.Req.RequestHeader.AuthenticationToken)

	// A StatusChangeNotification that is due answers the request at once, with
	// the results.
	sub.Session.addStatusChange(pendingStatusChange{subID: 77, seq: 1, status: ua.StatusBadTimeout})
	resp, err := svc.Publish(context.Background(), scNone(), &ua.PublishRequest{
		RequestHeader:                hdr,
		SubscriptionAcknowledgements: []*ua.SubscriptionAcknowledgement{{SubscriptionID: sub.ID, SequenceNumber: 3}},
	}, 3)
	require.NoError(t, err)
	require.Equal(t, []ua.StatusCode{ua.StatusOK}, resp.(*ua.PublishResponse).Results)
	require.False(t, sub.retransmittable(3))
}
