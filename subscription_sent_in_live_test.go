// SPDX-License-Identifier: MIT

package opcua_test

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	opcua "github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// The session a Publish request was sent in is the one whose authentication
// token it carries, also when the application activates another session
// between the moment the publish loop starts the request and the moment it
// is sent.
//
// Here the client has moved its subscription out of the session the
// application detached, so the server has a Good_SubscriptionTransferred for
// the detached session. The application activates that session again while a
// Publish request is about to be sent: the request goes out in the session
// activated again and is answered with the message.
//
// Regression (chaos TestRegressionReactivatedSessionKeepsSubscriptions): the
// client attributed the message to the session it had when it started the
// request, the one it had put the subscription in, so it took the
// subscription for taken by somebody else, forgot it, and never recreated it.
func TestPublish_SessionActivatedWhileSending(t *testing.T) {
	srv, url := testutil.NewTestServer(t, testutil.UserServer()...)
	ns := testutil.AddTestNodes(t, srv)
	c := testutil.NewTestUserClient(t, url, "alice")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	const (
		hold = int32(iota)
		activate
		pass
	)
	var phase, waiting atomic.Int32
	phase.Store(pass)
	var old *opcua.Session
	activated := make(chan error, 1)
	answered := make(chan *ua.PublishResponse, 1)
	restore := opcua.TestingPublishHook(c, func(_ context.Context, send func([]*ua.SubscriptionAcknowledgement) (*ua.PublishResponse, error), acks []*ua.SubscriptionAcknowledgement) (*ua.PublishResponse, error) {
		// Without a session the request goes out: the answer to it makes the
		// client create another one.
		if phase.Load() == hold && c.Session() != nil {
			time.Sleep(time.Millisecond)
			return nil, ua.StatusBadTimeout
		}
		// This request is the only one sent until it is answered.
		if phase.CompareAndSwap(activate, hold) {
			defer phase.Store(pass)
			err := c.TestingActivateSession(ctx, old)
			activated <- err
			if err == nil {
				res, err := send(acks)
				answered <- res
				return res, err
			}
		}
		waiting.Add(1)
		defer waiting.Add(-1)
		return send(acks)
	})
	defer restore()

	notify := make(chan *opcua.PublishNotificationData, 1024)
	sub, err := c.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: 50 * time.Millisecond}, notify)
	require.NoError(t, err)
	cleanup.Register(t, func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = sub.Cancel(ctx)
	})
	nodeID := ua.NewStringNodeID(ns.ID(), "IntVar")
	_, err = sub.Monitor(ctx, ua.TimestampsToReturnBoth,
		opcua.NewMonitoredItemCreateRequestWithDefaults(nodeID, ua.AttributeIDValue, 1))
	require.NoError(t, err)
	waitDataChange(t, notify, 5*time.Second)
	value := int32(1000)
	change := func() {
		value++
		_, err := c.Write(ctx, &ua.WriteRequest{NodesToWrite: []*ua.WriteValue{{
			NodeID: nodeID, AttributeID: ua.AttributeIDValue,
			Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(value)},
		}}})
		require.NoError(t, err)
		srv.ChangeNotification(nodeID)
	}

	// No Publish request is waiting in the session when it is detached, so
	// that the server keeps the message for its next one.
	phase.Store(hold)
	require.Eventually(t, func() bool {
		change()
		return waiting.Load() == 0
	}, 10*time.Second, 100*time.Millisecond)

	old, err = c.DetachSession(ctx)
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		s := c.Session()
		return s != nil && s != old && c.State() == opcua.Connected
	}, 10*time.Second, 5*time.Millisecond, "the client replaces the session")
	before := sub.SubscriptionID
	for len(notify) > 0 {
		<-notify
	}
	phase.Store(activate)
	require.NoError(t, <-activated)
	res := <-answered
	require.NotNil(t, res)
	require.Equal(t, before, res.SubscriptionID)
	require.Len(t, res.NotificationMessage.NotificationData, 1)
	status, ok := res.NotificationMessage.NotificationData[0].Value.(*ua.StatusChangeNotification)
	require.True(t, ok)
	require.Equal(t, ua.StatusGoodSubscriptionTransferred, status.Status)
	// The client has the subscription also after it worked on the answer. It
	// is out of the client for a moment while it is recreated, which another
	// answer may have started: only one that stays away was forgotten.
	time.Sleep(200 * time.Millisecond)
	require.Eventually(t, func() bool { return len(c.SubscriptionIDs()) != 0 }, 10*time.Second, 5*time.Millisecond,
		"nobody took the subscription")

	// What ActivateSession does last: the subscription is recreated, unless
	// the answer to another Publish request (there is no subscription in the
	// session) has had it recreated already.
	c.TestingRecoverSubscription(before)
	require.Eventually(t, func() bool { ids := c.SubscriptionIDs(); return len(ids) != 0 && ids[0] != before },
		10*time.Second, 5*time.Millisecond, "the subscription is recreated in the session activated again")
	for len(notify) > 0 {
		if n := <-notify; n.Value != nil {
			_, ended := n.Value.(*ua.StatusChangeNotification)
			require.False(t, ended, "nobody took the subscription")
		}
	}
	change()
	waitDataChange(t, notify, 5*time.Second)
}
