// SPDX-License-Identifier: MIT

package opcua_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	opcua "github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/ua"
)

// holdCreate holds the next CreateSubscription request after arm, in
// OnRequest, until release is closed.
type holdCreate struct {
	mu      sync.Mutex
	armed   bool
	entered chan struct{}
	release chan struct{}
}

func (h *holdCreate) arm() {
	h.mu.Lock()
	h.armed = true
	h.entered = make(chan struct{})
	h.release = make(chan struct{})
	h.mu.Unlock()
}

func (h *holdCreate) OnRequest(service string) {
	h.mu.Lock()
	if !h.armed || service != "CreateSubscription" {
		h.mu.Unlock()
		return
	}
	h.armed = false
	entered, release := h.entered, h.release
	h.mu.Unlock()
	close(entered)
	<-release
}
func (*holdCreate) OnResponse(string, time.Duration)     {}
func (*holdCreate) OnError(string, time.Duration, error) {}
func (*holdCreate) OnTimeout(string, time.Duration)      {}

// TestRecreateWithoutSubMux: the client's subscription lock is not held
// across the round trips of a recreation, so another subscription is
// created meanwhile; a subscription cancelled while it is recreated stays
// gone, on the client and on the server.
func TestRecreateWithoutSubMux(t *testing.T) {
	t.Parallel()
	_, url := testutil.NewTestServer(t)
	h := &holdCreate{}
	c := connectCovClient(t, url, opcua.WithMetrics(h))
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	params := &opcua.SubscriptionParameters{Interval: 200 * time.Millisecond}

	sub, err := c.Subscribe(ctx, params, make(chan *opcua.PublishNotificationData, 16))
	require.NoError(t, err)

	// Another subscription is created while the recreation waits for its
	// CreateSubscription.
	h.arm()
	done := make(chan error, 1)
	go func() { done <- c.TestingRecreateSubscription(ctx, sub.SubscriptionID) }()
	<-h.entered
	other := make(chan error, 1)
	var sub2 *opcua.Subscription
	go func() {
		s, err := c.Subscribe(ctx, params, make(chan *opcua.PublishNotificationData, 16))
		sub2 = s
		other <- err
	}()
	select {
	case err := <-other:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		close(h.release)
		t.Fatal("Subscribe waited for the recreation of another subscription")
	}
	close(h.release)
	require.NoError(t, <-done)
	require.Len(t, c.SubscriptionIDs(), 2)

	// Cancelled while it is recreated: Cancel returns at once, the new
	// subscription is deleted, and nothing is left on the server.
	old := sub.SubscriptionID
	h.arm()
	go func() { done <- c.TestingRecreateSubscription(ctx, old) }()
	<-h.entered
	require.NoError(t, sub.Cancel(ctx))
	close(h.release)
	require.ErrorIs(t, <-done, ua.StatusBadSubscriptionIDInvalid)
	require.Len(t, c.SubscriptionIDs(), 1)
	requireGone(t, c, old, sub.SubscriptionID)

	// Cancelled while the recreated subscription is being registered:
	// Cancel finds it registered, and deletes it.
	sub3, err := c.Subscribe(ctx, params, make(chan *opcua.PublishNotificationData, 16))
	require.NoError(t, err)
	cancelled := make(chan error, 1)
	c.TestingBeforeRegister(func() {
		go func() { cancelled <- sub3.Cancel(ctx) }()
		time.Sleep(20 * time.Millisecond) // Cancel waits for the registration
	})
	old = sub3.SubscriptionID
	require.NoError(t, c.TestingRecreateSubscription(ctx, old))
	c.TestingBeforeRegister(nil)
	require.NoError(t, <-cancelled)
	requireGone(t, c, old, sub3.SubscriptionID)

	// The publishing mode set while the recreation was under way is the
	// mode of the recreated subscription.
	sub4, err := c.Subscribe(ctx, params, make(chan *opcua.PublishNotificationData, 16))
	require.NoError(t, err)
	c.TestingBeforeRegister(func() { sub4.TestingSetPublishingEnabled(false) })
	require.NoError(t, c.TestingRecreateSubscription(ctx, sub4.SubscriptionID))
	c.TestingBeforeRegister(nil)
	require.False(t, sub4.TestingPublishingEnabled())
	res, err := c.SetPublishingMode(ctx, false, sub4.SubscriptionID)
	require.NoError(t, err)
	require.Equal(t, []ua.StatusCode{ua.StatusOK}, res.Results, "the server has the recreated subscription")
	// The mode cannot be set (the recreation is given up meanwhile): the
	// recreated subscription stays registered.
	mctx, mcancel := context.WithCancel(ctx)
	c.TestingBeforeRegister(func() {
		sub4.TestingSetPublishingEnabled(true)
		mcancel()
	})
	require.NoError(t, c.TestingRecreateSubscription(mctx, sub4.SubscriptionID))
	c.TestingBeforeRegister(nil)
	require.Contains(t, c.SubscriptionIDs(), sub4.SubscriptionID)
	require.NoError(t, sub4.Cancel(ctx))

	// Cancelled while it is recreated, and the recreation fails: it is not
	// put back, and nothing is left on the server.
	rctx, rcancel := context.WithCancel(ctx)
	h.arm()
	old = sub2.SubscriptionID
	go func() { done <- c.TestingRecreateSubscription(rctx, old) }()
	<-h.entered
	require.NoError(t, sub2.Cancel(ctx))
	rcancel()
	close(h.release)
	require.Error(t, <-done)
	require.Empty(t, c.SubscriptionIDs())
	requireGone(t, c, old, sub2.SubscriptionID)
}

// requireGone fails unless the server has none of the subscriptions ids.
func requireGone(t *testing.T, c *opcua.Client, ids ...uint32) {
	t.Helper()
	for _, id := range ids {
		var res *ua.DeleteSubscriptionsResponse
		require.NoError(t, c.Send(context.Background(), &ua.DeleteSubscriptionsRequest{SubscriptionIDs: []uint32{id}}, func(v ua.Response) error {
			res, _ = v.(*ua.DeleteSubscriptionsResponse)
			return nil
		}))
		require.Equal(t, []ua.StatusCode{ua.StatusBadSubscriptionIDInvalid}, res.Results, "subscription %d", id)
	}
}
