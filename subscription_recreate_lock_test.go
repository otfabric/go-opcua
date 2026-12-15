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

	// Cancelled while it is recreated: the new subscription is deleted.
	h.arm()
	go func() { done <- c.TestingRecreateSubscription(ctx, sub.SubscriptionID) }()
	<-h.entered
	require.NoError(t, sub.Cancel(ctx))
	close(h.release)
	require.ErrorIs(t, <-done, ua.StatusBadSubscriptionIDInvalid)
	require.Len(t, c.SubscriptionIDs(), 1)

	// Cancelled while it is recreated, and the recreation fails: it is not
	// put back, and nothing is left on the server.
	rctx, rcancel := context.WithCancel(ctx)
	h.arm()
	go func() { done <- c.TestingRecreateSubscription(rctx, sub2.SubscriptionID) }()
	<-h.entered
	require.NoError(t, sub2.Cancel(ctx))
	rcancel()
	close(h.release)
	require.Error(t, <-done)
	require.Empty(t, c.SubscriptionIDs())
}
