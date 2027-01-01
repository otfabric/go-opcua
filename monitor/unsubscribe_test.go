// SPDX-License-Identifier: MIT

package monitor_test

import (
	"context"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/monitor"
)

// heldHandler is a MsgHandler that blocks until it is released.
type heldHandler struct {
	entered, release chan struct{}
	calls, returned  atomic.Int32
}

func newHeldHandler() *heldHandler {
	return &heldHandler{entered: make(chan struct{}, 64), release: make(chan struct{})}
}

func (h *heldHandler) handle(*monitor.Subscription, *monitor.DataChangeMessage) {
	h.calls.Add(1)
	h.entered <- struct{}{}
	<-h.release
	h.returned.Add(1)
}

// newMonitor returns a NodeMonitor and three nodes of its server.
func newMonitor(t *testing.T) (*monitor.NodeMonitor, []string) {
	t.Helper()
	srv, url := testutil.NewTestServer(t)
	f := testutil.AddFixture(t, srv)
	m, err := monitor.NewNodeMonitor(testutil.NewTestClient(t, url))
	require.NoError(t, err)
	return m, []string{f.Int32.String(), f.Double.String(), f.Text.String()}
}

func fastParams() *opcua.SubscriptionParameters {
	return &opcua.SubscriptionParameters{Interval: 10 * time.Millisecond}
}

// TestUnsubscribeWaitsForHandler: Unsubscribe returns when the handler that runs
// has returned, or its context has ended, and the handler is not called again.
func TestUnsubscribeWaitsForHandler(t *testing.T) {
	t.Parallel()
	m, nodes := newMonitor(t)
	h := newHeldHandler()
	sub, err := m.Subscribe(context.Background(), fastParams(), h.handle, nodes...)
	require.NoError(t, err)
	<-h.entered

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	require.ErrorIs(t, sub.Unsubscribe(ctx), context.DeadlineExceeded, "the handler is still running")

	time.AfterFunc(20*time.Millisecond, func() { close(h.release) })
	_ = sub.Unsubscribe(context.Background()) // the server does not have the subscription any more
	require.EqualValues(t, 1, h.returned.Load(), "Unsubscribe returned before the handler")
	require.EqualValues(t, 1, h.calls.Load(), "the values of the other nodes are dropped")
}

// TestUnsubscribeWithoutWait: SetUnsubscribeWait(false).
func TestUnsubscribeWithoutWait(t *testing.T) {
	t.Parallel()
	m, nodes := newMonitor(t)
	m.SetUnsubscribeWait(false)
	h := newHeldHandler()
	defer close(h.release)
	sub, err := m.Subscribe(context.Background(), fastParams(), h.handle, nodes...)
	require.NoError(t, err)
	<-h.entered
	require.NoError(t, sub.Unsubscribe(context.Background()))
	require.Zero(t, h.returned.Load())
}

// TestUnsubscribeInHandler: the handler ends its own subscription, and may end
// its goroutine as well.
func TestUnsubscribeInHandler(t *testing.T) {
	t.Parallel()
	for name, end := range map[string]func(){"return": func() {}, "Goexit": runtime.Goexit} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			m, nodes := newMonitor(t)
			var calls atomic.Int32
			done := make(chan error, 64)
			sub, err := m.Subscribe(context.Background(), fastParams(), func(s *monitor.Subscription, _ *monitor.DataChangeMessage) {
				calls.Add(1)
				done <- s.Unsubscribe(context.Background())
				end()
			}, nodes...)
			require.NoError(t, err)
			require.NoError(t, <-done)
			_ = sub.Unsubscribe(context.Background()) // waits until the handler has returned
			require.EqualValues(t, 1, calls.Load(), "the call that is running is the last one")
		})
	}
}

// TestUnsubscribeChannel: nothing is sent to the channel any more, so that the
// application may close it.
func TestUnsubscribeChannel(t *testing.T) {
	t.Parallel()
	m, nodes := newMonitor(t)
	ch := make(chan *monitor.DataChangeMessage, 16)
	sub, err := m.ChanSubscribe(context.Background(), fastParams(), ch, nodes...)
	require.NoError(t, err)
	<-ch
	require.NoError(t, sub.Unsubscribe(context.Background()))
	close(ch)
}

// TestUnsubscribeAfterContext: the context of Subscribe has ended the delivery
// before.
func TestUnsubscribeAfterContext(t *testing.T) {
	t.Parallel()
	m, nodes := newMonitor(t)
	ctx, cancel := context.WithCancel(context.Background())
	sub, err := m.Subscribe(ctx, fastParams(), func(*monitor.Subscription, *monitor.DataChangeMessage) {}, nodes...)
	require.NoError(t, err)
	cancel()
	require.NoError(t, sub.Unsubscribe(context.Background()))
}

// TestSubscribe_FailedLeavesNoSubscription: a Subscribe whose nodes cannot be
// added leaves nothing on the server, since its caller has no Subscription to end.
func TestSubscribe_FailedLeavesNoSubscription(t *testing.T) {
	t.Parallel()
	srv, url := testutil.NewTestServer(t)
	c := testutil.NewTestClient(t, url)
	m, err := monitor.NewNodeMonitor(c)
	require.NoError(t, err)
	_, err = m.Subscribe(context.Background(), fastParams(), func(*monitor.Subscription, *monitor.DataChangeMessage) {}, "ns=x")
	require.Error(t, err)
	require.Empty(t, c.SubscriptionIDs())
	require.Zero(t, srv.ResourceUsage().Subscriptions)
}
