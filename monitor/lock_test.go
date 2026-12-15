// SPDX-License-Identifier: MIT

package monitor_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/monitor"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uacp"
)

// holdService holds the next request of the service named in hold, in
// OnRequest, until release receives.
type holdService struct {
	mu      sync.Mutex
	hold    string
	entered chan struct{}
	release chan struct{}
}

func (h *holdService) arm(service string) {
	h.mu.Lock()
	h.hold = service
	h.entered = make(chan struct{})
	h.release = make(chan struct{})
	h.mu.Unlock()
}

func (h *holdService) OnRequest(service string) {
	h.mu.Lock()
	if h.hold != service {
		h.mu.Unlock()
		return
	}
	h.hold = ""
	entered, release := h.entered, h.release
	h.mu.Unlock()
	close(entered)
	<-release
}
func (*holdService) OnResponse(string, time.Duration)     {}
func (*holdService) OnError(string, time.Duration, error) {}
func (*holdService) OnTimeout(string, time.Duration)      {}

// answers fails the test when f does not return within 10 seconds.
func answers(t *testing.T, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		f()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("%s waited for a round trip of the subscription", what)
	}
}

// TestSubscriptionRoundTripsWithoutLock: the lock of a subscription is not
// held across the round trips of AddMonitorItems, ModifyMonitorItems and
// RemoveMonitorItems, so its readers answer while one is in progress.
func TestSubscriptionRoundTripsWithoutLock(t *testing.T) {
	srv, url := testutil.NewTestServer(t)
	f := testutil.AddFixture(t, srv)
	h := &holdService{}
	c := testutil.NewTestClientWithACK(t, url, &uacp.Acknowledge{
		ReceiveBufSize: uacp.DefaultReceiveBufSize,
		SendBufSize:    uacp.DefaultSendBufSize,
	}, opcua.WithMetrics(h))
	ctx := context.Background()

	m, err := monitor.NewNodeMonitor(c)
	require.NoError(t, err)
	ch := make(chan *monitor.DataChangeMessage, 16)
	sub, err := m.ChanSubscribe(ctx, &opcua.SubscriptionParameters{Interval: 100 * time.Millisecond}, ch)
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = sub.Unsubscribe(ctx) })

	for _, step := range []struct {
		service string
		call    func() error
	}{
		{"CreateMonitoredItems", func() error { return sub.AddNodeIDs(ctx, f.Double) }},
		{"ModifyMonitoredItems", func() error {
			return sub.ModifyMonitorItems(ctx, monitor.Request{NodeID: f.Double, MonitoringParameters: &ua.MonitoringParameters{SamplingInterval: 50, QueueSize: 1}})
		}},
		{"DeleteMonitoredItems", func() error { return sub.RemoveNodeIDs(ctx, f.Double) }},
	} {
		h.arm(step.service)
		done := make(chan error, 1)
		go func() { done <- step.call() }()
		<-h.entered
		answers(t, "Subscribed during "+step.service, func() { _ = sub.Subscribed() })
		close(h.release)
		require.NoError(t, <-done, step.service)
	}
	require.Equal(t, 0, sub.Subscribed())

	// SetMonitoringMode holds no lock either.
	require.NoError(t, sub.AddNodeIDs(ctx, f.Double))
	h.arm("SetMonitoringMode")
	done := make(chan error, 1)
	go func() { done <- sub.SetMonitoringModeForNodeIDs(ctx, ua.MonitoringModeSampling, f.Double) }()
	<-h.entered
	answers(t, "Subscribed during SetMonitoringMode", func() { _ = sub.Subscribed() })
	close(h.release)
	require.NoError(t, <-done)

	// While an item is being removed, the other methods do not find it.
	h.arm("DeleteMonitoredItems")
	go func() { done <- sub.RemoveNodeIDs(ctx, f.Double) }()
	<-h.entered
	answers(t, "a second removal", func() {
		require.ErrorIs(t, sub.RemoveNodeIDs(ctx, f.Double), errors.ErrMonitoredItemNotFound)
	})
	answers(t, "a modification", func() {
		err := sub.ModifyMonitorItems(ctx, monitor.Request{NodeID: f.Double, MonitoringParameters: &ua.MonitoringParameters{SamplingInterval: 50, QueueSize: 1}})
		require.ErrorIs(t, err, errors.ErrMonitoredItemNotFound)
	})
	answers(t, "a change of the monitoring mode", func() {
		require.NoError(t, sub.SetMonitoringModeForNodeIDs(ctx, ua.MonitoringModeReporting, f.Double))
	})
	close(h.release)
	require.NoError(t, <-done)
	require.Equal(t, 0, sub.Subscribed())
}
