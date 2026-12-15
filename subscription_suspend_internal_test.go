// SPDX-License-Identifier: MIT

package opcua

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// modeCall is a SetPublishingMode request a test server received.
type modeCall struct {
	id      uint32
	enabled bool
}

// modeServer is a client of a server that records the SetPublishingMode
// requests and answers them with result, plus a subscription of the client
// with a DeliveryBlock queue of 6 NotificationMessages and a headroom of 2
// (suspended at 4 queued, resumed at 2), whose goroutine does not run.
type modeServer struct {
	c      *Client
	sub    *Subscription
	ch     chan *PublishNotificationData
	mu     sync.Mutex
	calls  []modeCall
	result ua.StatusCode
	// during, when set, runs while a request is served.
	during func()
	events []DeliveryEvent
}

func newModeServer(t *testing.T) *modeServer {
	t.Helper()
	m := &modeServer{}
	header := newFakeTypes().header
	m.c = handlerClient(t, map[uint16]server.Handler{
		id.SetPublishingModeRequestEncodingDefaultBinary: func(_ context.Context, _ *uasc.SecureChannel, r ua.Request, _ uint32) (ua.Response, error) {
			req := r.(*ua.SetPublishingModeRequest)
			m.mu.Lock()
			m.calls = append(m.calls, modeCall{req.SubscriptionIDs[0], req.PublishingEnabled})
			result, during := m.result, m.during
			m.during = nil
			m.mu.Unlock()
			if during != nil {
				during()
			}
			return &ua.SetPublishingModeResponse{ResponseHeader: header(r), Results: []ua.StatusCode{result}}, nil
		},
	}, WithDeliveryHandler(func(ev DeliveryEvent) {
		m.mu.Lock()
		m.events = append(m.events, ev)
		m.mu.Unlock()
	}))
	m.ch = make(chan *PublishNotificationData)
	m.sub = &Subscription{SubscriptionID: 5, c: m.c, Notifs: m.ch, cancelled: make(chan struct{}),
		items: map[uint32]*monitoredItem{}, params: &SubscriptionParameters{}, appliedID: 5, appliedEnabled: true}
	m.sub.delivery = newDeliveryQueue(m.sub, DeliveryBlock, 6, 2)
	return m
}

// push queues n NotificationMessages of one notification each.
func (m *modeServer) push(n int) {
	for range n {
		m.sub.notify([]*PublishNotificationData{{SubscriptionID: 5}})
	}
}

// waitCalls waits until the server received want and the mode is applied.
func (m *modeServer) waitCalls(t *testing.T, want ...modeCall) {
	t.Helper()
	require.Eventually(t, func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.sub.paramsMu.Lock()
		running := m.sub.modeRunning
		m.sub.paramsMu.Unlock()
		return len(m.calls) == len(want) && !running
	}, 10*time.Second, time.Millisecond)
	m.mu.Lock()
	require.Equal(t, want, m.calls)
	m.mu.Unlock()
}

// setResult sets the result the server answers with.
func (m *modeServer) setResult(r ua.StatusCode) {
	m.mu.Lock()
	m.result = r
	m.mu.Unlock()
}

// waitApplied waits until the reconciler is done, and returns the requests
// the server received.
func (m *modeServer) waitApplied(t *testing.T) []modeCall {
	t.Helper()
	require.Eventually(t, func() bool {
		m.sub.paramsMu.Lock()
		defer m.sub.paramsMu.Unlock()
		return !m.sub.modeRunning
	}, 10*time.Second, time.Millisecond)
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.calls)
}

// failedCalls waits until the server refused at least n requests.
func (m *modeServer) failedCalls(t *testing.T, n int) {
	t.Helper()
	require.Eventually(t, func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		return len(m.calls) >= n
	}, 10*time.Second, time.Millisecond)
}

// states returns the states the DeliveryHandler was told.
func (m *modeServer) states() []DeliveryState {
	m.c.drainObserver(context.Background())
	m.mu.Lock()
	defer m.mu.Unlock()
	var s []DeliveryState
	for _, ev := range m.events {
		s = append(s, ev.State)
	}
	return s
}

// A DeliveryBlock queue short of its headroom suspends the publishing of
// the subscription, and enables it again once it drained to its low-water
// mark; the DeliveryHandler is told both.
func TestDeliverySuspendResume(t *testing.T) {
	t.Parallel()
	m := newModeServer(t)
	m.push(3)
	require.Equal(t, DeliveryActive, m.sub.DeliveryState())
	m.push(1)
	require.Equal(t, DeliverySuspended, m.sub.DeliveryState())
	m.waitCalls(t, modeCall{5, false})
	m.push(2) // already suspended
	st := m.sub.DeliveryStats()
	require.Equal(t, DeliveryStats{Policy: DeliveryBlock, QueueSize: 6, Queued: 6, Suspensions: 1}, st)

	// Keep-alives take no place.
	for range 10 {
		m.sub.notify(nil)
	}
	require.Equal(t, 6, m.sub.DeliveryStats().Queued)
	require.Equal(t, DeliverySuspended, m.sub.DeliveryState())

	for range 3 {
		_, _, resume := m.sub.delivery.pop()
		require.False(t, resume)
	}
	_, _, resume := m.sub.delivery.pop()
	require.True(t, resume, "2 queued: the low-water mark")
	m.sub.applyPublishingMode()
	m.waitCalls(t, modeCall{5, false}, modeCall{5, true})
	require.Equal(t, DeliveryActive, m.sub.DeliveryState())
	require.Equal(t, []DeliveryState{DeliverySuspended, DeliveryActive}, m.states())
}

// The application's SetPublishingMode is kept: a subscription it disabled is
// not enabled when the delivery resumes, and one it enables while the
// delivery is suspended is disabled again.
func TestDeliverySuspendKeepsApplicationMode(t *testing.T) {
	t.Parallel()
	m := newModeServer(t)
	m.push(5)
	m.waitCalls(t, modeCall{5, false})
	// What SetPublishingMode records once the server enabled it: the
	// client disables it again.
	m.sub.setPublishingEnabled(5, true)
	m.waitCalls(t, modeCall{5, false}, modeCall{5, false})
	m.sub.setPublishingEnabled(5, false)
	for range 4 {
		m.sub.delivery.pop()
	}
	m.sub.applyPublishingMode()
	m.waitCalls(t, modeCall{5, false}, modeCall{5, false})
	require.False(t, m.sub.TestingPublishingEnabled())
}

// A mode applied to a server subscription that was recreated meanwhile is
// applied to the new one; a request that fails is tried again until it is
// applied.
func TestDeliverySuspendGenerations(t *testing.T) {
	t.Parallel()
	m := newModeServer(t)
	m.mu.Lock()
	m.during = func() { m.sub.setID(9) }
	m.mu.Unlock()
	m.push(4)
	m.waitCalls(t, modeCall{5, false}, modeCall{9, false})

	m.sub.setID(10)
	m.setResult(ua.StatusBadInternalError)
	m.push(1)
	m.failedCalls(t, 4)
	m.setResult(ua.StatusOK)
	calls := m.waitApplied(t)
	for _, c := range calls[2:] {
		require.Equal(t, modeCall{10, false}, c)
	}
	m.sub.paramsMu.Lock()
	require.True(t, m.sub.modeAppliedLocked())
	m.sub.paramsMu.Unlock()
}

// A resumption that fails is tried again; a cancelled subscription is not.
func TestDeliveryResumeRetried(t *testing.T) {
	t.Parallel()
	m := newModeServer(t)
	m.push(4)
	m.waitCalls(t, modeCall{5, false})
	m.setResult(ua.StatusBadTimeout)
	for range 2 {
		_, _, _ = m.sub.delivery.pop()
	}
	m.sub.applyPublishingMode()
	m.failedCalls(t, 3)
	m.setResult(ua.StatusOK)
	calls := m.waitApplied(t)
	require.Equal(t, modeCall{5, true}, calls[len(calls)-1])

	m.push(2)
	m.setResult(ua.StatusBadTimeout)
	m.push(1) // suspended again: refused
	m.failedCalls(t, len(calls)+1)
	close(m.sub.cancelled)
	after := m.waitApplied(t)
	m.sub.applyPublishingMode()
	require.Equal(t, after, m.waitApplied(t), "nothing is sent for a cancelled subscription")
}

// A queue that fills although the publishing is suspended fails: what it
// holds and what comes later is discarded, the failure is reported, and the
// subscription is cancelled.
func TestDeliveryFails(t *testing.T) {
	t.Parallel()
	m := newModeServer(t)
	m.sub.notifyError(&PublishNotificationData{Error: ua.StatusBadTimeout})
	m.push(7)
	require.Equal(t, DeliveryFailed, m.sub.DeliveryState())
	select {
	case <-m.sub.cancelled:
	case <-time.After(10 * time.Second):
		t.Fatal("not cancelled")
	}
	m.push(1)
	m.sub.notifyError(&PublishNotificationData{Error: ua.StatusBadTimeout})
	st := m.sub.DeliveryStats()
	require.Equal(t, uint64(1), st.Failures)
	require.Equal(t, uint64(10), st.Discarded, "6 queued, the error waiting, the one that did not fit, one more, and an error")
	require.Equal(t, []DeliveryState{DeliverySuspended, DeliveryFailed}, m.states())
}

// A server that answers SetPublishingMode with no result fails the request.
func TestSendPublishingModeResults(t *testing.T) {
	t.Parallel()
	header := newFakeTypes().header
	c := handlerClient(t, map[uint16]server.Handler{
		id.SetPublishingModeRequestEncodingDefaultBinary: func(_ context.Context, _ *uasc.SecureChannel, r ua.Request, _ uint32) (ua.Response, error) {
			return &ua.SetPublishingModeResponse{ResponseHeader: header(r)}, nil
		},
	})
	sub := &Subscription{c: c}
	ctx := context.Background()
	require.ErrorIs(t, sub.sendPublishingMode(ctx, 1, false), ua.StatusBadUnexpectedError)
	offline := &Subscription{c: newNotifyTestClient(t)}
	require.Error(t, offline.sendPublishingMode(ctx, 1, false), "not connected")
}

// The goroutine of the queue enables the publishing again, and reports it,
// once it has handed enough notifications to the channel.
func TestDeliveryResumesOnItsGoroutine(t *testing.T) {
	t.Parallel()
	m := newModeServer(t)
	m.push(5)
	m.waitCalls(t, modeCall{5, false})
	m.c.startDelivery(m.sub.delivery)
	for range 5 {
		<-m.ch
	}
	m.waitCalls(t, modeCall{5, false}, modeCall{5, true})
	require.Equal(t, []DeliveryState{DeliverySuspended, DeliveryActive}, m.states())
	require.Equal(t, uint64(5), m.sub.DeliveryStats().Delivered)
}

// The reconciler that waits to send a failed request again ends when the
// client closes.
func TestDeliveryReconcileEndsOnClose(t *testing.T) {
	t.Parallel()
	m := newModeServer(t)
	m.setResult(ua.StatusBadTimeout)
	m.push(4)
	m.failedCalls(t, 1)
	m.c.mcancel()
	m.waitApplied(t)
	m.sub.paramsMu.Lock()
	defer m.sub.paramsMu.Unlock()
	require.False(t, m.sub.modeAppliedLocked())
}

// A SetPublishingMode waits for the one in progress for the subscription as
// long as its context allows, and holds no gate when it gives up.
func TestSetPublishingModeWaitsForGate(t *testing.T) {
	t.Parallel()
	m := newModeServer(t)
	other := &Subscription{SubscriptionID: 7, c: m.c, cancelled: make(chan struct{})}
	m.c.subs = map[uint32]*Subscription{5: m.sub, 7: other}
	require.NoError(t, other.modeGate.acquire(context.Background()))

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, err := m.c.SetPublishingMode(ctx, false, 7, 5, 5)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	_, err = other.SetPublishingMode(ctx, false)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.NoError(t, m.sub.modeGate.acquire(context.Background()), "released")
	m.sub.modeGate.release()
	other.modeGate.release()
}
