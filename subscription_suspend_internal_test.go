// SPDX-License-Identifier: MIT

package opcua

import (
	"context"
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
// (suspended at 5 queued, resumed at 2), whose goroutine does not run.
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
	m.push(4)
	require.Equal(t, DeliveryActive, m.sub.DeliveryState())
	m.push(1)
	require.Equal(t, DeliverySuspended, m.sub.DeliveryState())
	m.waitCalls(t, modeCall{5, false})
	m.push(1) // already suspended
	st := m.sub.DeliveryStats()
	require.Equal(t, DeliveryStats{Policy: DeliveryBlock, QueueSize: 6, Queued: 6, Suspensions: 1}, st)

	for range 3 {
		_, _, resume := m.sub.delivery.pop()
		require.False(t, resume)
	}
	_, _, resume := m.sub.delivery.pop()
	require.True(t, resume, "2 queued: the low-water mark")
	m.sub.applyPublishingMode()
	m.waitCalls(t, modeCall{5, false}, modeCall{5, true})
	require.Equal(t, DeliveryActive, m.sub.DeliveryState())
	require.Equal(t, []DeliveryState{DeliverySuspended}, m.states(), "the goroutine reports the resumption")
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
// applied to the new one; a request that fails is tried again with the
// next notification.
func TestDeliverySuspendGenerations(t *testing.T) {
	t.Parallel()
	m := newModeServer(t)
	m.mu.Lock()
	m.during = func() { m.sub.setID(9) }
	m.mu.Unlock()
	m.push(5)
	m.waitCalls(t, modeCall{5, false}, modeCall{9, false})

	m.sub.setID(10)
	m.mu.Lock()
	m.result = ua.StatusBadInternalError
	m.mu.Unlock()
	m.push(1)
	m.waitCalls(t, modeCall{5, false}, modeCall{9, false}, modeCall{10, false})
	m.mu.Lock()
	m.result = ua.StatusOK
	m.mu.Unlock()
	m.sub.delivery.pop()
	m.push(1)
	m.waitCalls(t, modeCall{5, false}, modeCall{9, false}, modeCall{10, false}, modeCall{10, false})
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
	require.ErrorIs(t, sub.sendPublishingMode(1, false), ua.StatusBadUnexpectedError)
	offline := &Subscription{c: newNotifyTestClient(t)}
	require.Error(t, offline.sendPublishingMode(1, false), "not connected")
}

// The goroutine of the queue enables the publishing again, and reports it,
// once it has handed enough notifications to the channel.
func TestDeliveryResumesOnItsGoroutine(t *testing.T) {
	t.Parallel()
	m := newModeServer(t)
	m.c.startDelivery(m.sub.delivery)
	// Whether or not the goroutine took the first one already, 5 are
	// queued at least once.
	m.push(6)
	for range 6 {
		<-m.ch
	}
	m.waitCalls(t, modeCall{5, false}, modeCall{5, true})
	require.Equal(t, []DeliveryState{DeliverySuspended, DeliveryActive}, m.states())
	require.Equal(t, uint64(6), m.sub.DeliveryStats().Delivered)
}
