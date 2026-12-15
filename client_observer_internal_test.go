// SPDX-License-Identifier: MIT

package opcua

import (
	"context"
	"runtime"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

// TestObserver: the handlers run in order on a goroutine of their own, a
// full queue keeps the latest state and drops other events, a panic or a
// runtime.Goexit of a handler stops nothing, and a handler that drains does
// not wait for itself.
func TestObserver(t *testing.T) {
	t.Parallel()
	entered, release := make(chan struct{}), make(chan struct{})
	var mu sync.Mutex
	var states []ConnState
	var recovered []uint32
	var servers int
	c := &Client{cfg: &Config{}, observerStop: make(chan struct{})}
	c.stateFunc = func(s ConnState) {
		if s == Connecting {
			close(entered)
			<-release
		}
		mu.Lock()
		states = append(states, s)
		mu.Unlock()
		switch s { //nolint:exhaustive // the other states are delivered normally
		case Disconnected:
			panic("state handler")
		case Reconnecting:
			runtime.Goexit()
		}
	}
	c.recoveryFunc = func(ev SubscriptionRecoveryEvent) {
		mu.Lock()
		recovered = append(recovered, ev.SubscriptionID)
		mu.Unlock()
	}
	c.cfg.serverStateFunc = func(ServerStateEvent) {
		c.obs.drain(context.Background()) // does not wait for itself
		mu.Lock()
		servers++
		mu.Unlock()
	}
	c.obs = newObserver(c)
	state := func(s ConnState) observerEvent { return observerEvent{state: &s} }

	// The first handler is held: the queue fills.
	c.obs.push(state(Connecting))
	<-entered
	for range maxObserverEvents {
		c.obs.push(state(Connected))
	}
	c.obs.push(observerEvent{recovery: &SubscriptionRecoveryEvent{SubscriptionID: 1}})
	c.obs.push(state(Closed))
	c.obs.push(state(Connected))
	require.Equal(t, uint64(1), c.obs.dropped.Load())
	require.Equal(t, uint64(2), c.obs.coalesced.Load())

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	c.obs.drain(ctx) // ends with ctx while the handler is held
	close(release)
	c.obs.drain(context.Background())

	mu.Lock()
	require.Equal(t, Connecting, states[0])
	require.Equal(t, Connected, states[len(states)-1], "the latest state wins")
	require.NotContains(t, states, Closed)
	require.Len(t, states, maxObserverEvents+1)
	require.Empty(t, recovered)
	mu.Unlock()

	// After a panic and a Goexit the observer goes on.
	c.obs.push(state(Disconnected))
	c.obs.push(state(Reconnecting))
	c.obs.push(observerEvent{recovery: &SubscriptionRecoveryEvent{SubscriptionID: 2}})
	c.obs.push(observerEvent{server: &ServerStateEvent{}})
	c.obs.drain(context.Background())
	mu.Lock()
	require.Equal(t, []uint32{2}, recovered)
	require.Equal(t, 1, servers)
	mu.Unlock()

	// Without a handler nothing is queued.
	c.recoveryFunc = nil
	c.obs.push(observerEvent{recovery: &SubscriptionRecoveryEvent{}})
	require.Equal(t, uint64(1), c.obs.dropped.Load())
	var nilObs *observer
	nilObs.push(state(Closed))
	nilObs.drain(context.Background())
}

// TestObserverStateChan: a state change goes to the ConnStateChan; a
// send that nobody receives ends when the client stops the observer.
func TestObserverStateChan(t *testing.T) {
	t.Parallel()
	ch := make(chan ConnState)
	c := &Client{cfg: &Config{}, observerStop: make(chan struct{}), stateCh: ch}
	c.obs = newObserver(c)
	s := Connected
	c.obs.push(observerEvent{state: &s})
	require.Equal(t, Connected, <-ch)
	c.obs.push(observerEvent{state: &s})
	close(c.observerStop)
	c.obs.drain(context.Background())
}

// TestObserverNeverDropsState: a state change that arrives while the queue
// is full of other events takes the place of the oldest one; after the
// observer is stopped, a ConnStateChan with room still gets the state.
func TestObserverNeverDropsState(t *testing.T) {
	t.Parallel()
	entered, release := make(chan struct{}), make(chan struct{})
	var mu sync.Mutex
	var states []ConnState
	var recovered int
	ch := make(chan ConnState, 1)
	c := &Client{cfg: &Config{}, observerStop: make(chan struct{}), stateCh: ch}
	c.stateFunc = func(s ConnState) {
		mu.Lock()
		states = append(states, s)
		mu.Unlock()
	}
	c.recoveryFunc = func(SubscriptionRecoveryEvent) {
		if recovered == 0 {
			close(entered)
			<-release
		}
		mu.Lock()
		recovered++
		mu.Unlock()
	}
	c.obs = newObserver(c)
	c.obs.push(observerEvent{recovery: &SubscriptionRecoveryEvent{}})
	<-entered
	for range maxObserverEvents {
		c.obs.push(observerEvent{recovery: &SubscriptionRecoveryEvent{}})
	}
	close(c.observerStop) // the state still fits in the channel
	s := Closed
	c.obs.push(observerEvent{state: &s})
	require.Equal(t, uint64(1), c.obs.dropped.Load())
	close(release)
	c.obs.drain(context.Background())
	mu.Lock()
	require.Equal(t, []ConnState{Closed}, states)
	require.Equal(t, maxObserverEvents, recovered)
	mu.Unlock()
	require.Equal(t, Closed, <-ch)
}

// TestObserverStateChanWaits: a state for a ConnStateChan without room
// waits until the application receives it.
func TestObserverStateChanWaits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ch := make(chan ConnState)
		c := &Client{cfg: &Config{}, observerStop: make(chan struct{}), stateCh: ch}
		c.obs = newObserver(c)
		s := Reconnecting
		c.obs.push(observerEvent{state: &s})
		synctest.Wait() // the observer waits in the send
		require.Equal(t, Reconnecting, <-ch)
		c.obs.drain(context.Background())
	})
}
