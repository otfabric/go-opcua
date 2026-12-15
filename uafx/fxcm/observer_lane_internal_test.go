// SPDX-License-Identifier: MIT

package fxcm

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// The Observers run on the lane of the Manager: remove waits for a call in
// progress, at most the CallTimeout; an Observer may remove itself; a full
// queue drops and counts; FlushObservers waits for the Events reported.
func TestObserverLane(t *testing.T) {
	t.Parallel()
	m := offlineManager(t, Options{CallTimeout: 50 * time.Millisecond})
	ctx := context.Background()

	entered, release := make(chan struct{}), make(chan struct{})
	remove := m.AddObserver(ObserverFunc(func(Event) {
		entered <- struct{}{}
		<-release
	}))
	m.observe(Event{Kind: EventSetAdded})
	<-entered
	removed := make(chan struct{})
	go func() {
		remove()
		close(removed)
	}()
	select {
	case <-removed:
		t.Fatal("remove did not wait for the call in progress")
	case <-time.After(10 * time.Millisecond):
	}
	close(release)
	<-removed

	// A call that does not return: remove stops waiting after CallTimeout.
	stuck := make(chan struct{})
	defer close(stuck)
	remove = m.AddObserver(ObserverFunc(func(Event) {
		entered <- struct{}{}
		<-stuck
	}))
	m.observe(Event{Kind: EventSetAdded})
	<-entered
	remove()

	// The lane is held by the stuck Observer: the queue fills.
	m.AddObserver(ObserverFunc(func(Event) {}))
	for range observerQueue + 1 {
		m.observe(Event{Kind: EventSetAdded})
	}
	require.NotZero(t, m.ObserverStats().Dropped)
	short, cancel := context.WithTimeout(ctx, 10*time.Millisecond)
	defer cancel()
	require.ErrorIs(t, m.FlushObservers(short), context.DeadlineExceeded, "the queue is full")
}

// An Observer that removes itself, and calls FlushObservers, does not wait
// for itself.
func TestObserverRemovesItself(t *testing.T) {
	t.Parallel()
	m := offlineManager(t, Options{})
	ctx := context.Background()
	var remove func()
	done := make(chan struct{})
	remove = m.AddObserver(ObserverFunc(func(Event) {
		require.NoError(t, m.FlushObservers(ctx))
		remove()
		close(done)
	}))
	m.observe(Event{Kind: EventSetAdded})
	<-done
	require.NoError(t, m.FlushObservers(ctx))
	require.False(t, m.hasObservers())

	short, cancel := context.WithCancel(ctx)
	cancel()
	m.AddObserver(ObserverFunc(func(Event) { time.Sleep(20 * time.Millisecond) }))
	m.observe(Event{Kind: EventSetAdded})
	require.ErrorIs(t, m.FlushObservers(short), context.Canceled, "the marker waits behind the slow Observer")
	require.NoError(t, m.Close())
	require.NoError(t, m.FlushObservers(ctx), "after Close")
}

// An Observer removed by another during the delivery of an Event does not
// get it; Close gives up on an Observer that does not return.
func TestObserverRemovedDuringDelivery(t *testing.T) {
	t.Parallel()
	m := offlineManager(t, Options{CallTimeout: 20 * time.Millisecond})
	var removeSecond func()
	got := make(chan string, 4)
	m.AddObserver(ObserverFunc(func(Event) {
		got <- "first"
		removeSecond()
	}))
	removeSecond = m.AddObserver(ObserverFunc(func(Event) { got <- "second" }))
	m.observe(Event{Kind: EventSetAdded})
	require.NoError(t, m.FlushObservers(context.Background()))
	require.Equal(t, "first", <-got)
	require.Empty(t, got)

	stuck := make(chan struct{})
	defer close(stuck)
	m.AddObserver(ObserverFunc(func(Event) { <-stuck }))
	m.observe(Event{Kind: EventSetAdded})
	m.observe(Event{Kind: EventSetAdded})
	require.NoError(t, m.Close())
}

// Close called by an Observer does not wait for itself.
func TestObserverCloses(t *testing.T) {
	t.Parallel()
	m := offlineManager(t, Options{CallTimeout: 10 * time.Second})
	closed := make(chan error, 1)
	m.AddObserver(ObserverFunc(func(Event) { closed <- m.Close() }))
	m.observe(Event{Kind: EventSetAdded})
	select {
	case err := <-closed:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("Close waited for the Observer that called it")
	}
}
