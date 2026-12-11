// SPDX-License-Identifier: MIT

package secobs_test

import (
	"bytes"
	"context"
	"log/slog"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/internal/callback"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/secobs"
)

// syncLog is a log that the goroutine of a Queue and the test share.
type syncLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *syncLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *syncLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// TestQueueOrder: the events are delivered in the order they were pushed,
// and Close delivers those that are queued.
func TestQueueOrder(t *testing.T) {
	var got []int
	q := secobs.New(16, func(i int) { got = append(got, i) }, nil, "test")
	for i := range 10 {
		require.True(t, q.Push(i))
	}
	q.Close()
	require.Equal(t, []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}, got)
	require.False(t, q.Push(10), "pushed after Close")
	require.Equal(t, uint64(1), q.Dropped())
	q.Close() // twice
}

// TestQueueFull: an event that finds the queue full is dropped and counted;
// Push never waits for the observer.
func TestQueueFull(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	q := secobs.New(2, func(int) {
		select {
		case started <- struct{}{}:
		default:
		}
		<-release
	}, nil, "test")
	require.True(t, q.Push(0))
	<-started // the observer holds 0; the queue is empty
	require.True(t, q.Push(1))
	require.True(t, q.Push(2))
	require.False(t, q.Push(3))
	require.False(t, q.Push(4))
	require.Equal(t, uint64(2), q.Dropped())
	close(release)
	q.Close()
}

// TestQueueObserverFails: an observer that panics or ends its goroutine
// misses nothing after it: the next events are delivered.
func TestQueueObserverFails(t *testing.T) {
	var log syncLog
	lg := callback.NewLogger(slog.New(slog.NewTextHandler(&log, nil)))
	var got []int
	q := secobs.New(16, func(i int) {
		switch i {
		case 1:
			panic("observer")
		case 3:
			runtime.Goexit()
		}
		got = append(got, i)
	}, lg, "the observer")
	for i := range 6 {
		require.True(t, q.Push(i))
	}
	q.Close()
	require.Equal(t, []int{0, 2, 4, 5}, got)
	require.Equal(t, uint64(1), q.Panics())
	require.Equal(t, uint64(1), q.Exits())
	require.NoError(t, lg.Flush(context.Background()))
	require.Contains(t, log.String(), "the observer panicked")
	require.Contains(t, log.String(), "the observer ended its goroutine")
}

// TestQueueNil: a nil Queue, that of nothing configured, does nothing.
func TestQueueNil(t *testing.T) {
	var q *secobs.Queue[int]
	require.False(t, q.Push(1))
	require.Zero(t, q.Dropped())
	require.Zero(t, q.Panics())
	require.Zero(t, q.Exits())
	q.Close()
	require.Zero(t, testing.AllocsPerRun(100, func() { q.Push(1) }))
}

// TestQueueDefaultCapacity: a capacity that is not positive is the default.
func TestQueueDefaultCapacity(t *testing.T) {
	release := make(chan struct{})
	q := secobs.New(0, func(int) { <-release }, nil, "test")
	n := 0
	deadline := time.Now().Add(5 * time.Second)
	for q.Dropped() == 0 && time.Now().Before(deadline) {
		q.Push(n)
		n++
	}
	// One event may be with the observer.
	require.GreaterOrEqual(t, n-1, secobs.DefaultCapacity)
	require.LessOrEqual(t, n-1, secobs.DefaultCapacity+1)
	close(release)
	q.Close()
}
