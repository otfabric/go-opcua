// SPDX-License-Identifier: MIT

package uasc

import (
	"context"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/stretchr/testify/require"
)

func shortCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	cleanup.Register(t, cancel)
	return ctx
}

// Requests wait for a renewal as long as their context allows, and a
// renewal for the requests being written.
func TestSendGate(t *testing.T) {
	var g sendGate
	bg := context.Background()

	require.NoError(t, g.RLock(bg))
	require.NoError(t, g.RLock(bg), "readers share the gate")
	require.ErrorIs(t, g.Lock(shortCtx(t)), context.DeadlineExceeded, "a writer waits for the readers")
	require.True(t, g.TryRLock(), "a writer that gave up keeps no reader out")
	g.RUnlock()

	locked := make(chan struct{})
	go func() {
		require.NoError(t, g.Lock(bg))
		close(locked)
	}()
	require.Eventually(t, func() bool {
		g.mu.Lock()
		defer g.mu.Unlock()
		return g.waiting == 1
	}, time.Second, time.Millisecond)
	require.False(t, g.TryRLock(), "a waiting writer keeps new readers out")
	require.ErrorIs(t, g.RLock(shortCtx(t)), context.DeadlineExceeded)
	g.RUnlock()
	g.RUnlock()
	<-locked

	require.False(t, g.TryRLock())
	require.ErrorIs(t, g.RLock(shortCtx(t)), context.DeadlineExceeded, "a reader waits for the writer")
	require.ErrorIs(t, g.Lock(shortCtx(t)), context.DeadlineExceeded, "so does a writer")
	read := make(chan struct{})
	go func() {
		require.NoError(t, g.RLock(bg))
		close(read)
	}()
	g.Unlock()
	<-read
	g.RUnlock()
	require.NoError(t, g.Lock(bg))
	g.Unlock()
}

// waitGate waits until writers and readers wait at g.
func waitGate(t *testing.T, g *sendGate, writers, readers int) {
	t.Helper()
	require.Eventually(t, func() bool {
		g.mu.Lock()
		defer g.mu.Unlock()
		n := 0
		if g.next != nil {
			n = g.next.n
		}
		return g.waiting == writers && n == readers
	}, 30*time.Second, time.Millisecond)
}

// The readers that wait have the gate before the next writer, and a writer
// before the readers that come after it: renewals one after the other do not
// keep the requests out, nor requests a renewal.
func TestSendGate_TakesTurns(t *testing.T) {
	var g sendGate
	bg := context.Background()
	require.NoError(t, g.Lock(bg))
	order := make(chan string, 3)
	go func() {
		require.NoError(t, g.Lock(bg))
		order <- "writer"
	}()
	waitGate(t, &g, 1, 0)
	for range 2 {
		go func() {
			require.NoError(t, g.RLock(bg))
			order <- "reader"
		}()
	}
	waitGate(t, &g, 1, 2)
	g.Unlock()
	require.Equal(t, "reader", <-order)
	require.Equal(t, "reader", <-order)
	go func() {
		require.NoError(t, g.RLock(bg))
		order <- "late reader"
	}()
	waitGate(t, &g, 1, 1)
	g.RUnlock()
	g.RUnlock()
	require.Equal(t, "writer", <-order)
	g.Unlock()
	require.Equal(t, "late reader", <-order)
	g.RUnlock()
}

// A reader whose context ends as it gets the gate gives it back.
func TestSendGate_EndsAsAdmitted(t *testing.T) {
	bg := context.Background()
	for range 2000 {
		var g sendGate
		require.NoError(t, g.Lock(bg))
		ctx, cancel := context.WithCancel(bg)
		done := make(chan error)
		go func() { done <- g.RLock(ctx) }()
		waitGate(t, &g, 0, 1)
		go cancel()
		g.Unlock()
		if <-done == nil {
			g.RUnlock()
		}
		require.NoError(t, g.Lock(bg))
		require.Zero(t, g.readers)
		g.Unlock()
	}
}

// The renewal that was scheduled for a token ends when the token is replaced:
// renewals on demand leave nothing behind.
func TestRenewal_ReplacedSchedule(t *testing.T) {
	p := newCovPair(t, covNone, covOpts{})
	schedules := func() int {
		b := make([]byte, 16<<20)
		return strings.Count(string(b[:runtime.Stack(b, true)]), "uasc.(*SecureChannel).scheduleRenewal(")
	}
	for range 50 {
		require.NoError(t, p.client.Renew(context.Background()))
	}
	require.Eventually(t, func() bool { return schedules() <= 1 }, 30*time.Second, 10*time.Millisecond)
}

// A request waits for a renewal in progress as long as its context allows.
func TestRequestWaitsForRenewal(t *testing.T) {
	p := newCovPair(t, covECC, covOpts{})
	require.NoError(t, p.client.sendGate.Lock(context.Background()))
	require.ErrorIs(t, p.tryRead(shortCtx(t), 1), context.DeadlineExceeded)
	p.client.sendGate.Unlock()
	p.read(t, 1)
}
