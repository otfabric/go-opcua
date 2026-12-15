// SPDX-License-Identifier: MIT

package uasc

import (
	"context"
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

// A request waits for a renewal in progress as long as its context allows.
func TestRequestWaitsForRenewal(t *testing.T) {
	p := newCovPair(t, covECC, covOpts{})
	require.NoError(t, p.client.sendGate.Lock(context.Background()))
	require.ErrorIs(t, p.tryRead(shortCtx(t), 1), context.DeadlineExceeded)
	p.client.sendGate.Unlock()
	p.read(t, 1)
}
