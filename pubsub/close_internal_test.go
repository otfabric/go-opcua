// SPDX-License-Identifier: MIT

package pubsub

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/pubsub/transport"
)

// blockingClose is a transport whose Close waits for release.
type blockingClose struct {
	transport.Connection
	closing chan struct{}
	release chan struct{}
}

func (b *blockingClose) Close() error {
	close(b.closing)
	<-b.release
	return nil
}

// Close waits for the goroutines of the runtime at most its timeout; a
// transport whose Close blocks holds up only its own goroutine.
func TestCloseTimeout(t *testing.T) {
	t.Parallel()
	p, err := New(nil, WithCloseTimeout(20*time.Millisecond))
	require.NoError(t, err)
	require.NoError(t, p.Start(context.Background()))
	tc := &blockingClose{closing: make(chan struct{}), release: make(chan struct{})}
	p.withLock(func() { p.closeTransportLocked(tc) })
	<-tc.closing
	start := time.Now()
	require.ErrorIs(t, p.Close(), ErrCloseTimeout)
	require.Less(t, time.Since(start), 5*time.Second)
	require.ErrorIs(t, p.Close(), ErrCloseTimeout, "the result of the first")

	// After Close waited, a transport is closed without it.
	late := &blockingClose{closing: make(chan struct{}), release: make(chan struct{})}
	p.withLock(func() { p.closeTransportLocked(late) })
	<-late.closing
	close(late.release)
	close(tc.release)
	require.True(t, p.waitGoroutines(5*time.Second))
}

// Close returns nil when the goroutines end in time.
func TestCloseInTime(t *testing.T) {
	t.Parallel()
	p, err := New(nil)
	require.NoError(t, err)
	require.NoError(t, p.Start(context.Background()))
	tc := &blockingClose{closing: make(chan struct{}), release: make(chan struct{})}
	close(tc.release)
	p.withLock(func() { p.closeTransportLocked(tc) })
	require.NoError(t, p.Close())
	require.Equal(t, DefaultCloseTimeout, p.closeTimeout())
}

// blockingObserver is a SecurityObserver that waits for release.
type blockingObserver struct {
	entered chan struct{}
	release chan struct{}
}

func (b *blockingObserver) ObserveSecurity(SecurityEvent) {
	b.entered <- struct{}{}
	<-b.release
}

// A SecurityObserver that does not return holds Close up to its timeout.
func TestCloseObserverTimeout(t *testing.T) {
	t.Parallel()
	o := &blockingObserver{entered: make(chan struct{}, 1), release: make(chan struct{})}
	p, err := New(nil, WithCloseTimeout(20*time.Millisecond), WithSecurityObserver(o, SecurityObserverOptions{}))
	require.NoError(t, err)
	require.NoError(t, p.Start(context.Background()))
	p.sec.Push(SecurityEvent{Kind: SecurityMessagesDropped})
	<-o.entered
	require.ErrorIs(t, p.Close(), ErrCloseTimeout)
	close(o.release)
}

// Close called from a goroutine of the runtime returns ErrCloseTimeout; a
// call meanwhile waits for the first and returns its result.
func TestCloseFromRuntime(t *testing.T) {
	t.Parallel()
	p, err := New(nil, WithCloseTimeout(20*time.Millisecond))
	require.NoError(t, err)
	require.NoError(t, p.Start(context.Background()))
	inner := make(chan error, 1)
	p.withLock(func() { p.wg.Add(1) })
	go func() {
		defer p.wg.Done()
		inner <- p.Close()
	}()
	err = <-inner
	require.ErrorIs(t, err, ErrCloseTimeout)
	require.ErrorIs(t, p.Close(), ErrCloseTimeout, "the result of the first")
	require.True(t, p.waitGoroutines(5*time.Second))
}
