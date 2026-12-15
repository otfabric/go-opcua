package server

import (
	"context"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// lockedConn is a stateConn that tells whether its RemoteAddr and Close are
// called with the lock of h.
type lockedConn struct {
	*stateConn
	h           *httpConns
	calls, held *atomic.Int32
}

func (c lockedConn) check() {
	c.calls.Add(1)
	if c.h.mu.TryLock() {
		c.h.mu.Unlock()
	} else {
		c.held.Add(1)
	}
}

func (c lockedConn) RemoteAddr() net.Addr {
	c.check()
	return c.stateConn.RemoteAddr()
}

func (c lockedConn) Close() error {
	c.check()
	return c.stateConn.Close()
}

// TestHTTPConns_OffLock: the connections of the HTTP server are asked for
// their address and closed without the lock of the limit: when one comes,
// when it is evicted, refused, closed after it was refused, and on close.
func TestHTTPConns_OffLock(t *testing.T) {
	h := newHTTPConns(1, 0, nil)
	h.limits = newLimitCounters(&limitRecorder{}, silentLogger())
	var calls, held atomic.Int32
	h.clock = connClock{h: h, calls: &calls, held: &held}
	conn := func() lockedConn { return lockedConn{stateConn: newStateConn(), h: h, calls: &calls, held: &held} }

	a, b := conn(), conn()
	h.state(a, http.StateNew)
	h.state(b, http.StateNew) // a is evicted
	require.True(t, a.isClosed())
	h.state(b, http.StateActive)
	h.refuse(b) // after its request
	h.state(b, http.StateIdle)
	require.True(t, b.isClosed())

	c := conn()
	h.state(c, http.StateNew)
	h.state(c, http.StateIdle)
	h.refuse(c) // at once
	require.True(t, c.isClosed())

	d := conn()
	h.state(d, http.StateNew)
	h.close(d)
	require.True(t, d.isClosed())
	h.close(d) // no longer known
	h.state(d, http.StateClosed)

	require.Positive(t, calls.Load())
	require.Zero(t, held.Load(), "a connection was called with the lock")
}

// connClock is the system clock, which tells whether a timer is armed with
// the lock of h.
type connClock struct {
	h           *httpConns
	calls, held *atomic.Int32
}

func (c connClock) Now() time.Time { return time.Now() }

func (c connClock) AfterFunc(d time.Duration, f func()) func() bool {
	lockedConn{h: c.h, calls: c.calls, held: c.held}.check()
	return time.AfterFunc(d, f).Stop
}

// stopCheckClock is an armedClock whose timers tell whether they are stopped
// with the lock of l.
type stopCheckClock struct {
	*armedClock
	l           *handshakeLimiter
	stops, held atomic.Int32
}

func (c *stopCheckClock) AfterFunc(d time.Duration, f func()) func() bool {
	stop := c.armedClock.AfterFunc(d, f)
	return func() bool {
		c.stops.Add(1)
		// Another goroutine may hold the lock for a moment; the caller
		// holds it for as long as stop runs.
		held := true
		for range 50 {
			if c.l.mu.TryLock() {
				c.l.mu.Unlock()
				held = false
				break
			}
			time.Sleep(time.Millisecond)
		}
		if held {
			c.held.Add(1)
		}
		return stop()
	}
}

// TestHandshakeLimiter_StopOffLock: the timer of the limiter that a new one
// replaces is stopped without its lock.
func TestHandshakeLimiter_StopOffLock(t *testing.T) {
	l, armed := testLimiter(10, 8)
	clk := &stopCheckClock{armedClock: armed, l: l}
	l.clock = clk
	ctx := context.Background()
	for range 7 {
		require.Equal(t, admitted, l.acquire(ctx, false, "a", 0))
	}
	first := acquireAsync(t, l, armed, ctx, false, "a", time.Second)
	second := acquireAsync(t, l, armed, ctx, false, "b", 2*time.Second)
	armed.Advance(100 * time.Millisecond)
	require.Equal(t, delayed, <-first)
	armed.Advance(100 * time.Millisecond)
	require.Equal(t, delayed, <-second)
	requireIdle(t, l)
	require.Positive(t, clk.stops.Load())
	require.Zero(t, clk.held.Load(), "a timer was stopped with the lock")
}
