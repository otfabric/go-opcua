// SPDX-License-Identifier: MIT

package uacp

import (
	"context"
	"net"
	"runtime"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

func controlListener(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	cleanup.Register(t, func() { _ = ln.Close() })
	return ln.Addr().String()
}

// waitNoAbandonedDials waits until no abandoned dial of dl is left. The last
// one takes the count of dl away, possibly before the test looks.
func waitNoAbandonedDials(t *testing.T, dl *net.Dialer) {
	t.Helper()
	require.Eventually(t, func() bool {
		v, ok := controlDials.Load(dl)
		return !ok || v.(*atomic.Int32).Load() == 0
	}, 5*time.Second, time.Millisecond)
}

// A dial whose Control function blocks is waited for as long as the context
// allows; its late connection is closed by its goroutine, which counts
// against the dials of the net.Dialer until then.
func TestDialControlBounded(t *testing.T) {
	addr := controlListener(t)
	release := make(chan struct{})
	var calls atomic.Int32
	dl := &net.Dialer{Timeout: 50 * time.Millisecond, Control: func(string, string, syscall.RawConn) error {
		calls.Add(1)
		<-release
		return nil
	}}
	for range maxControlDials {
		_, err := dialTCP(context.Background(), dl, addr)
		require.ErrorIs(t, err, context.DeadlineExceeded)
	}
	_, err := dialTCP(context.Background(), dl, addr)
	require.ErrorIs(t, err, ua.StatusBadResourceUnavailable)
	close(release)
	waitNoAbandonedDials(t, dl)

	c, err := dialTCP(context.Background(), dl, addr)
	require.NoError(t, err)
	_ = c.Close()
	require.EqualValues(t, maxControlDials+1, calls.Load())
}

// A Control function that panics or exits its goroutine fails the dial; a
// net.Dialer without one dials natively.
func TestDialControlFails(t *testing.T) {
	addr := controlListener(t)
	for name, f := range map[string]func(string, string, syscall.RawConn) error{
		"panics": func(string, string, syscall.RawConn) error { panic("control") },
		"exits":  func(string, string, syscall.RawConn) error { runtime.Goexit(); return nil },
	} {
		_, err := dialTCP(context.Background(), &net.Dialer{Control: f}, addr)
		require.ErrorIs(t, err, ua.StatusBadInternalError, name)
	}
	c, err := dialTCP(context.Background(), &net.Dialer{}, addr)
	require.NoError(t, err)
	_ = c.Close()
}

// A dial that ends as its caller gives up is either returned or closed.
func TestDialControlRace(t *testing.T) {
	addr := controlListener(t)
	for range 200 {
		ctx, cancel := context.WithCancel(context.Background())
		dl := &net.Dialer{Control: func(string, string, syscall.RawConn) error {
			cancel()
			return nil
		}}
		c, err := dialTCP(ctx, dl, addr)
		if err == nil {
			_ = c.Close()
		}
		cancel()
	}
}

// A dial that fails after its caller gave up has nothing to close.
func TestDialControlLateFailure(t *testing.T) {
	addr := controlListener(t)
	release := make(chan struct{})
	dl := &net.Dialer{Timeout: 20 * time.Millisecond, Control: func(string, string, syscall.RawConn) error {
		<-release
		return syscall.ECONNREFUSED
	}}
	_, err := dialTCP(context.Background(), dl, addr)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	close(release)
	waitNoAbandonedDials(t, dl)
}

// A connection a dial returns after its caller gave up is closed.
func TestDialControlLateConnection(t *testing.T) {
	addr := controlListener(t)
	closed := make(chan struct{})
	prev := controlDial
	controlDial = func(ctx context.Context, dl *net.Dialer, addr string) (net.Conn, error) {
		<-ctx.Done()
		time.Sleep(10 * time.Millisecond) // the caller gives up first
		c, err := net.Dial("tcp", addr)
		require.NoError(t, err)
		return closeNotify{c, closed}, nil
	}
	defer func() { controlDial = prev }()
	dl := &net.Dialer{Timeout: 20 * time.Millisecond, Control: func(string, string, syscall.RawConn) error { return nil }}
	_, err := dialTCP(context.Background(), dl, addr)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	<-closed
}

type closeNotify struct {
	net.Conn
	closed chan struct{}
}

func (c closeNotify) Close() error {
	close(c.closed)
	return c.Conn.Close()
}

// Dials whose Control function returns are not limited; a dial given up for
// the dialer's Deadline is a timeout; the count of a net.Dialer goes away
// when its abandoned dials end.
func TestDialControlConcurrentAndDeadline(t *testing.T) {
	addr := controlListener(t)
	fast := &net.Dialer{Control: func(string, string, syscall.RawConn) error { return nil }}
	errs := make(chan error, 10)
	for range 10 {
		go func() {
			c, err := dialTCP(context.Background(), fast, addr)
			if err == nil {
				_ = c.Close()
			}
			errs <- err
		}()
	}
	for range 10 {
		require.NoError(t, <-errs)
	}

	release := make(chan struct{})
	slow := &net.Dialer{Deadline: time.Now().Add(20 * time.Millisecond), Control: func(string, string, syscall.RawConn) error {
		<-release
		return nil
	}}
	_, err := dialTCP(context.Background(), slow, addr)
	var nerr net.Error
	require.ErrorAs(t, err, &nerr)
	require.True(t, nerr.Timeout())
	require.Contains(t, err.Error(), "deadline exceeded")
	require.ErrorIs(t, err, context.DeadlineExceeded)
	close(release)
	require.Eventually(t, func() bool {
		_, ok := controlDials.Load(slow)
		return !ok
	}, 5*time.Second, time.Millisecond)
}
