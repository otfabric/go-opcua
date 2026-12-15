// SPDX-License-Identifier: MIT

package uacp

import (
	"context"
	"fmt"
	"net"
	"sync"
	"sync/atomic"

	"github.com/otfabric/go-opcua/ua"
)

// maxControlDials bounds the dials of one net.Dialer whose Control or
// ControlContext function, application code, runs: those in progress and
// those whose caller gave up, until their connection is closed.
const maxControlDials = 4

// controlDial runs the dial of dialTCP (a test replaces it).
var controlDial = func(ctx context.Context, dl *net.Dialer, addr string) (net.Conn, error) {
	return dl.DialContext(ctx, "tcp", addr)
}

// controlDials counts the dials of maxControlDials, by net.Dialer.
var controlDials sync.Map // *net.Dialer -> *atomic.Int32

// dialTCP dials addr with dl. A net.Dialer without a Control function is
// the standard library's: its native cancellation bounds the dial. One with
// a Control function, which may block, dials on a goroutine of its own and
// is waited for only as long as ctx allows; a connection that it returns
// after the caller gave up is closed by that goroutine, which counts
// against maxControlDials until the Close returns (design
// callback-isolation §4.1). A panic or runtime.Goexit of the Control
// function fails the dial.
func dialTCP(ctx context.Context, dl *net.Dialer, addr string) (net.Conn, error) {
	if dl.Control == nil && dl.ControlContext == nil {
		return dl.DialContext(ctx, "tcp", addr)
	}
	if dl.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, dl.Timeout)
		defer cancel()
	}
	v, _ := controlDials.LoadOrStore(dl, new(atomic.Int32))
	running := v.(*atomic.Int32)
	if running.Add(1) > maxControlDials {
		running.Add(-1)
		return nil, fmt.Errorf("uacp: %d dials wait for the Control function of the net.Dialer: %w", maxControlDials, ua.StatusBadResourceUnavailable)
	}
	// state: 0 the caller waits, 1 the dial delivered its result, 2 the
	// caller gave up and the dial closes what it returns.
	var (
		state atomic.Int32
		c     net.Conn
		err   = fmt.Errorf("uacp: the Control function of the net.Dialer exited its goroutine: %w", ua.StatusBadInternalError)
		done  = make(chan struct{})
	)
	go func() {
		defer running.Add(-1)
		defer func() {
			if v := recover(); v != nil {
				c, err = nil, fmt.Errorf("uacp: the Control function of the net.Dialer panicked (%T): %w", v, ua.StatusBadInternalError)
			}
			if state.CompareAndSwap(0, 1) {
				close(done)
			} else if c != nil {
				_ = c.Close()
			}
		}()
		dc, derr := controlDial(ctx, dl, addr)
		c, err = dc, derr
	}()
	select {
	case <-done:
	case <-ctx.Done():
		if state.CompareAndSwap(0, 2) {
			return nil, ctx.Err()
		}
		<-done // delivered meanwhile
	}
	return c, err
}
