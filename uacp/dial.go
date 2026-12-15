// SPDX-License-Identifier: MIT

package uacp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"

	"github.com/otfabric/go-opcua/ua"
)

// maxControlDials bounds the dials of one net.Dialer whose Control or
// ControlContext function, application code, still runs after their caller
// gave up, until their connection is closed. Dials whose caller waits are
// bounded by their callers.
const maxControlDials = 4

// controlDial runs the dial of dialTCP (a test replaces it).
var controlDial = func(ctx context.Context, dl *net.Dialer, addr string) (net.Conn, error) {
	return dl.DialContext(ctx, "tcp", addr)
}

// controlDials counts the abandoned dials of maxControlDials, by
// net.Dialer; an entry is removed when its count is back at zero.
var controlDials sync.Map // *net.Dialer -> *atomic.Int32

// dialTCP dials addr with dl. A net.Dialer without a Control function is
// the standard library's: its native cancellation bounds the dial. One with
// a Control function, which may block, dials on a goroutine of its own and
// is waited for only as long as ctx, the dialer's Timeout and its Deadline
// allow; a connection that it returns after the caller gave up is closed
// by that goroutine, which counts against maxControlDials until the Close
// returns (design callback-isolation §4.1). A panic or runtime.Goexit of
// the Control function fails the dial. A dial given up for its deadline
// fails with an error whose Timeout method reports true.
func dialTCP(ctx context.Context, dl *net.Dialer, addr string) (net.Conn, error) {
	if dl.Control == nil && dl.ControlContext == nil {
		return dl.DialContext(ctx, "tcp", addr)
	}
	if dl.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, dl.Timeout)
		defer cancel()
	}
	if !dl.Deadline.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, dl.Deadline)
		defer cancel()
	}
	v, _ := controlDials.LoadOrStore(dl, new(atomic.Int32))
	abandoned := v.(*atomic.Int32)
	if abandoned.Load() >= maxControlDials {
		return nil, fmt.Errorf("uacp: %d dials whose caller gave up still wait for the Control function of the net.Dialer: %w", maxControlDials, ua.StatusBadResourceUnavailable)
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
		defer func() {
			if v := recover(); v != nil {
				c, err = nil, fmt.Errorf("uacp: the Control function of the net.Dialer panicked (%T): %w", v, ua.StatusBadInternalError)
			}
			if state.CompareAndSwap(0, 1) {
				close(done)
				return
			}
			if c != nil {
				_ = c.Close()
			}
			if abandoned.Add(-1) == 0 {
				controlDials.CompareAndDelete(dl, abandoned)
			}
		}()
		dc, derr := controlDial(ctx, dl, addr)
		c, err = dc, derr
	}()
	select {
	case <-done:
	case <-ctx.Done():
		abandoned.Add(1)
		if state.CompareAndSwap(0, 2) {
			return nil, dialError(ctx.Err())
		}
		abandoned.Add(-1)
		<-done // delivered meanwhile
	}
	return c, err
}

// dialError is the error of a dial given up: a net.Error whose Timeout
// reports a deadline, as the standard library's dial errors do.
func dialError(err error) error {
	return &net.OpError{Op: "dial", Net: "tcp", Err: givenUp{err}}
}

// givenUp is the context error of a dial given up.
type givenUp struct{ err error }

func (g givenUp) Error() string { return g.err.Error() }
func (g givenUp) Unwrap() error { return g.err }
func (g givenUp) Timeout() bool { return errors.Is(g.err, context.DeadlineExceeded) }
