// SPDX-License-Identifier: MIT

package server

import (
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/fakeclock"
)

// lockClock is a Clock of the application that records whether it was
// called with serviceMu held, and that panics on request.
type lockClock struct {
	*fakeclock.Clock
	srv *Server

	mu     sync.Mutex
	locked int
	panics int // the next calls of AfterFunc that panic
}

func (c *lockClock) check() {
	if c.srv != nil && !c.srv.serviceMu.TryLock() {
		c.mu.Lock()
		c.locked++
		c.mu.Unlock()
		return
	}
	if c.srv != nil {
		c.srv.serviceMu.Unlock()
	}
}

func (c *lockClock) Now() time.Time { c.check(); return c.Clock.Now() }

func (c *lockClock) AfterFunc(d time.Duration, f func()) func() bool {
	c.check()
	c.mu.Lock()
	p := c.panics > 0
	if p {
		c.panics--
	}
	c.mu.Unlock()
	if p {
		panic("clock")
	}
	return c.Clock.AfterFunc(d, f)
}

func clockServer(t *testing.T) (*Server, *lockClock) {
	t.Helper()
	clk := &lockClock{Clock: fakeclock.New(clockStart)}
	s, err := New(WithAlarmClock(clk))
	require.NoError(t, err)
	clk.srv = s
	return s, clk
}

// TestAppClockQueue: the timers of a Clock of the application are started
// and stopped by leaveClock, with no lock held, at the time they were
// meant to fire however late they are started.
func TestAppClockQueue(t *testing.T) {
	s, clk := clockServer(t)
	require.Equal(t, clockStart, s.now(), "read by New")

	// Started late: the duration counts from the reading.
	var fired []int
	s.serviceMu.Lock()
	s.afterFunc(time.Second, func() { fired = append(fired, 1) })
	s.serviceMu.Unlock()
	clk.Advance(500 * time.Millisecond)
	s.leaveClock()
	clk.Advance(499 * time.Millisecond)
	require.Empty(t, fired)
	clk.Advance(time.Millisecond)
	require.Equal(t, []int{1}, fired)

	// Stopped before it was started; stopped after; stopped after it fired.
	s.enterClock()
	stop := s.afterFunc(time.Second, func() { fired = append(fired, 2) })
	require.True(t, stop())
	require.True(t, stop(), "queued twice: still not started")
	s.leaveClock()
	stop = s.afterFunc(time.Second, func() { fired = append(fired, 3) })
	s.leaveClock()
	require.Equal(t, 1, clk.Pending())
	require.True(t, stop())
	s.leaveClock()
	require.Zero(t, clk.Pending())
	stop = s.afterFunc(time.Second, func() { fired = append(fired, 4) })
	s.leaveClock()
	clk.Advance(time.Second)
	require.False(t, stop(), "fired")
	s.leaveClock()
	require.Equal(t, []int{1, 4}, fired)
	require.Empty(t, s.clk.timers)

	// A Clock that panics keeps the operations it did not carry out.
	s.enterClock()
	s.afterFunc(time.Second, func() { fired = append(fired, 5) })
	s.afterFunc(time.Second, func() { fired = append(fired, 6) })
	clk.panics = 1
	require.Panics(t, s.leaveClock)
	require.Len(t, s.clk.ops, 2)
	s.leaveClock()
	clk.Advance(time.Second)
	require.Equal(t, []int{1, 4, 5, 6}, fired)
	require.Zero(t, clk.locked, "called with serviceMu held")
}

// TestAppClockStopRaces: a stop queued while its timer is being started
// stops it once it is.
func TestAppClockStopRaces(t *testing.T) {
	s, clk := clockServer(t)
	var stop timerStop
	k := &s.clk
	k.mu.Lock()
	k.next++
	id := k.next
	k.timers = map[uint64]*appTimer{id: {}}
	k.mu.Unlock()
	// The stop arrives between the start of the timer and its record:
	// AfterFunc of the clock queues it.
	inner := clk.Clock
	s.cfg.alarmClock = clockFunc{now: inner.Now, after: func(d time.Duration, f func()) func() bool {
		stop() // queues the stop: the timer is not started yet
		k.mu.Lock()
		k.timers[id].stopped = true // as leaveClock would mark it
		k.mu.Unlock()
		return inner.AfterFunc(d, f)
	}}
	stop = func() bool { return true }
	s.runTimerOps(s.cfg.alarmClock, []timerOp{{id: id, deadline: s.now().Add(time.Second), f: func() {}}})
	require.Zero(t, inner.Pending(), "stopped once started")
	require.Empty(t, k.timers)

	// A timer that fires while it is recorded is not kept.
	k.mu.Lock()
	k.next++
	id = k.next
	k.timers[id] = &appTimer{}
	k.mu.Unlock()
	s.cfg.alarmClock = clockFunc{now: inner.Now, after: func(d time.Duration, f func()) func() bool {
		f()
		return func() bool { return false }
	}}
	s.runTimerOps(s.cfg.alarmClock, []timerOp{{id: id, deadline: s.now(), f: func() {}}})
	require.Empty(t, k.timers)

	// Stopped before it was started (the stop was carried out first, by
	// another leaveClock): it is not started. A second stop, and a stop of
	// an unknown timer, do nothing.
	k.mu.Lock()
	k.next++
	id = k.next
	k.timers[id] = &appTimer{}
	k.mu.Unlock()
	s.runTimerOps(s.cfg.alarmClock, []timerOp{{id: id}, {id: id}, {id: id, deadline: s.now(), f: func() { t.Fatal("started") }}, {id: id + 100}})
	require.Empty(t, k.timers)
}

type clockFunc struct {
	now   func() time.Time
	after func(time.Duration, func()) func() bool
}

func (c clockFunc) Now() time.Time { return c.now() }

func (c clockFunc) AfterFunc(d time.Duration, f func()) func() bool { return c.after(d, f) }

// TestAppClockOrder: readings go forward only.
func TestAppClockOrder(t *testing.T) {
	s, clk := clockServer(t)
	clk.Advance(time.Second)
	s.enterClock()
	later := s.now()
	s.cfg.alarmClock = clockFunc{now: func() time.Time { return clockStart }}
	s.enterClock()
	require.Equal(t, later, s.now())
	s.cfg.alarmClock = nil
	require.WithinDuration(t, time.Now(), s.now(), time.Minute)
	s.enterClock()
	s.leaveClock()
	require.NotNil(t, s.afterFunc(time.Hour, func() {}))
}
