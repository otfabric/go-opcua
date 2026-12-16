// SPDX-License-Identifier: MIT

package server

import (
	"errors"
	"sync"
	"sync/atomic"
	"time"
)

// Clock is the time source of the alarm timers: shelving, OnDelay /
// OffDelay, ReAlarmTime and the alarm metrics. The default is the system
// clock; a test passes its own with [WithAlarmClock] to run the timers
// without waiting.
type Clock interface {
	// Now returns the current time.
	Now() time.Time
	// AfterFunc calls f after d (in a goroutine of its own, or, for a
	// test clock, when the test advances the clock). stop prevents the
	// call if it has not happened yet and reports whether it did.
	AfterFunc(d time.Duration, f func()) (stop func() bool)
}

// timerStop stops a timer of a Clock.
type timerStop = func() bool

// systemClock is the Clock of the time package.
type systemClock struct{}

func (systemClock) Now() time.Time { return time.Now() }

func (systemClock) AfterFunc(d time.Duration, f func()) func() bool { return time.AfterFunc(d, f).Stop }

// WithAlarmClock sets the clock of the alarm timers (default: the system
// clock).
func WithAlarmClock(clock Clock) Option {
	return func(c *serverConfig) error {
		if clock == nil {
			return errors.New("server: WithAlarmClock: nil clock")
		}
		c.alarmClock = clock
		return nil
	}
}

// A Clock of the application ([WithAlarmClock]) is application code, and is
// never called with a lock of the server held (callback isolation §4.2): it
// is read where the server is entered without a lock (enterClock) and the
// code under the locks uses that reading (now); the timers the code under
// the locks starts or stops (afterFunc) are queued, and started or stopped
// where the server is left without a lock (leaveClock). A timer started late
// fires at the time it was meant to: its duration is counted from the
// reading it was started at. The system clock is library code and is called
// directly.

// clockState is the state of a Clock of the application.
type clockState struct {
	// at is the latest reading of the clock.
	at atomic.Pointer[time.Time]

	mu     sync.Mutex
	ops    []timerOp
	timers map[uint64]*appTimer
	next   uint64
}

// appTimer is a timer of the Clock of the application: queued, then
// started (stop is set), or stopped before it was started (stopped).
type appTimer struct {
	stop    timerStop
	stopped bool
}

// timerOp starts (f is set) or stops the timer id.
type timerOp struct {
	id       uint64
	deadline time.Time
	f        func()
}

// appClock returns the Clock of the application, or nil for the system
// clock.
func (s *Server) appClock() Clock { return s.cfg.alarmClock }

// alarmClock returns the clock of the alarm timers.
func (s *Server) alarmClock() Clock {
	if c := s.appClock(); c != nil {
		return c
	}
	return systemClock{}
}

// now is the current time of the alarm clock: for a Clock of the
// application, the latest reading (enterClock). It never calls application
// code, and may be called with the locks of the server held.
func (s *Server) now() time.Time {
	if s.appClock() == nil {
		return time.Now()
	}
	if t := s.clk.at.Load(); t != nil {
		return *t
	}
	return time.Time{}
}

// enterClock reads the Clock of the application, if there is one. No lock
// of the server may be held. A reading earlier than the latest one is not
// kept: the readings of concurrent calls go forward only.
func (s *Server) enterClock() {
	c := s.appClock()
	if c == nil {
		return
	}
	t := c.Now()
	for {
		old := s.clk.at.Load()
		if old != nil && !t.After(*old) {
			return
		}
		if s.clk.at.CompareAndSwap(old, &t) {
			return
		}
	}
}

// afterFunc calls f d after now. It may be called with the locks of the
// server held: a timer of the Clock of the application is started by the
// next leaveClock.
func (s *Server) afterFunc(d time.Duration, f func()) timerStop {
	if s.appClock() == nil {
		return time.AfterFunc(d, f).Stop
	}
	k := &s.clk
	k.mu.Lock()
	defer k.mu.Unlock()
	k.next++
	id := k.next
	if k.timers == nil {
		k.timers = make(map[uint64]*appTimer)
	}
	k.timers[id] = &appTimer{}
	k.ops = append(k.ops, timerOp{id: id, deadline: s.now().Add(d), f: f})
	return func() bool {
		k.mu.Lock()
		defer k.mu.Unlock()
		if t := k.timers[id]; t != nil {
			k.ops = append(k.ops, timerOp{id: id})
			return true
		}
		return false
	}
}

// leaveClock starts and stops the timers queued by afterFunc. No lock of the
// server may be held. If the Clock panics, the operations not carried out
// stay queued for the next call.
func (s *Server) leaveClock() {
	c := s.appClock()
	if c == nil {
		return
	}
	k := &s.clk
	for {
		k.mu.Lock()
		ops := k.ops
		k.ops = nil
		k.mu.Unlock()
		if len(ops) == 0 {
			return
		}
		s.runTimerOps(c, ops)
	}
}

// runTimerOps carries out ops with the Clock c, without a lock held.
func (s *Server) runTimerOps(c Clock, ops []timerOp) {
	k := &s.clk
	done := 0
	defer func() {
		if done < len(ops) { // c panicked: queue the rest again
			k.mu.Lock()
			k.ops = append(ops[done:len(ops):len(ops)], k.ops...)
			k.mu.Unlock()
		}
	}()
	for _, op := range ops {
		k.mu.Lock()
		t := k.timers[op.id]
		if t == nil || op.f == nil && t.stop == nil && t.stopped {
			k.mu.Unlock() // fired, or stopped already
			done++
			continue
		}
		if op.f == nil { // stop
			stop := t.stop
			if stop == nil {
				t.stopped = true // stop it when it is started
			} else {
				delete(k.timers, op.id)
			}
			k.mu.Unlock()
			done++
			if stop != nil {
				stop()
			}
			continue
		}
		if t.stopped { // stopped before it was started
			delete(k.timers, op.id)
			k.mu.Unlock()
			done++
			continue
		}
		k.mu.Unlock()
		id, f := op.id, op.f
		stop := c.AfterFunc(op.deadline.Sub(c.Now()), func() {
			k.mu.Lock()
			delete(k.timers, id)
			k.mu.Unlock()
			f()
		})
		done++
		k.mu.Lock()
		t = k.timers[id]
		switch {
		case t == nil: // fired meanwhile
		case t.stopped: // stopped meanwhile
			delete(k.timers, id)
			k.mu.Unlock()
			stop()
			continue
		default:
			t.stop = stop
		}
		k.mu.Unlock()
	}
}
