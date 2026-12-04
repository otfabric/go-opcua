// SPDX-License-Identifier: MIT

package callback

import (
	"context"
	"errors"
	"sync"
)

// Stage is the bounded, ordered queue of one consumer of a shared loop (a
// subscription, a session, an event sink), served by an Executor. The loop
// calls Append and continues: it never waits on the application code of any
// consumer. Each Stage processes its items one at a time, in order, with one
// reservation of the Executor's Account, so a callback that blocks stalls
// only its own Stage, and Stages of other consumers progress independently
// within the budget of the category (design §5, rule 13).
//
// When no reservation is free, the Stage parks with the Account and is
// started again by the next release in its category; its items wait in its
// own bounded queue meanwhile, never in the loop.
type Stage[T any] struct {
	e        *Executor
	c        Category
	resource string
	session  string
	max      int
	process  func(context.Context, T)
	ctx      context.Context
	cancel   context.CancelFunc

	mu     sync.Mutex
	q      []T
	active bool // a drain is admitted, or parked waiting for a reservation
	closed bool
	stats  StageStats
}

// StageStats are the counters of a Stage.
type StageStats struct {
	Queued    int
	Dropped   uint64 // not queued: full, closed, or the Executor closed
	Processed uint64 // items whose processing returned
	Panicked  uint64 // items whose processing panicked (recovered)
	Exited    uint64 // items whose processing ended its goroutine
	TimedOut  uint64 // items still processing at the execution limit of the category
	Parked    uint64 // times the Stage waited for a reservation
}

// NewStage returns a Stage of at most max queued items (at least one) for
// one consumer, whose items process runs on e with category c, resource
// and session. process receives a context that ends at the execution limit
// of the category, at Stage.Close, or when the Executor closes.
func NewStage[T any](e *Executor, c Category, resource, session string, max int, process func(context.Context, T)) *Stage[T] {
	if max < 1 {
		max = 1
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Stage[T]{e: e, c: c, resource: resource, session: session, max: max, process: process, ctx: ctx, cancel: cancel}
}

// Append queues v for processing and returns at once. It returns false, and
// counts a drop, when the queue is full or the Stage is closed.
func (s *Stage[T]) Append(v T) bool {
	s.mu.Lock()
	if s.closed || len(s.q) >= s.max {
		s.stats.Dropped++
		s.mu.Unlock()
		return false
	}
	s.q = append(s.q, v)
	start := !s.active
	s.active = true
	s.mu.Unlock()
	if start {
		s.submit()
	}
	return true
}

// submit asks the Executor for a reservation to drain the queue. Without a
// free one it is parked with the Account, atomically with the refusal, and
// submit is called again at the next release in the category.
func (s *Stage[T]) submit() {
	_, o := s.e.admit(s.ctx, s.c, s.resource, s.session, s.drain, false, s)
	switch {
	case o.Err == nil:
	case errors.Is(o.Err, ErrRejected):
		s.mu.Lock()
		s.stats.Parked++
		s.mu.Unlock()
	default:
		// The Executor or the Stage is closed: nothing will process the
		// queue.
		s.mu.Lock()
		s.stats.Dropped += uint64(len(s.q))
		s.q = nil
		s.active = false
		s.mu.Unlock()
	}
}

// kick is called at a release in the category after the Stage parked.
func (s *Stage[T]) kick() { s.submit() }

// drain processes the queue in order until it is empty or ctx ends.
func (s *Stage[T]) drain(ctx context.Context) error {
	returned := false
	defer func() {
		if !returned {
			// The item ended the goroutine: the reservation is released by
			// the Executor, and the Stage starts again at that release.
			s.mu.Lock()
			s.stats.Exited++
			s.mu.Unlock()
			s.e.acct.park(s.c, s)
		}
	}()
	for {
		s.mu.Lock()
		if len(s.q) == 0 || ctx.Err() != nil {
			if ctx.Err() != nil {
				s.stats.Dropped += uint64(len(s.q))
				s.q = nil
			}
			s.active = false
			s.mu.Unlock()
			returned = true
			return nil
		}
		v := s.q[0]
		var zero T
		s.q[0] = zero
		s.q = s.q[1:]
		s.mu.Unlock()
		s.one(ctx, v)
	}
}

// one processes v under the execution limit of the category, recovering a
// panic.
func (s *Stage[T]) one(ctx context.Context, v T) {
	ictx, cancel := ctx, context.CancelFunc(func() {})
	if limit := s.e.acct.Budget(s.c).Limit; limit > 0 {
		ictx, cancel = context.WithTimeout(ctx, limit)
	}
	defer cancel()
	returned := false
	defer func() {
		r := recover()
		s.mu.Lock()
		defer s.mu.Unlock()
		switch {
		case r == nil && !returned:
			// runtime.Goexit: counted by drain.
		case r != nil:
			s.stats.Panicked++
		case errors.Is(ictx.Err(), context.DeadlineExceeded) && ctx.Err() == nil:
			s.stats.TimedOut++
			s.stats.Processed++
		default:
			s.stats.Processed++
		}
	}()
	s.process(ictx, v)
	returned = true
}

// Stats returns the counters of the Stage.
func (s *Stage[T]) Stats() StageStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.stats
	st.Queued = len(s.q)
	return st
}

// Close drops the queued items, stops accepting new ones and cancels the
// context of the item being processed. It does not wait: the item's
// execution keeps its reservation until it returns, and the Executor's
// Close bounds the shutdown.
func (s *Stage[T]) Close() {
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		s.stats.Dropped += uint64(len(s.q))
		s.q = nil
	}
	s.mu.Unlock()
	s.cancel()
}
