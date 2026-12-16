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
	// ordinary, when set, marks the items that are admitted only while more
	// than reserve places are free; the others take the reserve.
	ordinary func(T) bool
	reserve  int
	// dropped, when set, is called for each item that is not processed,
	// outside the lock of the Stage; closed reports whether the Stage was
	// closed (Close) when the item was dropped.
	dropped func(v T, closed bool)
	ctx     context.Context
	cancel  context.CancelFunc

	mu     sync.Mutex
	q      []T
	active bool // a drain is admitted, or parked waiting for a reservation
	closed bool
	stats  StageStats
}

// StageStats are the counters of a Stage.
type StageStats struct {
	Queued  int
	Dropped uint64 // not queued: full, closed, or the Executor closed
	// DroppedReserved is the part of Dropped that were items of the
	// reserve (not ordinary), of a Stage made by NewReservedStage.
	DroppedReserved uint64
	Processed       uint64 // items whose processing returned
	Panicked        uint64 // items whose processing panicked (recovered)
	Exited          uint64 // items whose processing ended its goroutine
	TimedOut        uint64 // items still processing at the execution limit of the category
	Parked          uint64 // times the Stage waited for a reservation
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

// NewReservedStage is NewStage with a reserve: an item for which ordinary
// reports true is queued only while more than a quarter of max (at least
// one place) is free, so that ordinary items never take the room of the
// others; a Stage of one place takes no ordinary item. dropped, when not nil, is called for every item that is not
// processed (the queue was full, the Stage or the Executor closed, the
// context of the drain ended), outside the lock of the Stage and in no
// particular goroutine; it must not block.
func NewReservedStage[T any](e *Executor, c Category, resource, session string, max int, ordinary func(T) bool, dropped func(v T, closed bool), process func(context.Context, T)) *Stage[T] {
	s := NewStage(e, c, resource, session, max, process)
	s.ordinary = ordinary
	s.reserve = 1
	if r := s.max / 4; r > 1 {
		s.reserve = r
	}
	s.dropped = dropped
	return s
}

// dropLocked counts the items vs as dropped and returns what the dropped
// hook must be called with. s.mu must be held.
func (s *Stage[T]) dropLocked(vs []T) func() {
	s.stats.Dropped += uint64(len(vs))
	for _, v := range vs {
		if s.ordinary != nil && !s.ordinary(v) {
			s.stats.DroppedReserved++
		}
	}
	if s.dropped == nil || len(vs) == 0 {
		return func() {}
	}
	closed := s.closed
	return func() {
		for _, v := range vs {
			s.dropped(v, closed)
		}
	}
}

// Append queues v for processing and returns at once. It returns false, and
// counts a drop, when the queue is full (for an ordinary item of a
// NewReservedStage, when only the reserve is free) or the Stage is closed.
func (s *Stage[T]) Append(v T) bool {
	s.mu.Lock()
	if s.closed || len(s.q) >= s.max || s.ordinary != nil && s.ordinary(v) && s.max-len(s.q) <= s.reserve {
		notify := s.dropLocked([]T{v})
		s.mu.Unlock()
		notify()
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
		notify := s.dropLocked(s.q)
		s.q = nil
		s.active = false
		s.mu.Unlock()
		notify()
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
			notify := func() {}
			if ctx.Err() != nil {
				notify = s.dropLocked(s.q)
				s.q = nil
			}
			s.active = false
			s.mu.Unlock()
			notify()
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
	notify := func() {}
	if !s.closed {
		s.closed = true
		notify = s.dropLocked(s.q)
		s.q = nil
	}
	s.mu.Unlock()
	notify()
	s.cancel()
}
