// SPDX-License-Identifier: MIT

package callback

import (
	"context"
	"errors"
	"sync"
	"time"
)

// ErrLaneBusy is returned by Lane.Close when it stopped waiting while the
// observer was still being called. The remaining items are delivered by the Lane's goroutine; nothing
// waits for them.
var ErrLaneBusy = errors.New("callback: observer still running at shutdown")

// Lane delivers values of type T to one observer, in order, on one goroutine
// of its own. It is observational: nobody waits for it. Push never blocks; a
// value that does not fit (items or bytes), or that is pushed after Close,
// is dropped and counted. A panic of the observer is recovered and counted,
// and a runtime.Goexit of the observer is counted and the goroutine replaced
// once. The Lane never reports its own failures through the observer, and
// never logs: its counters are the report.
type Lane[T any] struct {
	deliver  func(T)
	maxItems int
	maxBytes int64

	mu        sync.Mutex
	q         []laneItem[T]
	bytes     int64
	closed    bool
	calling   bool // the observer is being called
	dropped   uint64
	delivered uint64
	panics    uint64
	exits     uint64

	wake chan struct{} // capacity one: a value or Close is pending
	done chan struct{} // closed when the goroutine ended after Close and the queue drained
}

type laneItem[T any] struct {
	v    T
	size int64
}

// DefaultLaneItems is the item capacity of a Lane when none is given.
const DefaultLaneItems = 64

// NewLane returns a Lane that holds at most items values (DefaultLaneItems
// when not positive) and, when bytes is positive, at most bytes of their
// declared sizes, and starts its goroutine.
func NewLane[T any](items int, bytes int64, deliver func(T)) *Lane[T] {
	if items <= 0 {
		items = DefaultLaneItems
	}
	l := &Lane[T]{
		deliver:  deliver,
		maxItems: items,
		maxBytes: bytes,
		wake:     make(chan struct{}, 1),
		done:     make(chan struct{}),
	}
	go l.loop()
	return l
}

// Push queues v with its size in bytes. It never blocks. It returns false,
// and counts a drop, when v does not fit or the Lane is closed. A nil Lane
// drops nothing and delivers nothing.
func (l *Lane[T]) Push(v T, size int64) bool {
	return l.push(v, size, true)
}

// Offer is Push without counting a value that does not fit: for a value the
// caller tries again, such as a marker.
func (l *Lane[T]) Offer(v T, size int64) bool {
	return l.push(v, size, false)
}

func (l *Lane[T]) push(v T, size int64, count bool) bool {
	if l == nil {
		return false
	}
	l.mu.Lock()
	if l.closed || len(l.q) >= l.maxItems || (l.maxBytes > 0 && l.bytes+size > l.maxBytes) {
		if count {
			l.dropped++
		}
		l.mu.Unlock()
		return false
	}
	l.q = append(l.q, laneItem[T]{v: v, size: size})
	l.bytes += size
	l.mu.Unlock()
	l.signal()
	return true
}

func (l *Lane[T]) signal() {
	select {
	case l.wake <- struct{}{}:
	default:
	}
}

// LaneStats are the counters of a Lane.
type LaneStats struct {
	Queued    int
	Bytes     int64
	Dropped   uint64
	Delivered uint64 // observer calls that returned
	Panics    uint64 // observer calls that panicked
	Exits     uint64 // observer calls that ended the goroutine
}

// Stats returns the counters of the Lane; the zero value for a nil Lane.
func (l *Lane[T]) Stats() LaneStats {
	if l == nil {
		return LaneStats{}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return LaneStats{Queued: len(l.q), Bytes: l.bytes, Dropped: l.dropped, Delivered: l.delivered, Panics: l.panics, Exits: l.exits}
}

// Dropped is the number of values that were not queued.
func (l *Lane[T]) Dropped() uint64 { return l.Stats().Dropped }

// Close stops accepting values and waits for the queued ones to be
// delivered, for at most the earlier of ctx and DefaultShutdownBound, also
// when ctx is context.Background() and when Close is called by the observer
// itself. It returns ErrLaneBusy, or the error of ctx, when it stopped
// waiting first. A nil Lane is closed.
func (l *Lane[T]) Close(ctx context.Context) error {
	return l.closeUntil(ctx, nil)
}

// closeUntil is Close bounded by expired instead of DefaultShutdownBound
// when expired is not nil.
func (l *Lane[T]) closeUntil(ctx context.Context, expired <-chan struct{}) error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	l.closed = true
	// Nothing queued and the observer not called: the goroutine ends
	// without calling application code, and nothing is left to wait for.
	idle := len(l.q) == 0 && !l.calling
	l.mu.Unlock()
	l.signal()
	if idle {
		return nil
	}
	var bound <-chan time.Time
	if expired == nil {
		t := time.NewTimer(DefaultShutdownBound)
		defer t.Stop()
		bound = t.C
	}
	select {
	case <-l.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-expired:
		return ErrLaneBusy
	case <-bound:
		return ErrLaneBusy
	}
}

// loop delivers the values until the Lane is closed and drained.
func (l *Lane[T]) loop() {
	returned := false
	defer func() {
		if !returned {
			// The observer ended the goroutine: count it, and let another
			// one deliver the rest.
			l.mu.Lock()
			l.exits++
			l.mu.Unlock()
			go l.loop()
		}
	}()
	for {
		l.mu.Lock()
		if len(l.q) > 0 {
			it := l.q[0]
			l.q[0] = laneItem[T]{}
			l.q = l.q[1:]
			l.bytes -= it.size
			l.calling = true
			l.mu.Unlock()
			l.call(it.v)
			continue
		}
		closed := l.closed
		l.mu.Unlock()
		if closed {
			close(l.done)
			returned = true
			return
		}
		<-l.wake
	}
}

// call delivers v, recovering a panic of the observer.
func (l *Lane[T]) call(v T) {
	returned := false
	defer func() {
		r := recover()
		l.mu.Lock()
		defer l.mu.Unlock()
		l.calling = false
		switch {
		case r != nil:
			l.panics++
		case returned:
			l.delivered++
		}
	}()
	l.deliver(v)
	returned = true
}

// Logged returns deliver with a panic reported to report before the lane
// counts it.
func Logged[T any](report func(r any), deliver func(T)) func(T) {
	return func(v T) {
		defer func() {
			if r := recover(); r != nil {
				report(r)
				panic(r)
			}
		}()
		deliver(v)
	}
}
