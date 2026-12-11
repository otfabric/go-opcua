// SPDX-License-Identifier: MIT

// Package secobs delivers typed security observations to an observer of the
// application without letting it change what is observed: the events go
// through a bounded queue to one goroutine of their own, which recovers a
// panic of the observer and is started again when the observer ends it
// (runtime.Goexit). An event that does not fit in the queue is dropped and
// counted.
//
// A Queue may carry optional, ordinary observations (an allowed decision, a
// response sent) alongside the security-relevant facts (a refusal, a limit,
// a change of the auditing state). The ordinary ones are admitted only while
// a reserve of the capacity is free, so a flood of them never takes the room
// the facts need (OBS-R03). Their losses are counted apart.
package secobs

import (
	"fmt"
	"runtime/debug"
	"sync"
	"sync/atomic"

	"github.com/otfabric/go-opcua/internal/callback"
)

// DefaultCapacity is the number of events a Queue holds when none is given.
const DefaultCapacity = 1024

// reserveOf is the part of capacity that only the security-relevant facts
// may take: a quarter, at least one event.
func reserveOf(capacity int) int { return max(1, capacity/4) }

// Queue delivers events of type T to a function, in the order they were
// pushed, on one goroutine.
type Queue[T any] struct {
	deliver func(T)
	log     *callback.Logger
	what    string

	ch chan T
	// ordinary tells the optional observations, nil for none; they are
	// admitted while more than reserve places are free.
	ordinary func(T) bool
	reserve  int
	// omu serialises the ordinary pushes: the check of the free places and
	// the send are one step for them, so together they never take the
	// reserve. Facts and the delivery only make more of it free.
	omu     sync.Mutex
	dropped atomic.Uint64
	// droppedOrdinary counts the ordinary observations among dropped.
	droppedOrdinary atomic.Uint64
	panics          atomic.Uint64
	exits           atomic.Uint64

	// mu orders Push and Close: an event that Push queued before Close is
	// delivered, one after it is dropped and counted.
	mu      sync.RWMutex
	stopped bool
	done    chan struct{} // closed by Close
	wg      sync.WaitGroup
}

// New returns a Queue of capacity events (DefaultCapacity when capacity is
// not positive) that calls deliver for each, and starts its goroutine. what
// names the observer in the log; log may be nil.
func New[T any](capacity int, deliver func(T), log *callback.Logger, what string) *Queue[T] {
	return NewReserved(capacity, deliver, log, what, nil)
}

// NewReserved is New for a queue that also carries ordinary observations:
// ordinary reports which events are; they never take the last quarter of
// capacity, at least one place, which is kept for the others. With a
// capacity of 1 no ordinary observation is queued.
func NewReserved[T any](capacity int, deliver func(T), log *callback.Logger, what string, ordinary func(T) bool) *Queue[T] {
	if capacity <= 0 {
		capacity = DefaultCapacity
	}
	q := &Queue[T]{deliver: deliver, log: log, what: what, ch: make(chan T, capacity), done: make(chan struct{}),
		ordinary: ordinary, reserve: reserveOf(capacity)}
	q.wg.Add(1)
	go q.run()
	return q
}

// Push queues e. It never blocks: an event that does not fit, or that is
// pushed after Close, is dropped and counted. A nil Queue drops nothing and
// delivers nothing.
func (q *Queue[T]) Push(e T) bool {
	if q == nil {
		return false
	}
	ordinary := q.ordinary != nil && q.ordinary(e)
	if ordinary {
		q.omu.Lock()
		defer q.omu.Unlock()
	}
	q.mu.RLock()
	defer q.mu.RUnlock()
	if q.stopped || ordinary && cap(q.ch)-len(q.ch) <= q.reserve {
		q.drop(ordinary)
		return false
	}
	select {
	case q.ch <- e:
		return true
	default:
		q.drop(ordinary)
		return false
	}
}

// drop counts an event that was not queued.
func (q *Queue[T]) drop(ordinary bool) {
	q.dropped.Add(1)
	if ordinary {
		q.droppedOrdinary.Add(1)
	}
}

// Dropped is the number of events that were not delivered because the queue
// was full or closed.
func (q *Queue[T]) Dropped() uint64 {
	if q == nil {
		return 0
	}
	return q.dropped.Load()
}

// DroppedOrdinary is the number of the ordinary observations among Dropped.
func (q *Queue[T]) DroppedOrdinary() uint64 {
	if q == nil {
		return 0
	}
	return q.droppedOrdinary.Load()
}

// DroppedFacts is the number of security-relevant facts among Dropped: those
// that are not ordinary observations.
func (q *Queue[T]) DroppedFacts() uint64 {
	if q == nil {
		return 0
	}
	return q.dropped.Load() - q.droppedOrdinary.Load()
}

// Panics is the number of calls of the observer that panicked.
func (q *Queue[T]) Panics() uint64 {
	if q == nil {
		return 0
	}
	return q.panics.Load()
}

// Exits is the number of calls of the observer that ended the goroutine
// (runtime.Goexit).
func (q *Queue[T]) Exits() uint64 {
	if q == nil {
		return 0
	}
	return q.exits.Load()
}

// Close delivers the events that are queued and stops the goroutine. Events
// pushed later are dropped.
func (q *Queue[T]) Close() {
	if q == nil {
		return
	}
	q.mu.Lock()
	if q.stopped {
		q.mu.Unlock()
		q.wg.Wait()
		return
	}
	q.stopped = true
	close(q.done)
	q.mu.Unlock()
	q.wg.Wait()
}

// run delivers the events until Close and the queue is drained. When the
// observer ends the goroutine, another one takes over.
func (q *Queue[T]) run() {
	returned := false
	defer func() {
		if !returned {
			q.exits.Add(1)
			if q.log != nil {
				q.log.Error(q.what + " ended its goroutine (runtime.Goexit); its events are delivered by another one")
			}
			go q.run() // wg stays at one: this goroutine's Add is handed over
			return
		}
		q.wg.Done()
	}()
	for {
		select {
		case e := <-q.ch:
			q.call(e)
		case <-q.done:
			for {
				select {
				case e := <-q.ch:
					q.call(e)
				default:
					returned = true
					return
				}
			}
		}
	}
}

// call delivers e and recovers a panic of the observer.
func (q *Queue[T]) call(e T) {
	defer func() {
		if r := recover(); r != nil {
			q.panics.Add(1)
			if q.log != nil {
				q.log.Error(q.what+" panicked", "panic", fmt.Sprint(r), "stack", string(debug.Stack()))
			}
		}
	}()
	q.deliver(e)
}
