// SPDX-License-Identifier: MIT

// Package secobs delivers typed security observations to an observer of the
// application without letting it change what is observed: the events go
// through a bounded queue to one goroutine of their own, which recovers a
// panic of the observer and is started again when the observer ends it
// (runtime.Goexit). An event that does not fit in the queue is dropped and
// counted.
package secobs

import (
	"fmt"
	"log/slog"
	"runtime/debug"
	"sync"
	"sync/atomic"
)

// DefaultCapacity is the number of events a Queue holds when none is given.
const DefaultCapacity = 1024

// Queue delivers events of type T to a function, in the order they were
// pushed, on one goroutine.
type Queue[T any] struct {
	deliver func(T)
	log     *slog.Logger
	what    string

	ch      chan T
	dropped atomic.Uint64
	panics  atomic.Uint64
	exits   atomic.Uint64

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
func New[T any](capacity int, deliver func(T), log *slog.Logger, what string) *Queue[T] {
	if capacity <= 0 {
		capacity = DefaultCapacity
	}
	q := &Queue[T]{deliver: deliver, log: log, what: what, ch: make(chan T, capacity), done: make(chan struct{})}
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
	q.mu.RLock()
	defer q.mu.RUnlock()
	if q.stopped {
		q.dropped.Add(1)
		return false
	}
	select {
	case q.ch <- e:
		return true
	default:
		q.dropped.Add(1)
		return false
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
