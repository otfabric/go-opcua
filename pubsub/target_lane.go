// SPDX-License-Identifier: MIT

package pubsub

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// DefaultTargetWriteTimeout is how long a call of the TargetWriter may take
// unless WithTargetWriteTimeout sets it.
const DefaultTargetWriteTimeout = 10 * time.Second

// maxWriteLane and maxLaneBytes bound the calls of the TargetWriter that wait
// for a reader.
const maxWriteLane = 64

var (
	// ErrTargetWriteTimeout wraps the error of a write of a call of the
	// TargetWriter that failed after its deadline ([WithTargetWriteTimeout]);
	// a write it reports as done is not an error.
	ErrTargetWriteTimeout = errors.New("pubsub: the TargetWriter did not return within its timeout")
	// ErrTargetWritesBehind is the error of writes that were not made
	// because those of their reader before them had not finished: the
	// TargetWriter does not keep up.
	ErrTargetWritesBehind = errors.New("pubsub: the target writes of the reader are too far behind")
	// errTargetWriterFailed is the error of the writes of a call of the
	// TargetWriter that panicked or ended its goroutine.
	errTargetWriterFailed = errors.New("pubsub: the TargetWriter failed")
)

// writeLane makes the calls of the TargetWriter (and MirrorWriter) for one
// reader, in the order of its DataSets, on a goroutine of its own, each with
// a deadline (WithTargetWriteTimeout). A write is never overtaken by the next
// one of its reader, nor dropped silently: one that fails after its deadline
// is ErrTargetWriteTimeout, those that find maxWriteLane calls waiting,
// or maxLaneBytes of values with their own, fail
// with ErrTargetWritesBehind (the override values of a reader that stops are
// queued all the same), those that wait when the runtime closes with
// context.Canceled; the call that runs then gets a context that ended.
// Failures are counted in Counters.TargetWriteErrors and are the LastError of
// the reader. A call that never returns holds up the writes of its reader and
// Close.
type writeLane struct {
	r *dataSetReader
	// seq numbers the calls of the reader, under p.mu.
	seq uint64

	mu      sync.Mutex
	queue   []writeItem
	bytes   int
	running bool
}

// writeItem is a call of the TargetWriter for n writes of a DataSet of size
// bytes. seq orders the calls
// of a reader as p.mu made them; overrides are queued however many wait.
type writeItem struct {
	n        int
	size     int
	seq      uint64
	override bool
	call     func(ctx context.Context) []error
}

// errWriteDeadline is the cause of the end of the context of a call at its
// deadline.
var errWriteDeadline = errors.New("pubsub: target write deadline")

// writeLaneLocked returns the write lane of a reader. p.mu is held.
func (p *PubSub) writeLaneLocked(r *dataSetReader) *writeLane {
	if r.writes == nil {
		r.writes = &writeLane{r: r}
	}
	return r.writes
}

// itemLocked returns a call of the lane of a reader, numbered in the order
// p.mu makes them. p.mu is held.
func (p *PubSub) itemLocked(r *dataSetReader, n, size int, override bool, call func(ctx context.Context) []error) (*writeLane, writeItem) {
	l := p.writeLaneLocked(r)
	l.seq++
	return l, writeItem{n: n, size: size, seq: l.seq, override: override, call: call}
}

// submit queues a call on a lane. p.mu is not held.
func (p *PubSub) submit(l *writeLane, it writeItem) {
	l.mu.Lock()
	if !it.override && (len(l.queue) >= maxWriteLane || (len(l.queue) > 0 && l.bytes+it.size > maxLaneBytes)) {
		l.mu.Unlock()
		p.targetErrors(l.r, failed(it.n, ErrTargetWritesBehind))
		return
	}
	// The callbacks that submit run after p.mu is released, on the
	// goroutines that released it: one made later may come first.
	i := len(l.queue)
	for i > 0 && l.queue[i-1].seq > it.seq {
		i--
	}
	l.queue = append(l.queue, writeItem{})
	copy(l.queue[i+1:], l.queue[i:])
	l.queue[i] = it
	l.bytes += it.size
	start := !l.running
	l.running = true
	l.mu.Unlock()
	if start {
		p.runWriteLane(l)
	}
}

// runWriteLane starts the goroutine of a lane whose running flag the caller
// set, unless the runtime is closed: then what waits fails.
func (p *PubSub) runWriteLane(l *writeLane) {
	started := false
	p.withLock(func() {
		if !p.closed {
			p.wg.Add(1)
			started = true
		}
	})
	if !started {
		p.cancelWrites(l)
		return
	}
	go p.writeLoop(l)
}

// cancelWrites fails the calls that wait on a lane, and ends it.
func (p *PubSub) cancelWrites(l *writeLane) {
	l.mu.Lock()
	n := 0
	for _, it := range l.queue {
		n += it.n
	}
	l.queue, l.bytes, l.running = nil, 0, false
	l.mu.Unlock()
	if n > 0 {
		p.targetErrors(l.r, failed(n, context.Canceled))
	}
}

// writeLoop makes the calls of a lane until it is empty or the runtime is
// closed. A call that ends the goroutine (runtime.Goexit, counted by protect)
// fails; another goroutine goes on with the next one.
func (p *PubSub) writeLoop(l *writeLane) {
	defer p.wg.Done()
	var it writeItem
	returned := false
	defer func() {
		if !returned {
			p.targetErrors(l.r, failed(it.n, errTargetWriterFailed))
			p.runWriteLane(l)
		}
	}()
	for {
		l.mu.Lock()
		if len(l.queue) == 0 {
			l.running = false
			l.mu.Unlock()
			returned = true
			return
		}
		if p.stopping() {
			l.mu.Unlock()
			p.cancelWrites(l)
			returned = true
			return
		}
		it = l.queue[0]
		l.queue[0] = writeItem{}
		l.queue = l.queue[1:]
		l.bytes -= it.size
		l.mu.Unlock()
		errs := p.call(it)
		it = writeItem{}
		p.targetErrors(l.r, errs)
	}
}

// call makes a call of the TargetWriter with its deadline. The writes that
// failed after it are ErrTargetWriteTimeout.
func (p *PubSub) call(it writeItem) []error {
	ctx, cancel := context.WithTimeoutCause(p.runCtx(), p.targetWriteTimeout(), errWriteDeadline)
	defer cancel()
	var errs []error
	if p.protect("TargetWriter", func() { errs = it.call(ctx) }) {
		return failed(it.n, errTargetWriterFailed)
	}
	if context.Cause(ctx) == errWriteDeadline { //nolint:errorlint // the cause is ours
		for i, err := range errs {
			if err != nil {
				errs[i] = fmt.Errorf("%w: %w", ErrTargetWriteTimeout, err)
			}
		}
	}
	return errs
}

// runCtx is the context of the runtime, Background before Start.
func (p *PubSub) runCtx() context.Context {
	var ctx context.Context
	p.withLock(func() { ctx = p.ctx })
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

func (p *PubSub) targetWriteTimeout() time.Duration {
	if d := p.opts.targetWriteTimeout; d > 0 {
		return d
	}
	return DefaultTargetWriteTimeout
}

// failed returns n errors err.
func failed(n int, err error) []error {
	errs := make([]error, n)
	for i := range errs {
		errs[i] = err
	}
	return errs
}
