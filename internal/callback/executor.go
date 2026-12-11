// SPDX-License-Identifier: MIT

package callback

import (
	"context"
	"errors"
	"fmt"
	"runtime/debug"
	"sync"
	"time"
)

// Errors of an Outcome.
var (
	// ErrRejected means no reservation of the category, the resource or the
	// session was free. Admission never waits.
	ErrRejected = errors.New("callback: no execution capacity")
	// ErrClosed means the Executor was closed.
	ErrClosed = errors.New("callback: executor closed")
	// ErrPanicked means the application code panicked.
	ErrPanicked = errors.New("callback: application code panicked")
	// ErrExited means the application code ended its goroutine (runtime.Goexit).
	ErrExited = errors.New("callback: application code ended its goroutine")
	// ErrTimedOut means the execution limit passed before the application code
	// returned. It may still be running, and its effect is unknown.
	ErrTimedOut = errors.New("callback: execution limit passed")
	// ErrAbandoned means Close returned with executions still running.
	ErrAbandoned = errors.New("callback: executions still running at shutdown")
)

// Kind is how an execution ended for its caller.
type Kind uint8

// The kinds of Outcome.
const (
	Done      Kind = iota // returned; Err is its error
	Panicked              // panicked; the panic was recovered
	Exited                // called runtime.Goexit
	TimedOut              // still running at the execution limit
	Cancelled             // the caller's context ended, or the Executor closed, before it returned
	Rejected              // not admitted: no reservation free
	Closed                // not admitted: the Executor is closed
)

var kindNames = [...]string{"done", "panicked", "exited", "timed out", "cancelled", "rejected", "closed"}

// String names the kind.
func (k Kind) String() string {
	if int(k) < len(kindNames) {
		return kindNames[k]
	}
	return "unknown"
}

// Outcome is the result of Executor.Do.
type Outcome struct {
	Kind Kind
	Err  error
}

// Uncertain reports whether the application code may have had an effect
// that the caller cannot know: it panicked or ended its goroutine part way,
// or it was still running when the caller stopped waiting. Cancellation and
// timeouts never prove that an effect did not happen.
func (o Outcome) Uncertain() bool {
	switch o.Kind {
	case Panicked, Exited, TimedOut, Cancelled:
		return true
	default:
		return false
	}
}

// DefaultShutdownBound is the shutdown bound of an Executor when Config
// gives none.
const DefaultShutdownBound = 10 * time.Second

// Config configures an Executor.
type Config struct {
	// ShutdownBound is the most Close waits for running executions, whatever
	// the context it is given: library-owned, finite, monotonic. Zero or
	// less means DefaultShutdownBound.
	ShutdownBound time.Duration
	// OnReport receives a Report for each execution that panicked or ended
	// its goroutine. It is called on a Lane of its own, never on the worker
	// that failed, so a report handler that blocks (an application logger)
	// cannot keep a reservation held. Reports that do not fit are dropped
	// and counted (Executor.ReportsDropped). Nil discards reports; the
	// Account counts them anyway.
	OnReport func(Report)
	// ReportQueue is the capacity of the report Lane (default 64).
	ReportQueue int
}

// Report describes a failed execution with owned, redacted data: the type
// of the panic value, never the value itself, and a bounded stack.
type Report struct {
	Category   Category
	Resource   string
	Kind       Kind // Panicked or Exited
	PanicType  string
	Stack      string
	Generation uint64
}

// maxStack bounds the stack of a Report.
const maxStack = 4096

// Executor is one generation of execution on an Account. Its workers are
// created lazily, one per reservation in use at most.
type Executor struct {
	acct  *Account
	gen   uint64
	bound time.Duration

	mu       sync.Mutex
	closed   bool
	jobs     [numCategories]chan *job
	idle     [numCategories]int
	live     [numCategories]int
	running  map[*job]struct{}
	done     chan struct{} // closed when closed and nothing runs
	expired  chan struct{} // closed when the shutdown bound has passed since Close started
	timer    *time.Timer
	reports  *Lane[Report]
	onReport func(Report)
	repCap   int
	// lateReports counts reports of executions that failed after Close
	// when no report Lane had been started.
	lateReports uint64
}

type job struct {
	c         Category
	resource  string
	session   string
	f         func(context.Context) error
	ctx       context.Context
	cancel    context.CancelFunc
	waited    bool // a caller of Do waits for it
	always    bool // f runs even when its context ended before it started (a Stage's drain, which drops its queue)
	abandoned bool // its caller stopped waiting (under Executor.mu)
	done      chan struct{}
	out       Outcome
}

// New returns an Executor on acct: the next generation of its owner. It
// starts no goroutine until it runs something, and arms no timer before
// Close.
func New(acct *Account, cfg Config) *Executor {
	bound := cfg.ShutdownBound
	if bound <= 0 {
		bound = DefaultShutdownBound
	}
	repCap := cfg.ReportQueue
	if repCap <= 0 {
		repCap = 64
	}
	return &Executor{
		acct:     acct,
		gen:      acct.generation(),
		bound:    bound,
		running:  map[*job]struct{}{},
		done:     make(chan struct{}),
		expired:  make(chan struct{}),
		onReport: cfg.OnReport,
		repCap:   repCap,
	}
}

// Generation is the generation number of the Executor on its Account.
func (e *Executor) Generation() uint64 { return e.gen }

// Account returns the Account of the Executor.
func (e *Executor) Account() *Account { return e.acct }

// Do runs f with a reservation of category c, for resource and session (an
// empty session is not limited per session), and waits until f returns, the
// execution limit of the category passes, ctx ends or the Executor closes.
// It never waits for capacity: without a free reservation it returns
// Rejected at once. f receives a context that ends at the earliest of
// these; cancellation is cooperative. When Do stops waiting before f
// returns, f keeps its reservation until it terminates, and its result is
// discarded.
func (e *Executor) Do(ctx context.Context, c Category, resource, session string, f func(context.Context) error) Outcome {
	j, o := e.admit(ctx, c, resource, session, f, true, nil)
	if j == nil {
		return o
	}
	select {
	case <-j.done:
	case <-j.ctx.Done():
	}
	e.mu.Lock()
	if j.abandoned {
		// Close released this caller when it started.
		e.mu.Unlock()
		return Outcome{Kind: Cancelled, Err: ErrClosed}
	}
	if _, running := e.running[j]; !running {
		// finish has taken it out, and closes done without running
		// application code.
		e.mu.Unlock()
		<-j.done
		return j.out
	}
	defer e.mu.Unlock()
	// Marked and counted under the lock that finish reads it under, so a
	// release always sees an abandonment counted before it.
	j.abandoned = true
	switch {
	case ctx.Err() != nil:
		o = Outcome{Kind: Cancelled, Err: ctx.Err()}
	default:
		o = Outcome{Kind: TimedOut, Err: ErrTimedOut}
	}
	e.acct.abandon(c, o.Kind == TimedOut)
	return o
}

// Go runs f like Do, but nobody waits for it: it returns nil when f was
// admitted, and ErrRejected or ErrClosed when not. The execution limit of
// the category does not apply; f runs until it returns or ctx ends (or the
// Executor closes).
func (e *Executor) Go(ctx context.Context, c Category, resource, session string, f func(context.Context) error) error {
	_, o := e.admit(ctx, c, resource, session, f, false, nil)
	return o.Err
}

// admit reserves and dispatches an execution, or returns why not. On a
// refusal for lack of a reservation, park is registered with the Account.
func (e *Executor) admit(ctx context.Context, c Category, resource, session string, f func(context.Context) error, wait bool, park kicker) (*job, Outcome) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return nil, Outcome{Kind: Closed, Err: ErrClosed}
	}
	if !e.acct.reserve(c, resource, session, park) {
		return nil, Outcome{Kind: Rejected, Err: ErrRejected}
	}
	j := &job{c: c, resource: resource, session: session, f: f, waited: wait, always: park != nil, done: make(chan struct{})}
	if limit := e.acct.budgets[c].Limit; wait && limit > 0 {
		j.ctx, j.cancel = context.WithTimeout(ctx, limit)
	} else {
		j.ctx, j.cancel = context.WithCancel(ctx)
	}
	e.running[j] = struct{}{}
	if e.jobs[c] == nil {
		// One slot per reservation of the category: a send never blocks.
		e.jobs[c] = make(chan *job, e.acct.budgets[c].Workers)
	}
	// A worker is started only when every worker of the category is
	// assigned an execution that holds a reservation, so the workers never
	// outnumber the reservations of the category.
	if e.idle[c] > 0 {
		e.idle[c]--
	} else {
		e.live[c]++
		go e.worker(c)
	}
	e.jobs[c] <- j
	return j, Outcome{}
}

// workerIdle is how long a worker waits for an execution before it ends, so
// that an Executor that is not used holds no goroutine.
var workerIdle = 2 * time.Second

// worker runs the executions of category c until the Executor closes, or
// until it waited workerIdle for one. A callback that ends the goroutine
// (runtime.Goexit) ends the worker; it is replaced once, so the number of
// workers never grows. finish counts the worker idle again when its
// execution ends, in either case.
func (e *Executor) worker(c Category) {
	normal := false
	defer func() {
		if !normal {
			go e.worker(c)
		}
	}()
	idle := time.NewTimer(workerIdle)
	defer idle.Stop()
	for {
		select {
		case j, ok := <-e.jobs[c]:
			if !ok {
				e.mu.Lock()
				e.live[c]--
				e.idle[c]--
				e.mu.Unlock()
				normal = true
				return
			}
			e.run(j)
		case <-idle.C:
			e.mu.Lock()
			// An execution admitted meanwhile is in the channel, for this
			// worker or another idle one: it is taken first.
			if e.idle[c] > 0 && len(e.jobs[c]) == 0 {
				e.live[c]--
				e.idle[c]--
				e.mu.Unlock()
				normal = true
				return
			}
			e.mu.Unlock()
		}
		idle.Reset(workerIdle)
	}
}

// run executes j on the calling worker and ends it with its outcome.
func (e *Executor) run(j *job) {
	returned, skipped := false, false
	var err error
	defer func() {
		o := Outcome{Kind: Done, Err: err}
		if skipped {
			o.Kind = Cancelled
		}
		var rep *Report
		switch r := recover(); {
		case r != nil:
			o = Outcome{Kind: Panicked, Err: ErrPanicked}
			rep = e.report(j, Panicked, fmt.Sprintf("%T", r))
		case !returned:
			o = Outcome{Kind: Exited, Err: ErrExited}
			rep = e.report(j, Exited, "")
		}
		e.finish(j, o)
		if rep != nil {
			e.sendReport(*rep)
		}
	}()
	if cerr := j.ctx.Err(); cerr != nil && !j.always {
		// Cancelled before it started: f never runs.
		skipped, err, returned = true, cerr, true
		return
	}
	err = j.f(j.ctx)
	returned = true
}

// report builds the owned report of a failed execution.
func (e *Executor) report(j *job, k Kind, panicType string) *Report {
	st := debug.Stack()
	if len(st) > maxStack {
		st = st[:maxStack]
	}
	return &Report{Category: j.c, Resource: j.resource, Kind: k, PanicType: panicType, Stack: string(st), Generation: e.gen}
}

// sendReport hands a report to the report Lane, never to application code
// on the calling worker.
func (e *Executor) sendReport(r Report) {
	e.mu.Lock()
	if e.onReport == nil {
		e.mu.Unlock()
		return
	}
	if e.closed && e.reports == nil {
		e.lateReports++
		e.mu.Unlock()
		return
	}
	if e.reports == nil {
		e.reports = NewLane(e.repCap, 0, e.onReport)
	}
	l := e.reports
	e.mu.Unlock()
	l.Push(r, 0)
}

// ReportsDropped is the number of reports that were not delivered because
// the report Lane was full or closed.
func (e *Executor) ReportsDropped() uint64 {
	e.mu.Lock()
	l, late := e.reports, e.lateReports
	e.mu.Unlock()
	return late + l.Dropped()
}

// finish releases the reservation of j and completes it.
func (e *Executor) finish(j *job, o Outcome) {
	e.mu.Lock()
	delete(e.running, j)
	e.idle[j.c]++ // the worker, or its successor after a Goexit, is free again
	abandoned := j.abandoned
	if e.closed && len(e.running) == 0 {
		// The last execution after Close: closed here once, as nothing is
		// admitted after Close and Close closes done itself only when
		// nothing runs.
		close(e.done)
	}
	e.mu.Unlock()
	kick := e.acct.release(j.c, j.resource, j.session, abandoned, o.Kind)
	j.out = o
	close(j.done)
	j.cancel()
	for _, k := range kick {
		k.kick()
	}
}

// Close shuts the Executor down: a bounded state transition. It stops
// admission, cancels the contexts of running executions and stops idle
// workers at once, without blocking, and then waits for the running
// executions until they end, ctx ends, or the shutdown bound has passed
// since the first Close started, whichever is first. The bound holds when
// ctx has no deadline (context.Background()), and when the caller is itself
// an execution of the Executor, directly or through other calls: it then
// waits for itself until the bound and is counted as abandoned. Executions
// still running when Close returns are abandoned: they keep their
// reservations in the Account until they terminate, and Close returns
// ErrAbandoned with their number; when the report Lane was still
// delivering, the error also wraps ErrLaneBusy (or the error of ctx). A
// later Close waits on the same shutdown and the same bound.
func (e *Executor) Close(ctx context.Context) error {
	e.mu.Lock()
	if !e.closed {
		e.closed = true
		for j := range e.running {
			j.cancel()
			if j.waited && !j.abandoned {
				// Its caller in Do stops waiting now, with ErrClosed.
				j.abandoned = true
				e.acct.abandon(j.c, false)
			}
		}
		for c := range e.jobs {
			if e.jobs[c] != nil {
				close(e.jobs[c])
			}
		}
		if len(e.running) == 0 {
			close(e.done)
		}
		e.timer = time.AfterFunc(e.bound, func() { close(e.expired) })
	}
	e.mu.Unlock()

	select {
	case <-e.done:
	case <-e.expired:
	case <-ctx.Done():
	}

	e.mu.Lock()
	n := len(e.running)
	for j := range e.running {
		if !j.abandoned {
			j.abandoned = true
			e.acct.abandon(j.c, false)
		}
	}
	reports := e.reports
	e.mu.Unlock()
	// The report Lane drains within the same bound.
	laneErr := reports.closeUntil(ctx, e.expired)
	if n == 0 && laneErr == nil {
		e.timer.Stop()
		return nil
	}
	var abandoned error
	if n > 0 {
		abandoned = fmt.Errorf("%w: %d", ErrAbandoned, n)
	}
	return errors.Join(abandoned, laneErr)
}

// Running is the number of executions of this Executor that have not
// terminated.
func (e *Executor) Running() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.running)
}

// Workers is the number of worker goroutines of category c.
func (e *Executor) Workers(c Category) int {
	if c >= numCategories {
		return 0
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.live[c]
}
