// SPDX-License-Identifier: MIT

package callback

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// The tests run in synctest bubbles: time is virtual, so the bounds they
// assert are exact, and synctest.Wait replaces every sleep. The release
// tests of the design (§14.1) and the mandatory adversarial tests of the
// review (§14.2) that this package owns are named in each test's comment.

func one(c Category, b Budget) *Account { return NewAccount(map[Category]Budget{c: b}) }

// libraryGoroutines counts the live goroutines running code of this
// package (workers, lanes, timers), the test goroutines excluded. Unlike
// runtime.NumGoroutine it does not count a goroutine that is exiting.
func libraryGoroutines() int {
	buf := make([]byte, 1<<20)
	buf = buf[:runtime.Stack(buf, true)]
	n := 0
	for g := range strings.SplitSeq(string(buf), "\n\n") {
		// A test goroutine runs under testing.tRunner; the inliner may give
		// test helpers that the workers run names under the test.
		if strings.Contains(g, "internal/callback.(*") && !strings.Contains(g, "testing.tRunner") {
			n++
		}
	}
	return n
}

// blocker returns a callback that ignores cancellation until gate closes.
func blocker(gate <-chan struct{}) func(context.Context) error {
	return func(context.Context) error { <-gate; return nil }
}

// TestNothingStartedUntilUsed: C11, §14.2 "No extensions configured", §5.4.
// An Executor that runs nothing starts no goroutine; Close of an unused
// Executor returns at once.
func TestNothingStartedUntilUsed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := New(NewAccount(DefaultBudgets()), Config{})
		synctest.Wait()
		if n := libraryGoroutines(); n != 0 {
			t.Fatalf("%d goroutines started", n)
		}
		for c := Category(0); c <= numCategories; c++ {
			if e.Workers(c) != 0 {
				t.Fatalf("workers of %v started", c)
			}
		}
		start := time.Now()
		if err := e.Close(context.Background()); err != nil {
			t.Fatal(err)
		}
		if time.Since(start) != 0 {
			t.Fatal("Close of an unused Executor waited")
		}
		synctest.Wait()
		if n := libraryGoroutines(); n != 0 {
			t.Fatalf("%d goroutines after Close", n)
		}
	})
}

// TestDoDoneReusesWorker: a returned execution is Done with its error, its
// reservation is released, and the next one runs on the same worker.
func TestDoDoneReusesWorker(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		acct := one(Data, Budget{Workers: 4})
		e := New(acct, Config{})
		if e.Generation() != 1 || e.Account() != acct {
			t.Fatal("generation or account")
		}
		errApp := errors.New("application error")
		for i := range 3 {
			o := e.Do(context.Background(), Data, "r", "s", func(context.Context) error {
				if i == 1 {
					return errApp
				}
				return nil
			})
			if o.Kind != Done || (i == 1) != errors.Is(o.Err, errApp) {
				t.Fatalf("call %d: %+v", i, o)
			}
		}
		if w := e.Workers(Data); w != 1 {
			t.Fatalf("workers %d, want 1", w)
		}
		if st := acct.Stats(Data); st.Completed != 3 || st.Reserved != 0 || st.Admitted != 3 {
			t.Fatalf("stats %+v", st)
		}
		if err := e.Close(context.Background()); err != nil {
			t.Fatal(err)
		}
	})
}

// TestAdmissionNeverWaits: C4, §14.2 "Every worker blocked". With every
// reservation held by a callback that never returns, new dependent work is
// refused at once (no virtual time passes) and unrelated work continues;
// one saturated resource does not take the category.
func TestAdmissionNeverWaits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		acct := NewAccount(map[Category]Budget{
			Data:          {Workers: 3, PerResource: 2},
			Authorization: {Workers: 1},
		})
		e := New(acct, Config{ShutdownBound: time.Second})
		gate := make(chan struct{})
		for range 2 {
			if err := e.Go(context.Background(), Data, "historian", "", blocker(gate)); err != nil {
				t.Fatal(err)
			}
		}
		start := time.Now()
		if o := e.Do(context.Background(), Data, "historian", "", blocker(gate)); o.Kind != Rejected || !errors.Is(o.Err, ErrRejected) {
			t.Fatalf("saturated resource: %+v", o)
		}
		if err := e.Go(context.Background(), Data, "historian", "", blocker(gate)); !errors.Is(err, ErrRejected) {
			t.Fatalf("Go on a saturated resource: %v", err)
		}
		if time.Since(start) != 0 {
			t.Fatal("admission waited")
		}
		// Another resource of the category still runs.
		if o := e.Do(context.Background(), Data, "valuefunc", "", func(context.Context) error { return nil }); o.Kind != Done {
			t.Fatalf("other resource: %+v", o)
		}
		if err := e.Go(context.Background(), Data, "valuefunc", "", blocker(gate)); err != nil {
			t.Fatal(err)
		}
		if o := e.Do(context.Background(), Data, "method", "", blocker(gate)); o.Kind != Rejected {
			t.Fatalf("saturated category: %+v", o)
		}
		// Another category is unaffected.
		if o := e.Do(context.Background(), Authorization, "ac", "", func(context.Context) error { return nil }); o.Kind != Done {
			t.Fatalf("other category: %+v", o)
		}
		if w := e.Workers(Data); w != 3 {
			t.Fatalf("workers %d, want 3", w)
		}
		close(gate)
		synctest.Wait()
		if st := acct.Stats(Data); st.Reserved != 0 || st.Rejected != 3 {
			t.Fatalf("stats %+v", st)
		}
		if err := e.Close(context.Background()); err != nil {
			t.Fatal(err)
		}
	})
}

// TestTimeoutKeepsReservation: §5.2 rules 1 and 7. Do returns at the
// execution limit; the callback that ignores cancellation keeps its
// reservation, and no replacement worker is started.
func TestTimeoutKeepsReservation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		acct := one(Data, Budget{Workers: 1, Limit: time.Second})
		e := New(acct, Config{})
		gate := make(chan struct{})
		start := time.Now()
		o := e.Do(context.Background(), Data, "r", "", blocker(gate))
		if o.Kind != TimedOut || !errors.Is(o.Err, ErrTimedOut) || !o.Uncertain() {
			t.Fatalf("outcome %+v", o)
		}
		if d := time.Since(start); d != time.Second {
			t.Fatalf("returned after %v, want the 1s limit", d)
		}
		if st := acct.Stats(Data); st.Reserved != 1 || st.Abandoned != 1 || st.TimedOut != 1 {
			t.Fatalf("stats %+v", st)
		}
		if o := e.Do(context.Background(), Data, "r", "", blocker(gate)); o.Kind != Rejected {
			t.Fatalf("second call while the first runs: %+v", o)
		}
		if w := e.Workers(Data); w != 1 {
			t.Fatalf("workers %d, want 1", w)
		}
		close(gate)
		synctest.Wait()
		if st := acct.Stats(Data); st.Reserved != 0 || st.Abandoned != 0 || st.Completed != 1 {
			t.Fatalf("stats after termination %+v", st)
		}
		if o := e.Do(context.Background(), Data, "r", "", func(context.Context) error { return nil }); o.Kind != Done {
			t.Fatalf("after termination: %+v", o)
		}
		if err := e.Close(context.Background()); err != nil {
			t.Fatal(err)
		}
	})
}

// TestRepeatedTimeoutsBounded: C5. Under sustained calls of callbacks that
// never return, the goroutines stay at the budget and nothing queues.
func TestRepeatedTimeoutsBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const workers = 4
		acct := one(Data, Budget{Workers: workers, Limit: time.Second})
		e := New(acct, Config{ShutdownBound: time.Second})
		gate := make(chan struct{})
		kinds := map[Kind]int{}
		for range 100 {
			kinds[e.Do(context.Background(), Data, "r", "", blocker(gate)).Kind]++
		}
		if kinds[TimedOut] != workers || kinds[Rejected] != 100-workers {
			t.Fatalf("outcomes %v", kinds)
		}
		synctest.Wait()
		if n := libraryGoroutines(); n != workers {
			t.Fatalf("%d goroutines for a budget of %d", n, workers)
		}
		if st := acct.Stats(Data); st.Abandoned != workers || st.Reserved != workers {
			t.Fatalf("stats %+v", st)
		}
		close(gate)
		synctest.Wait()
		if st := acct.Stats(Data); st.Abandoned != 0 || st.Reserved != 0 {
			t.Fatalf("stats after termination %+v", st)
		}
		if err := e.Close(context.Background()); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if n := libraryGoroutines(); n != 0 {
			t.Fatalf("%d goroutines after Close", n)
		}
	})
}

// TestDoCancelled: the caller's context ends first; the outcome is
// Cancelled with its error, and a context that ended before the execution
// started never runs the callback.
func TestDoCancelled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		acct := one(Data, Budget{Workers: 2})
		e := New(acct, Config{})
		start := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		gate := make(chan struct{})
		o := e.Do(ctx, Data, "r", "", blocker(gate))
		if o.Kind != Cancelled || !errors.Is(o.Err, context.DeadlineExceeded) || time.Since(start) != time.Second {
			t.Fatalf("outcome %+v", o)
		}
		close(gate)
		synctest.Wait()
		if st := acct.Stats(Data); st.Cancelled != 1 || st.Reserved != 0 || st.Abandoned != 0 {
			t.Fatalf("stats %+v", st)
		}
		done, stop := context.WithCancel(context.Background())
		stop()
		ran := false
		o = e.Do(done, Data, "r", "", func(context.Context) error { ran = true; return nil })
		if o.Kind != Cancelled || !errors.Is(o.Err, context.Canceled) {
			t.Fatalf("cancelled before start: %+v", o)
		}
		synctest.Wait()
		if ran {
			t.Fatal("a callback ran with a context that had ended")
		}
		if err := e.Close(context.Background()); err != nil {
			t.Fatal(err)
		}
	})
}

// TestSkippedGo: an asynchronous execution whose context ended before it
// started is counted as skipped, never run.
func TestSkippedGo(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		acct := one(Data, Budget{Workers: 1})
		e := New(acct, Config{})
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		ran := false
		if err := e.Go(ctx, Data, "r", "", func(context.Context) error { ran = true; return nil }); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if st := acct.Stats(Data); ran || st.Skipped != 1 || st.Completed != 0 || st.Reserved != 0 {
			t.Fatalf("ran %v, stats %+v", ran, st)
		}
		if err := e.Close(context.Background()); err != nil {
			t.Fatal(err)
		}
	})
}

func deepPanic(n int) {
	if n == 0 {
		panic("deep")
	}
	deepPanic(n - 1)
}

// TestPanicReported: §5.2 rule 8. A panic is recovered, the reservation is
// released, the worker survives, and the report (type only, bounded stack)
// goes to the report Lane.
func TestPanicReported(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		acct := one(Data, Budget{Workers: 1})
		reports := make(chan Report, 4)
		e := New(acct, Config{OnReport: func(r Report) { reports <- r }})
		o := e.Do(context.Background(), Data, "historian", "", func(context.Context) error { panic(errors.New("secret value")) })
		if o.Kind != Panicked || !errors.Is(o.Err, ErrPanicked) {
			t.Fatalf("outcome %+v", o)
		}
		r := <-reports
		if r.Category != Data || r.Resource != "historian" || r.Kind != Panicked || r.PanicType != "*errors.errorString" || r.Generation != 1 {
			t.Fatalf("report %+v", r)
		}
		if strings.Contains(r.Stack, "secret value") || r.Stack == "" {
			t.Fatal("report carries the panic value, or no stack")
		}
		o = e.Do(context.Background(), Data, "historian", "", func(context.Context) error { deepPanic(200); return nil })
		if o.Kind != Panicked {
			t.Fatalf("outcome %+v", o)
		}
		if r := <-reports; len(r.Stack) != maxStack {
			t.Fatalf("stack of %d bytes, want it truncated to %d", len(r.Stack), maxStack)
		}
		if o := e.Do(context.Background(), Data, "historian", "", func(context.Context) error { return nil }); o.Kind != Done {
			t.Fatalf("after a panic: %+v", o)
		}
		if st := acct.Stats(Data); st.Panicked != 2 || st.Completed != 1 || st.Reserved != 0 || e.Workers(Data) != 1 {
			t.Fatalf("stats %+v, workers %d", st, e.Workers(Data))
		}
		if err := e.Close(context.Background()); err != nil {
			t.Fatal(err)
		}
	})
}

// TestGoexitReplacedOnce: §5.2 rule 2. runtime.Goexit ends the worker; it
// is replaced once, the reservation is released and the report sent.
func TestGoexitReplacedOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		acct := one(Data, Budget{Workers: 1})
		reports := make(chan Report, 1)
		e := New(acct, Config{OnReport: func(r Report) { reports <- r }})
		o := e.Do(context.Background(), Data, "r", "", func(context.Context) error { runtime.Goexit(); return nil })
		if o.Kind != Exited || !errors.Is(o.Err, ErrExited) {
			t.Fatalf("outcome %+v", o)
		}
		if r := <-reports; r.Kind != Exited || r.PanicType != "" {
			t.Fatalf("report %+v", r)
		}
		synctest.Wait()
		if w := e.Workers(Data); w != 1 {
			t.Fatalf("workers %d after Goexit, want 1", w)
		}
		if o := e.Do(context.Background(), Data, "r", "", func(context.Context) error { return nil }); o.Kind != Done {
			t.Fatalf("after Goexit: %+v", o)
		}
		if st := acct.Stats(Data); st.Exited != 1 || st.Reserved != 0 {
			t.Fatalf("stats %+v", st)
		}
		if err := e.Close(context.Background()); err != nil {
			t.Fatal(err)
		}
	})
}

// TestReportObserverBlocks: §5.2 rule 8. A report handler that blocks (an
// application logger) never keeps a reservation held; reports that do not
// fit are dropped and counted; Close waits for the handler at most the
// shutdown bound.
func TestReportObserverBlocks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		acct := one(Data, Budget{Workers: 1})
		gate := make(chan struct{})
		e := New(acct, Config{ShutdownBound: 2 * time.Second, ReportQueue: 1, OnReport: func(Report) { <-gate }})
		for range 3 {
			if o := e.Do(context.Background(), Data, "r", "", func(context.Context) error { panic("x") }); o.Kind != Panicked {
				t.Fatalf("outcome %+v", o)
			}
			synctest.Wait()
			if st := acct.Stats(Data); st.Reserved != 0 {
				t.Fatalf("reservation held by the report handler: %+v", st)
			}
		}
		// One report in the handler, one queued, one dropped.
		if d := e.ReportsDropped(); d != 1 {
			t.Fatalf("dropped %d, want 1", d)
		}
		start := time.Now()
		err := e.Close(context.Background())
		if !errors.Is(err, ErrLaneBusy) || errors.Is(err, ErrAbandoned) {
			t.Fatalf("Close: %v", err)
		}
		if d := time.Since(start); d != 2*time.Second {
			t.Fatalf("Close waited %v, want the 2s bound", d)
		}
		close(gate)
	})
}

// TestLateReports: a report of an execution that fails after Close is
// counted as dropped, with or without a report Lane.
func TestLateReports(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, early := range []bool{false, true} {
			acct := one(Data, Budget{Workers: 2})
			e := New(acct, Config{ShutdownBound: time.Second, OnReport: func(Report) {}})
			if early {
				e.Do(context.Background(), Data, "r", "", func(context.Context) error { panic("x") })
				synctest.Wait()
			}
			gate := make(chan struct{})
			if err := e.Go(context.Background(), Data, "r", "", func(context.Context) error { <-gate; panic("late") }); err != nil {
				t.Fatal(err)
			}
			synctest.Wait() // started: Close cannot skip it
			if err := e.Close(context.Background()); !errors.Is(err, ErrAbandoned) || !strings.HasSuffix(err.Error(), ": 1") {
				t.Fatalf("Close: %v", err)
			}
			close(gate)
			synctest.Wait()
			if d := e.ReportsDropped(); d != 1 {
				t.Fatalf("early %v: dropped %d, want 1", early, d)
			}
			if st := acct.Stats(Data); st.Panicked != map[bool]uint64{false: 1, true: 2}[early] || st.Reserved != 0 || st.Abandoned != 0 {
				t.Fatalf("stats %+v", st)
			}
		}
	})
}

// TestCloseCancelsRunning: initiation cancels the running executions; one
// that honours cancellation ends, and Close returns without waiting for
// the bound. Admission stops.
func TestCloseCancelsRunning(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		acct := one(Data, Budget{Workers: 2})
		e := New(acct, Config{})
		if err := e.Go(context.Background(), Data, "r", "", func(ctx context.Context) error { <-ctx.Done(); return nil }); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if e.Running() != 1 {
			t.Fatalf("running %d", e.Running())
		}
		start := time.Now()
		if err := e.Close(context.Background()); err != nil {
			t.Fatal(err)
		}
		if time.Since(start) != 0 || e.Running() != 0 {
			t.Fatal("Close waited, or left an execution running")
		}
		if o := e.Do(context.Background(), Data, "r", "", nil); o.Kind != Closed || !errors.Is(o.Err, ErrClosed) {
			t.Fatalf("Do after Close: %+v", o)
		}
		if err := e.Go(context.Background(), Data, "r", "", nil); !errors.Is(err, ErrClosed) {
			t.Fatalf("Go after Close: %v", err)
		}
		synctest.Wait()
		if w := e.Workers(Data); w != 0 {
			t.Fatalf("workers after Close %d", w)
		}
	})
}

// TestCloseFromCallback: C8, §14.2 "Callback calls Close, directly or
// through another call". The callback that calls Close waits for itself at
// most the library-owned bound, also with context.Background(), and is
// counted as abandoned; its caller in Do is released at once. The indirect
// case calls Close from a goroutine the callback starts and waits for: no
// goroutine identity could recognise it, and the bound covers it all the
// same.
func TestCloseFromCallback(t *testing.T) {
	for _, indirect := range []bool{false, true} {
		name := map[bool]string{false: "direct", true: "indirect"}[indirect]
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				acct := one(Data, Budget{Workers: 1})
				e := New(acct, Config{ShutdownBound: 3 * time.Second})
				var closeErr error
				var elapsed time.Duration
				finished := make(chan struct{})
				start := time.Now()
				o := e.Do(context.Background(), Data, "r", "", func(context.Context) error {
					defer close(finished)
					if indirect {
						done := make(chan struct{})
						go func() { defer close(done); closeErr = e.Close(context.Background()) }()
						<-done
					} else {
						closeErr = e.Close(context.Background())
					}
					elapsed = time.Since(start)
					return nil
				})
				if o.Kind != Cancelled || !errors.Is(o.Err, ErrClosed) || time.Since(start) != 0 {
					t.Fatalf("Do: %+v after %v", o, time.Since(start))
				}
				<-finished
				if elapsed != 3*time.Second {
					t.Fatalf("Close from the callback waited %v, want the 3s bound", elapsed)
				}
				if !errors.Is(closeErr, ErrAbandoned) || !strings.HasSuffix(closeErr.Error(), ": 1") {
					t.Fatalf("Close: %v", closeErr)
				}
				synctest.Wait()
				if st := acct.Stats(Data); st.Reserved != 0 || st.Abandoned != 0 || st.Cancelled != 1 || st.Completed != 1 {
					t.Fatalf("stats %+v", st)
				}
			})
		})
	}
}

// TestCloseBounds: a second Close waits on the same bound, not a new one; a
// context deadline earlier than the bound ends the wait first; executions
// abandoned at the bound keep their reservations until they terminate.
func TestCloseBounds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		acct := one(Data, Budget{Workers: 3, Limit: time.Second})
		e := New(acct, Config{ShutdownBound: 5 * time.Second})
		gate := make(chan struct{})
		if err := e.Go(context.Background(), Data, "r", "", blocker(gate)); err != nil {
			t.Fatal(err)
		}
		// A Do that timed out before Close is abandoned already.
		if o := e.Do(context.Background(), Data, "r", "", blocker(gate)); o.Kind != TimedOut {
			t.Fatalf("Do: %+v", o)
		}
		start := time.Now()
		first := make(chan error)
		go func() { first <- e.Close(context.Background()) }()
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := e.Close(ctx); !errors.Is(err, ErrAbandoned) || time.Since(start) != time.Second {
			t.Fatalf("Close with a 1s deadline: %v after %v", err, time.Since(start))
		}
		time.Sleep(time.Second)
		if err := e.Close(context.Background()); !errors.Is(err, ErrAbandoned) || time.Since(start) != 5*time.Second {
			t.Fatalf("second Close: %v after %v", err, time.Since(start))
		}
		if err := <-first; !errors.Is(err, ErrAbandoned) || !strings.HasSuffix(err.Error(), ": 2") {
			t.Fatalf("first Close: %v", err)
		}
		if st := acct.Stats(Data); st.Reserved != 2 || st.Abandoned != 2 {
			t.Fatalf("stats %+v", st)
		}
		close(gate)
		synctest.Wait()
		if st := acct.Stats(Data); st.Reserved != 0 || st.Abandoned != 0 {
			t.Fatalf("stats after termination %+v", st)
		}
		if err := e.Close(context.Background()); err != nil {
			t.Fatalf("Close after termination: %v", err)
		}
	})
}

// TestAccountingAcrossGenerations: §5.2 rule 10, §14.2 "Repeated reconnects
// with abandoned callbacks". Executors recreated on one Account start with
// the reservations of the callbacks still running; nothing resets; the
// goroutines stay at the budget.
func TestAccountingAcrossGenerations(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const workers = 3
		acct := one(Data, Budget{Workers: workers})
		gate := make(chan struct{})
		admitted := 0
		for g := uint64(1); g <= 10; g++ {
			e := New(acct, Config{ShutdownBound: time.Second})
			if e.Generation() != g {
				t.Fatalf("generation %d, want %d", e.Generation(), g)
			}
			if err := e.Go(context.Background(), Data, "r", "", blocker(gate)); err == nil {
				admitted++
			} else if !errors.Is(err, ErrRejected) {
				t.Fatal(err)
			}
			synctest.Wait() // started: Close cannot skip it
			_ = e.Close(context.Background())
		}
		if admitted != workers {
			t.Fatalf("admitted %d over ten generations, want %d", admitted, workers)
		}
		synctest.Wait()
		if n := libraryGoroutines(); n != workers {
			t.Fatalf("%d goroutines for a budget of %d", n, workers)
		}
		if st := acct.Stats(Data); st.Reserved != workers || st.Abandoned != workers {
			t.Fatalf("stats %+v", st)
		}
		close(gate)
		synctest.Wait()
		if st := acct.Stats(Data); st.Reserved != 0 || st.Abandoned != 0 || st.Completed != workers {
			t.Fatalf("stats after termination %+v", st)
		}
		if n := libraryGoroutines(); n != 0 {
			t.Fatalf("%d goroutines left", n)
		}
	})
}

// TestReentrancy: C2, C3, §14.2 "Callback recursively invokes another
// callback" and "Context reused from another goroutine". Each nested level
// takes its own reservation through the same admission; a chain that needs
// capacity its own callers hold ends in Rejected, never in a wait; a
// context grants nothing.
func TestReentrancy(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		acct := NewAccount(map[Category]Budget{Data: {Workers: 3}, Authorization: {Workers: 1}})
		e := New(acct, Config{})

		// Same category: recursion until the budget is used up.
		depth, last := 0, Outcome{}
		var rec func(ctx context.Context) error
		rec = func(ctx context.Context) error {
			depth++
			last = e.Do(ctx, Data, "r", "", rec)
			return last.Err
		}
		if o := e.Do(context.Background(), Data, "r", "", rec); o.Kind != Done || !errors.Is(o.Err, ErrRejected) {
			t.Fatalf("outer: %+v", o)
		}
		if depth != 3 || last.Kind != Done {
			t.Fatalf("depth %d, last %+v", depth, last)
		}

		// Across categories: authorization → data → authorization.
		var inner Outcome
		o := e.Do(context.Background(), Authorization, "ac", "", func(ctx context.Context) error {
			return e.Do(ctx, Data, "r", "", func(ctx context.Context) error {
				inner = e.Do(ctx, Authorization, "ac", "", func(context.Context) error { return nil })
				return nil
			}).Err
		})
		if o.Kind != Done || o.Err != nil || inner.Kind != Rejected {
			t.Fatalf("outer %+v, inner %+v", o, inner)
		}

		// A context captured from a callback does not bypass admission.
		gate := make(chan struct{})
		captured := make(chan context.Context)
		if err := e.Go(context.Background(), Authorization, "ac", "", func(ctx context.Context) error {
			captured <- ctx
			<-gate
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if o := e.Do(<-captured, Authorization, "ac", "", func(context.Context) error { return nil }); o.Kind != Rejected {
			t.Fatalf("captured context: %+v", o)
		}
		close(gate)
		synctest.Wait()
		if err := e.Close(context.Background()); err != nil {
			t.Fatal(err)
		}
	})
}

// TestWorkerIdleEnds: a worker that waited workerIdle for an execution ends,
// so an Executor that is not used holds no goroutine; the next execution
// starts one again. An execution admitted while a worker gives up runs.
func TestWorkerIdleEnds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := New(NewAccount(DefaultBudgets()), Config{})
		defer func() { _ = e.Close(context.Background()) }()
		run := func() {
			t.Helper()
			if o := e.Do(context.Background(), Data, "r", "s", func(context.Context) error { return nil }); o.Err != nil {
				t.Fatalf("Do: %v", o.Err)
			}
		}
		run()
		if got := e.Workers(Data); got != 1 {
			t.Fatalf("workers after an execution = %d, want 1", got)
		}
		time.Sleep(workerIdle / 2)
		run()
		synctest.Wait()
		if got := e.Workers(Data); got != 1 {
			t.Fatalf("workers before the idle time = %d, want 1", got)
		}
		time.Sleep(workerIdle + time.Millisecond)
		synctest.Wait()
		if got := e.Workers(Data); got != 0 {
			t.Fatalf("workers after the idle time = %d, want 0", got)
		}
		run()
		if got := e.Workers(Data); got != 1 {
			t.Fatalf("workers after a new execution = %d, want 1", got)
		}
	})
}

// TestWorkerIdleWhileAssigned: a worker whose idle time ends while admit
// counted it assigned (an execution on its way through the channel) does
// not end.
func TestWorkerIdleWhileAssigned(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := New(NewAccount(DefaultBudgets()), Config{})
		defer func() { _ = e.Close(context.Background()) }()
		_ = e.Do(context.Background(), Data, "r", "s", func(context.Context) error { return nil })
		synctest.Wait()
		// The worker is idle; admit counts it assigned, as it does before it
		// sends an execution, when its timer fires.
		e.mu.Lock()
		e.idle[Data]--
		e.mu.Unlock()
		time.Sleep(workerIdle + time.Millisecond)
		synctest.Wait()
		if got := e.Workers(Data); got != 1 {
			t.Fatalf("workers = %d, want 1: none was idle to end", got)
		}
		e.mu.Lock()
		e.idle[Data]++
		e.mu.Unlock()
	})
}
