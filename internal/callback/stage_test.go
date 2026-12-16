// SPDX-License-Identifier: MIT

package callback

import (
	"context"
	"runtime"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// recorder collects the items a Stage processed.
type recorder struct {
	mu  sync.Mutex
	got []int
}

func (r *recorder) add(v int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.got = append(r.got, v)
}

func (r *recorder) items() []int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.got)
}

// TestStageIndependentProgress: §5.2 rule 13, the WS3a condition "native
// event dispatch never waits sequentially on authorization callbacks". A
// shared loop hands each consumer's work to that consumer's Stage and
// continues at once; a consumer whose authorization callback blocks stalls
// only its own Stage; every Stage processes in order.
func TestStageIndependentProgress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		acct := one(Authorization, Budget{Workers: 4})
		e := New(acct, Config{})
		gate := make(chan struct{})
		var blocked, free recorder
		stuck := NewStage(e, Authorization, "ac", "session-1", 16, func(_ context.Context, v int) {
			<-gate
			blocked.add(v)
		})
		other := NewStage(e, Authorization, "ac", "session-2", 16, func(_ context.Context, v int) { free.add(v) })

		// The dispatch loop: one event, every consumer, no waiting.
		start := time.Now()
		for ev := range 10 {
			if !stuck.Append(ev) || !other.Append(ev) {
				t.Fatalf("event %d refused", ev)
			}
		}
		if time.Since(start) != 0 {
			t.Fatal("the dispatch loop waited")
		}
		synctest.Wait()
		want := []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}
		if got := free.items(); !slices.Equal(got, want) {
			t.Fatalf("free consumer processed %v", got)
		}
		if got := blocked.items(); len(got) != 0 {
			t.Fatalf("blocked consumer processed %v", got)
		}
		if st := stuck.Stats(); st.Queued != 9 {
			t.Fatalf("blocked stage %+v", st)
		}
		if st := acct.Stats(Authorization); st.Reserved != 1 {
			t.Fatalf("a blocked stage holds %d reservations, want 1", st.Reserved)
		}
		close(gate)
		synctest.Wait()
		if got := blocked.items(); !slices.Equal(got, want) {
			t.Fatalf("blocked consumer processed %v after release", got)
		}
		if st := stuck.Stats(); st.Processed != 10 || st.Queued != 0 {
			t.Fatalf("stats %+v", st)
		}
		if err := e.Close(context.Background()); err != nil {
			t.Fatal(err)
		}
	})
}

// TestStageBound: a full Stage refuses and counts; the bound is the
// consumer's.
func TestStageBound(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := New(one(Data, Budget{Workers: 1}), Config{})
		gate := make(chan struct{})
		s := NewStage(e, Data, "r", "", 0, func(context.Context, int) { <-gate })
		if !s.Append(0) {
			t.Fatal("first item refused")
		}
		synctest.Wait() // item 0 is processing
		if !s.Append(1) || s.Append(2) {
			t.Fatalf("bound of one not applied: %+v", s.Stats())
		}
		if st := s.Stats(); st.Dropped != 1 || st.Queued != 1 {
			t.Fatalf("stats %+v", st)
		}
		close(gate)
		synctest.Wait()
		if st := s.Stats(); st.Processed != 2 {
			t.Fatalf("stats %+v", st)
		}
		if err := e.Close(context.Background()); err != nil {
			t.Fatal(err)
		}
	})
}

// TestStageParks: without a free reservation a Stage parks with the Account
// and starts at the next release in its category, without a waiting
// goroutine; a Stage parked when its Executor closes drops its items.
func TestStageParks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		acct := one(Data, Budget{Workers: 1})
		e := New(acct, Config{ShutdownBound: time.Second})
		gate := make(chan struct{})
		if err := e.Go(context.Background(), Data, "other", "", blocker(gate)); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		base := libraryGoroutines()
		if base != 1 {
			t.Fatalf("%d goroutines, want the blocked worker", base)
		}
		var r recorder
		s := NewStage(e, Data, "r", "", 4, func(_ context.Context, v int) { r.add(v) })
		s.Append(1)
		s.Append(2)
		synctest.Wait()
		if st := s.Stats(); st.Parked != 1 || st.Queued != 2 || libraryGoroutines() != base {
			t.Fatalf("stats %+v, goroutines %d (base %d)", st, libraryGoroutines(), base)
		}
		close(gate)
		synctest.Wait()
		if got := r.items(); !slices.Equal(got, []int{1, 2}) {
			t.Fatalf("processed %v", got)
		}

		// Parked when the Executor closes: the next release finds it closed.
		gate = make(chan struct{})
		if err := e.Go(context.Background(), Data, "other", "", blocker(gate)); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		s.Append(3)
		if err := e.Close(context.Background()); err == nil {
			t.Fatal("Close did not report the blocked execution")
		}
		close(gate)
		synctest.Wait()
		if st := s.Stats(); st.Dropped != 1 || st.Queued != 0 {
			t.Fatalf("stats %+v", st)
		}
		if s.Append(4); s.Stats().Dropped != 2 {
			t.Fatal("an item appended after the Executor closed was not dropped")
		}
	})
}

// TestStageItemFailures: per-item execution limit, panic and Goexit. Each is
// counted; the Stage goes on with the next item in order.
func TestStageItemFailures(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		acct := one(Data, Budget{Workers: 1, Limit: time.Second})
		e := New(acct, Config{})
		var r recorder
		last := make(chan struct{})
		s := NewStage(e, Data, "r", "", 8, func(ctx context.Context, v int) {
			switch v {
			case 1:
				<-ctx.Done() // a callback that honours its limit
			case 2:
				panic("item")
			case 3:
				runtime.Goexit()
			case 4:
				defer close(last)
			}
			r.add(v)
		})
		for i := range 5 {
			s.Append(i)
		}
		<-last // virtual time passes the limit of item 1
		synctest.Wait()
		if got := r.items(); !slices.Equal(got, []int{0, 1, 4}) {
			t.Fatalf("processed %v", got)
		}
		if st := s.Stats(); st.TimedOut != 1 || st.Panicked != 1 || st.Exited != 1 || st.Processed != 3 || st.Queued != 0 {
			t.Fatalf("stats %+v", st)
		}
		if st := acct.Stats(Data); st.Reserved != 0 || st.Exited != 1 {
			t.Fatalf("account %+v", st)
		}
		if err := e.Close(context.Background()); err != nil {
			t.Fatal(err)
		}
	})
}

// TestStageClose: Close drops what is queued, refuses new items and cancels
// the item being processed; Close of the Executor during a drain drops the
// rest of the queue; a Stage closed while parked ends without running.
func TestStageClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		acct := one(Data, Budget{Workers: 1})
		e := New(acct, Config{})
		s := NewStage(e, Data, "r", "", 4, func(ctx context.Context, _ int) { <-ctx.Done() })
		s.Append(0)
		s.Append(1)
		synctest.Wait()
		s.Close()
		s.Close()
		synctest.Wait()
		if s.Append(2) {
			t.Fatal("Append after Close")
		}
		if st := s.Stats(); st.Dropped != 2 || st.Processed != 1 || acct.Stats(Data).Reserved != 0 {
			t.Fatalf("stats %+v", st)
		}

		// Closed while parked.
		gate := make(chan struct{})
		if err := e.Go(context.Background(), Data, "other", "", blocker(gate)); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		ran := false
		p := NewStage(e, Data, "r", "", 4, func(context.Context, int) { ran = true })
		p.Append(0)
		p.Close()
		close(gate)
		synctest.Wait()
		if st := p.Stats(); ran || st.Dropped != 1 || st.Parked != 1 {
			t.Fatalf("ran %v, stats %+v", ran, st)
		}

		// The Executor closes during a drain.
		d := NewStage(e, Data, "r", "", 4, func(ctx context.Context, _ int) { <-ctx.Done() })
		d.Append(0)
		d.Append(1)
		d.Append(2)
		synctest.Wait()
		if err := e.Close(context.Background()); err != nil {
			t.Fatal(err)
		}
		if st := d.Stats(); st.Processed != 1 || st.Dropped != 2 {
			t.Fatalf("stats %+v", st)
		}
	})
}

// drop is one call of the dropped hook of a Stage.
type drop struct {
	v      int
	closed bool
}

// TestReservedStage: OBS-R03. Ordinary items (odd numbers here) are queued
// only while more than the reserve is free, so that a flood of them with a
// blocked consumer leaves the room of the others; every item not processed
// reaches the dropped hook, with whether the Stage was closed, and the
// reserved ones are counted apart.
func TestReservedStage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		acct := one(Data, Budget{Workers: 1})
		e := New(acct, Config{})
		gate := make(chan struct{})
		var mu sync.Mutex
		var drops []drop
		hook := func(v int, closed bool) {
			mu.Lock()
			defer mu.Unlock()
			drops = append(drops, drop{v, closed})
		}
		var got recorder
		ordinary := func(v int) bool { return v%2 == 1 }
		s := NewReservedStage(e, Data, "r", "", 8, ordinary, hook, func(_ context.Context, v int) {
			<-gate
			got.add(v)
		})
		// The first item is taken by the blocked consumer; of the eight places
		// ordinary items take six, while more than two are free.
		s.Append(1)
		synctest.Wait()
		for v := 3; v < 40; v += 2 {
			s.Append(v)
		}
		if st := s.Stats(); st.Queued != 6 || st.DroppedReserved != 0 {
			t.Fatalf("after the flood %+v", st)
		}
		for v := 0; v < 6; v += 2 {
			s.Append(v)
		}
		st := s.Stats()
		if st.Queued != 8 || st.DroppedReserved != 1 || st.Dropped != 13+1 {
			t.Fatalf("after the reserved items %+v", st)
		}
		close(gate)
		synctest.Wait()
		if want := []int{1, 3, 5, 7, 9, 11, 13, 0, 2}; !slices.Equal(got.items(), want) {
			t.Fatalf("processed %v, want %v", got.items(), want)
		}
		mu.Lock()
		if len(drops) != 14 || drops[13] != (drop{4, false}) {
			t.Fatalf("drops %v", drops)
		}
		drops = nil
		mu.Unlock()

		// Close: the queued items are dropped as closed.
		block := make(chan struct{})
		c := NewReservedStage(e, Data, "r", "", 4, ordinary, hook, func(context.Context, int) { <-block })
		c.Append(0)
		synctest.Wait()
		c.Append(2)
		c.Close()
		c.Append(4)
		close(block)
		synctest.Wait()
		// The Executor closes during a drain, then refuses a new drain.
		d := NewReservedStage(e, Data, "r", "", 4, ordinary, hook, func(ctx context.Context, _ int) { <-ctx.Done() })
		d.Append(6)
		d.Append(8)
		synctest.Wait()
		if err := e.Close(context.Background()); err != nil {
			t.Fatal(err)
		}
		f := NewReservedStage(e, Data, "r", "", 4, ordinary, nil, func(context.Context, int) {})
		f.Append(10)
		mu.Lock()
		defer mu.Unlock()
		if want := []drop{{2, true}, {4, true}, {8, false}}; !slices.Equal(drops, want) {
			t.Fatalf("drops %v, want %v", drops, want)
		}
		if st := f.Stats(); st.Dropped != 1 || st.DroppedReserved != 1 {
			t.Fatalf("after the Executor closed %+v", st)
		}
	})
}
