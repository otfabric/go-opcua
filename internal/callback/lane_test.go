// SPDX-License-Identifier: MIT

package callback

import (
	"context"
	"errors"
	"runtime"
	"testing"
	"testing/synctest"
	"time"
)

// TestLaneDeliversInOrder: values are delivered in order on one goroutine,
// and Close of a drained Lane returns at once.
func TestLaneDeliversInOrder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var got []int
		l := NewLane(0, 0, func(v int) { got = append(got, v) })
		for i := range DefaultLaneItems {
			if !l.Push(i, 1) {
				t.Fatalf("push %d refused", i)
			}
		}
		synctest.Wait()
		if err := l.Close(context.Background()); err != nil {
			t.Fatal(err)
		}
		for i, v := range got {
			if v != i {
				t.Fatalf("delivered %v", got)
			}
		}
		if st := l.Stats(); st.Delivered != DefaultLaneItems || st.Queued != 0 || st.Bytes != 0 || st.Dropped != 0 {
			t.Fatalf("stats %+v", st)
		}
		if l.Push(1, 0) || l.Dropped() != 1 {
			t.Fatal("a push after Close was queued")
		}
	})
}

// TestLaneBounds: §5.2 rule 12. A full Lane, in items or in bytes, drops and
// counts; Push never blocks, also while the observer blocks.
func TestLaneBounds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		gate := make(chan struct{})
		l := NewLane(2, 10, func(int) { <-gate })
		if !l.Push(0, 1) {
			t.Fatal("first push refused")
		}
		synctest.Wait() // the observer holds value 0
		start := time.Now()
		if !l.Push(1, 6) || l.Push(2, 5) || !l.Push(3, 4) || l.Push(4, 0) {
			t.Fatalf("bounds not applied: %+v", l.Stats())
		}
		if time.Since(start) != 0 {
			t.Fatal("Push waited")
		}
		if st := l.Stats(); st.Queued != 2 || st.Bytes != 10 || st.Dropped != 2 {
			t.Fatalf("stats %+v", st)
		}
		if l.Offer(5, 0) || l.Stats().Dropped != 2 {
			t.Fatalf("an Offer that does not fit is not counted: %+v", l.Stats())
		}
		close(gate)
		if err := l.Close(context.Background()); err != nil {
			t.Fatal(err)
		}
		if st := l.Stats(); st.Delivered != 3 {
			t.Fatalf("stats %+v", st)
		}
	})
}

// TestLaneObserverFailures: a panic is recovered and counted, a Goexit is
// counted and another goroutine delivers the rest; the Lane reports neither
// through the observer.
func TestLaneObserverFailures(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var got []int
		l := NewLane(8, 0, func(v int) {
			switch v {
			case 1:
				panic("observer")
			case 2:
				runtime.Goexit()
			}
			got = append(got, v)
		})
		for i := range 4 {
			l.Push(i, 0)
		}
		synctest.Wait()
		if err := l.Close(context.Background()); err != nil {
			t.Fatal(err)
		}
		if st := l.Stats(); st.Panics != 1 || st.Exits != 1 || st.Delivered != 2 || len(got) != 2 || got[0] != 0 || got[1] != 3 {
			t.Fatalf("stats %+v, delivered %v", st, got)
		}
	})
}

// TestLaneCloseBounded: §5.2 rule 9. Close of a Lane whose observer blocks
// returns at the earlier of the context and DefaultShutdownBound, also with
// context.Background() and when the observer itself calls Close.
func TestLaneCloseBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		gate := make(chan struct{})
		l := NewLane(4, 0, func(int) { <-gate })
		l.Push(0, 0)
		synctest.Wait()
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		start := time.Now()
		if err := l.Close(ctx); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != time.Second {
			t.Fatalf("Close with a deadline: %v after %v", err, time.Since(start))
		}
		if err := l.Close(context.Background()); !errors.Is(err, ErrLaneBusy) || time.Since(start) != time.Second+DefaultShutdownBound {
			t.Fatalf("Close: %v after %v", err, time.Since(start))
		}
		close(gate)
		synctest.Wait()
		if err := l.Close(context.Background()); err != nil {
			t.Fatalf("Close after the observer returned: %v", err)
		}

		// The observer calls Close.
		var closeErr error
		var self *Lane[int]
		finished := make(chan struct{})
		self = NewLane(4, 0, func(int) {
			defer close(finished)
			closeErr = self.Close(context.Background())
		})
		start = time.Now()
		self.Push(0, 0)
		<-finished
		if !errors.Is(closeErr, ErrLaneBusy) || time.Since(start) != DefaultShutdownBound {
			t.Fatalf("Close from the observer: %v after %v", closeErr, time.Since(start))
		}
		synctest.Wait()
	})
}

// TestLaneNil: a nil Lane is a valid, inert Lane.
func TestLaneNil(t *testing.T) {
	var l *Lane[int]
	if l.Push(1, 1) || l.Dropped() != 0 || (l.Stats() != LaneStats{}) || l.Close(context.Background()) != nil {
		t.Fatal("nil Lane not inert")
	}
}
