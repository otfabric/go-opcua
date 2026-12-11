// SPDX-License-Identifier: MIT

package secobs

import (
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestReservedAdmission: ordinary observations never take the reserve of the
// queue, so a fact pushed after a flood of them, with the observer blocked,
// is admitted and delivered; the losses of each are counted apart, and a
// fact that finds the queue full is counted as a fact.
func TestReservedAdmission(t *testing.T) {
	block := make(chan struct{})
	got := make(chan int, 16)
	q := NewReserved(8, func(e int) {
		if e == 0 {
			<-block
		}
		got <- e
	}, nil, "test", func(e int) bool { return e < 100 })
	require.True(t, q.Push(0)) // the observer blocks on it
	require.Eventually(t, func() bool { return len(q.ch) == 0 }, 5*time.Second, time.Millisecond)
	for i := 1; i <= 20; i++ {
		q.Push(i)
	}
	require.Equal(t, 8-reserveOf(8), len(q.ch), "ordinary ones stop at the reserve")
	require.Equal(t, uint64(20-(8-reserveOf(8))), q.DroppedOrdinary())
	require.Zero(t, q.DroppedFacts())
	for i := 0; i < reserveOf(8); i++ {
		require.True(t, q.Push(100+i), "a fact takes the reserve")
	}
	require.False(t, q.Push(200), "the queue is full")
	require.Equal(t, uint64(1), q.DroppedFacts())
	close(block)
	q.Close()
	n := 0
	for len(got) > 0 {
		<-got
		n++
	}
	require.Equal(t, 1+8, n)
	var nq *Queue[int]
	require.Zero(t, nq.DroppedOrdinary())
	require.Zero(t, nq.DroppedFacts())
}

// TestReservedFlood: concurrent floods of ordinary observations never take
// the reserve.
func TestReservedFlood(t *testing.T) {
	block := make(chan struct{})
	q := NewReserved(16, func(int) { <-block }, nil, "test", func(e int) bool { return e < 100 })
	defer func() { close(block); q.Close() }()
	q.Push(0)
	require.Eventually(t, func() bool { return len(q.ch) == 0 }, 5*time.Second, time.Millisecond)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				q.Push(1)
			}
		}()
	}
	wg.Wait()
	require.Equal(t, 16-reserveOf(16), len(q.ch))
	for i := 0; i < reserveOf(16); i++ {
		require.True(t, q.Push(100))
	}
}

// TestReservedDeliveryAndClose: after a flood of ordinary observations the
// facts are delivered, in order and whole; Close delivers what is queued,
// and what is pushed after it is dropped and counted in its own class.
func TestReservedDeliveryAndClose(t *testing.T) {
	block := make(chan struct{})
	var mu sync.Mutex
	var got []int
	q := NewReserved(8, func(e int) {
		if e == 0 {
			<-block
		}
		mu.Lock()
		got = append(got, e)
		mu.Unlock()
	}, nil, "test", func(e int) bool { return e < 100 })
	q.Push(0)
	require.Eventually(t, func() bool { return len(q.ch) == 0 }, 5*time.Second, time.Millisecond)
	for i := 1; i <= 50; i++ {
		q.Push(i)
	}
	require.True(t, q.Push(101))
	require.True(t, q.Push(102))
	close(block)
	q.Close()
	mu.Lock()
	require.Equal(t, []int{0, 1, 2, 3, 4, 5, 6, 101, 102}, got)
	mu.Unlock()
	ord, facts := q.DroppedOrdinary(), q.DroppedFacts()
	require.False(t, q.Push(7))
	require.False(t, q.Push(103))
	require.Equal(t, ord+1, q.DroppedOrdinary())
	require.Equal(t, facts+1, q.DroppedFacts())
}
