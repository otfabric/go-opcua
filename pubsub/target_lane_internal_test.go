// SPDX-License-Identifier: MIT

package pubsub

import (
	"context"
	"errors"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
)

// writeRecorder records the calls a lane makes, in order.
type writeRecorder struct {
	mu    sync.Mutex
	calls []int
}

func (w *writeRecorder) item(id, n int, f func(ctx context.Context)) writeItem {
	return writeItem{n: n, call: func(ctx context.Context) []error {
		if f != nil {
			f(ctx)
		}
		w.mu.Lock()
		w.calls = append(w.calls, id)
		w.mu.Unlock()
		return make([]error, n)
	}}
}

func (w *writeRecorder) got() []int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]int(nil), w.calls...)
}

func newWriteLane(t *testing.T, opts ...Option) (*PubSub, *writeLane) {
	t.Helper()
	p, err := New(nil, opts...)
	require.NoError(t, err)
	p.lock()
	l := p.writeLaneLocked(&dataSetReader{base: base{name: "r"}})
	p.unlock()
	return p, l
}

func targetErrorsOf(p *PubSub, l *writeLane) (uint64, error) {
	p.lock()
	defer p.unlock()
	return l.r.ctr.TargetWriteErrors, l.r.err
}

// The calls of a reader are made in order, one at a time; the writes a call
// reports failed after its deadline are ErrTargetWriteTimeout, those it
// reports done are not errors, and the next call waits for it.
func TestWriteLaneTimeout(t *testing.T) {
	t.Parallel()
	p, l := newWriteLane(t, WithTargetWriteTimeout(20*time.Millisecond))
	w := &writeRecorder{}
	release := make(chan struct{})
	slow := writeItem{n: 3, seq: 1, call: func(ctx context.Context) []error {
		<-ctx.Done()
		<-release
		w.mu.Lock()
		w.calls = append(w.calls, 1)
		w.mu.Unlock()
		return []error{errors.New("x"), nil, errors.New("y")}
	}}
	p.submit(l, slow)
	next := w.item(2, 1, nil)
	next.seq = 2
	p.submit(l, next)
	require.Eventually(t, func() bool { n, _ := targetErrorsOf(p, l); return n == 0 }, time.Second, time.Millisecond)
	require.Empty(t, w.got(), "the second waits for the first")
	close(release)
	require.Eventually(t, func() bool { return len(w.got()) == 2 }, 5*time.Second, time.Millisecond)
	require.Equal(t, []int{1, 2}, w.got())
	n, err := targetErrorsOf(p, l)
	require.Equal(t, uint64(2), n)
	require.ErrorIs(t, err, ErrTargetWriteTimeout)
	require.ErrorContains(t, err, "y")
}

// A context of the runtime that ends is not the deadline of the call.
func TestWriteLaneRuntimeDeadline(t *testing.T) {
	t.Parallel()
	p, l := newWriteLane(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	require.NoError(t, p.Start(ctx))
	cleanup.Register(t, func() { _ = p.Close() })
	p.submit(l, writeItem{n: 1, call: func(ctx context.Context) []error {
		<-ctx.Done()
		return []error{ctx.Err()}
	}})
	require.Eventually(t, func() bool { n, _ := targetErrorsOf(p, l); return n == 1 }, 5*time.Second, time.Millisecond)
	_, err := targetErrorsOf(p, l)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.NotErrorIs(t, err, ErrTargetWriteTimeout)
}

// The override values of a reader that stops are queued behind a full lane;
// calls go in the order p.mu numbered them.
func TestWriteLaneOrder(t *testing.T) {
	t.Parallel()
	p, l := newWriteLane(t)
	w := &writeRecorder{}
	entered, release := make(chan struct{}), make(chan struct{})
	p.submit(l, w.item(0, 1, func(context.Context) { close(entered); <-release }))
	<-entered
	items := make([]writeItem, maxWriteLane+1)
	for i := range items {
		items[i] = w.item(i+1, 1, nil)
		items[i].seq = uint64(i + 1)
	}
	// Submitted out of order.
	for i := len(items) - 2; i >= 0; i-- {
		p.submit(l, items[i])
	}
	over := w.item(-1, 1, nil)
	over.seq, over.override = uint64(len(items)+1), true
	p.submit(l, over)
	p.submit(l, items[len(items)-1])
	close(release)
	require.Eventually(t, func() bool { return len(w.got()) == maxWriteLane+2 }, 5*time.Second, time.Millisecond)
	got := w.got()
	for i := range maxWriteLane {
		require.Equal(t, i+1, got[i+1])
	}
	require.Equal(t, -1, got[maxWriteLane+1])
	n, err := targetErrorsOf(p, l)
	require.Equal(t, uint64(1), n)
	require.ErrorIs(t, err, ErrTargetWritesBehind)
}

// Calls beyond maxWriteLane that wait fail at once.
func TestWriteLaneBehind(t *testing.T) {
	t.Parallel()
	p, l := newWriteLane(t)
	w := &writeRecorder{}
	entered, release := make(chan struct{}), make(chan struct{})
	p.submit(l, w.item(0, 1, func(context.Context) { close(entered); <-release }))
	<-entered
	for i := range maxWriteLane + 3 {
		p.submit(l, w.item(i+1, 2, nil))
	}
	n, err := targetErrorsOf(p, l)
	require.Equal(t, uint64(6), n)
	require.ErrorIs(t, err, ErrTargetWritesBehind)
	close(release)
	require.Eventually(t, func() bool { return len(w.got()) == maxWriteLane+1 }, 5*time.Second, time.Millisecond)
}

// A TargetWriter that panics or ends its goroutine fails its writes; the
// lane goes on.
func TestWriteLaneFailures(t *testing.T) {
	t.Parallel()
	for name, f := range map[string]func(){"panic": func() { panic("bug") }, "Goexit": runtime.Goexit} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p, l := newWriteLane(t)
			w := &writeRecorder{}
			p.submit(l, writeItem{n: 3, call: func(context.Context) []error { f(); return nil }})
			p.submit(l, w.item(1, 1, nil))
			require.Eventually(t, func() bool { return len(w.got()) == 1 }, 5*time.Second, time.Millisecond)
			n, err := targetErrorsOf(p, l)
			require.Equal(t, uint64(3), n)
			require.True(t, errors.Is(err, errTargetWriterFailed))
		})
	}
}

// A TargetWriter that ends its goroutine while the runtime closes: no lane
// goroutine starts again.
func TestWriteLaneGoexitAtClose(t *testing.T) {
	t.Parallel()
	p, l := newWriteLane(t)
	require.NoError(t, p.Start(context.Background()))
	entered, release := make(chan struct{}), make(chan struct{})
	p.submit(l, writeItem{n: 1, call: func(context.Context) []error {
		close(entered)
		<-release
		runtime.Goexit()
		return nil
	}})
	<-entered
	closed := make(chan error)
	go func() { closed <- p.Close() }()
	require.Eventually(t, p.stopping, 5*time.Second, time.Millisecond)
	close(release)
	require.NoError(t, <-closed)
	n, err := targetErrorsOf(p, l)
	require.Equal(t, uint64(1), n)
	require.ErrorIs(t, err, errTargetWriterFailed)
	l.mu.Lock()
	defer l.mu.Unlock()
	require.False(t, l.running)
}

// Close fails the calls that wait; after it, a call fails at once.
func TestWriteLaneClose(t *testing.T) {
	t.Parallel()
	p, l := newWriteLane(t)
	require.NoError(t, p.Start(context.Background()))
	w := &writeRecorder{}
	entered, release := make(chan struct{}), make(chan struct{})
	p.submit(l, w.item(0, 1, func(ctx context.Context) { close(entered); <-release }))
	<-entered
	p.submit(l, w.item(1, 2, nil))
	closed := make(chan error)
	go func() { closed <- p.Close() }()
	require.Eventually(t, p.stopping, 5*time.Second, time.Millisecond)
	close(release)
	require.NoError(t, <-closed)
	require.Equal(t, []int{0}, w.got())
	n, err := targetErrorsOf(p, l)
	require.Equal(t, uint64(2), n)
	require.ErrorIs(t, err, context.Canceled)
	p.submit(l, w.item(2, 4, nil))
	n, _ = targetErrorsOf(p, l)
	require.Equal(t, uint64(6), n)
	require.Equal(t, []int{0}, w.got())
}
