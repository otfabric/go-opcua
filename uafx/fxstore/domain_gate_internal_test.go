// SPDX-License-Identifier: MIT

package fxstore

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
)

// heldStore holds its next Apply until proceed is closed.
type heldStore struct {
	MemoryStore
	hold    chan struct{}
	entered chan struct{}
	proceed chan struct{}
}

func (s *heldStore) Apply(ctx context.Context, b Batch) error {
	select {
	case <-s.hold:
		s.entered <- struct{}{}
		<-s.proceed
	default:
	}
	return s.MemoryStore.Apply(ctx, b)
}

// TestDomainWriteWithoutLock: the Apply of the Store runs with no lock held:
// the state is read meanwhile; another write waits until its context ends
// or DomainOptions.Wait passed (ErrBusy), not committed, and a Require that
// gave up is owed and written by the next write.
func TestDomainWriteWithoutLock(t *testing.T) {
	ctx := context.Background()
	s := &heldStore{hold: make(chan struct{}, 1), entered: make(chan struct{}, 1), proceed: make(chan struct{})}
	d, err := OpenDomain(ctx, s, DomainOptions{Namespace: "n", Owner: "o", Wait: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	put := func(k, v string) Batch { return Batch{Puts: map[string][]byte{k: []byte(v)}} }
	s.hold <- struct{}{}
	done := make(chan Outcome, 1)
	go func() {
		o, _ := d.Apply(ctx, put("a", "1"))
		done <- o
	}()
	<-s.entered
	if len(d.State()) != 0 || d.Status().Fenced {
		t.Fatalf("State = %v, Status = %+v", d.State(), d.Status())
	}
	if o, err := d.Apply(ctx, put("b", "1")); o != NotCommitted || !errors.Is(err, ErrBusy) {
		t.Fatalf("Apply = %v, %v", o, err)
	}
	ended, cancel := context.WithCancel(ctx)
	cancel()
	if o, err := d.Apply(ended, put("b", "1")); o != NotCommitted || !errors.Is(err, context.Canceled) || !errors.Is(err, ErrNotCommitted) {
		t.Fatalf("Apply = %v, %v", o, err)
	}
	if ok, err := d.Settle(ctx); ok || !errors.Is(err, ErrBusy) {
		t.Fatalf("Settle = %v, %v", ok, err)
	}
	if _, err := d.Require(ctx, Batch{Puts: map[string][]byte{"": nil}}); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("Require = %v", err)
	}
	if o, err := d.Require(ctx, Batch{Deletes: []string{"a"}}); o != NotCommitted || !errors.Is(err, ErrFenced) || !errors.Is(err, ErrBusy) {
		t.Fatalf("Require = %v, %v", o, err)
	}
	if !d.Status().Fenced {
		t.Fatal("not fenced while a Require is owed")
	}
	close(s.proceed)
	if o := <-done; o != Committed {
		t.Fatalf("Apply = %v", o)
	}
	if !d.Status().Fenced {
		t.Fatal("not fenced after the write that the Require waited for")
	}
	// The owed deletion fences the domain until Settle wrote it.
	if o, err := d.Apply(ctx, put("c", "1")); o != NotCommitted || !errors.Is(err, ErrFenced) {
		t.Fatalf("Apply = %v, %v", o, err)
	}
	if ok, err := d.Settle(ctx); !ok || err != nil {
		t.Fatalf("Settle = %v, %v", ok, err)
	}
	if st := d.State(); len(st) != 0 {
		t.Fatalf("State = %v", st)
	}

	// A write that waits gets the gate when the one in progress ends.
	d.o.Wait = time.Minute
	d.gate <- struct{}{}
	waited := make(chan Outcome, 1)
	go func() {
		o, _ := d.Apply(ctx, put("d", "1"))
		waited <- o
	}()
	time.Sleep(50 * time.Millisecond) // it waits for the gate
	d.unlock()
	if o := <-waited; o != Committed {
		t.Fatalf("Apply = %v", o)
	}
}

// stuckStore holds Apply until applyRel and Load until loadRel is closed,
// ignoring their context, when apply or load is set; fail makes the next
// Apply write and return an error.
type stuckStore struct {
	MemoryStore
	apply, load, fail, panics atomic.Bool
	applyRel, loadRel         chan struct{}
}

func (s *stuckStore) Apply(_ context.Context, b Batch) error {
	if s.apply.Load() {
		<-s.applyRel
		if s.panics.Load() {
			panic("test: the store panics after its caller gave up")
		}
	}
	err := s.MemoryStore.Apply(context.Background(), b)
	if err == nil && s.fail.Swap(false) {
		err = errors.New("lost")
	}
	return err
}

func (s *stuckStore) Load(ctx context.Context) (map[string][]byte, error) {
	if s.load.Load() {
		<-s.loadRel
	}
	return s.MemoryStore.Load(ctx)
}

// TestDomainStoreIgnoresContext: a call of the Store that does not return
// when its context ends leaves the write with an unknown outcome; the
// domain stays fenced, and makes no other call of the Store, until it
// returned.
func TestDomainStoreIgnoresContext(t *testing.T) {
	ctx := context.Background()
	s := &stuckStore{applyRel: make(chan struct{}), loadRel: make(chan struct{})}
	d, err := OpenDomain(ctx, s, DomainOptions{Namespace: "n", Owner: "o", Wait: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	short := func() context.Context {
		c, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
		cleanup.Register(t, cancel)
		return c
	}
	s.apply.Store(true)
	if o, err := d.Apply(short(), Batch{Puts: map[string][]byte{"a": []byte("1")}}); o != Unknown || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Apply = %v, %v", o, err)
	}
	if !d.Status().Fenced {
		t.Fatal("not fenced")
	}
	if ok, err := d.Settle(ctx); ok || !errors.Is(err, ErrBusy) {
		t.Fatalf("Settle = %v, %v", ok, err)
	}
	s.apply.Store(false)
	close(s.applyRel)
	// The gate is free once the Apply returned.
	deadline := time.Now().Add(5 * time.Second)
	for {
		ok, err := d.Settle(ctx)
		if ok {
			break
		}
		if !errors.Is(err, ErrBusy) || time.Now().After(deadline) {
			t.Fatalf("Settle = %v, %v", ok, err)
		}
	}
	if string(d.State()["a"]) != "1" {
		t.Fatalf("State = %v", d.State())
	}

	// A Load of a confirmation that does not return in time.
	s.fail.Store(true)
	if o, _ := d.Apply(ctx, Batch{Puts: map[string][]byte{"b": []byte("1")}}); o != Unknown {
		t.Fatalf("Apply = %v", o)
	}
	s.load.Store(true)
	if ok, err := d.Settle(short()); ok || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Settle = %v, %v", ok, err)
	}
	if ok, err := d.Settle(ctx); ok || !errors.Is(err, ErrBusy) {
		t.Fatalf("Settle while the Load runs = %v, %v", ok, err)
	}
	s.load.Store(false)
	close(s.loadRel)
	for {
		ok, err := d.Settle(ctx)
		if ok {
			break
		}
		if !errors.Is(err, ErrBusy) || time.Now().After(deadline) {
			t.Fatalf("Settle = %v, %v", ok, err)
		}
	}
	if string(d.State()["b"]) != "1" {
		t.Fatalf("State = %v", d.State())
	}

	// A write whose context ended before it started is not made.
	ended, cancel := context.WithCancel(ctx)
	cancel()
	if o, err := d.Apply(ended, Batch{Puts: map[string][]byte{"c": []byte("1")}}); o != NotCommitted || !errors.Is(err, context.Canceled) {
		t.Fatalf("Apply = %v, %v", o, err)
	}
	if d.Status().Fenced {
		t.Fatal("fenced by a write that was not made")
	}

	// A call that panics after its caller gave up: the gate is free when it
	// ended, and the outcome is settled from the store.
	s.applyRel = make(chan struct{})
	s.apply.Store(true)
	s.panics.Store(true)
	if o, _ := d.Apply(short(), Batch{Puts: map[string][]byte{"c": []byte("1")}}); o != Unknown {
		t.Fatalf("Apply = %v", o)
	}
	s.apply.Store(false)
	close(s.applyRel)
	for {
		ok, err := d.Settle(ctx)
		if ok {
			break
		}
		if !errors.Is(err, ErrBusy) || time.Now().After(deadline) {
			t.Fatalf("Settle = %v, %v", ok, err)
		}
	}
	if _, has := d.State()["c"]; has {
		t.Fatalf("State = %v", d.State())
	}
}

// lateCtx is a context that is not ended when the call starts and ended
// once the call has returned (Done waits a little).
type lateCtx struct {
	context.Context
	done chan struct{}
}

func (c lateCtx) Done() <-chan struct{} {
	time.Sleep(2 * time.Millisecond) // the call returns meanwhile
	return c.done
}

func (lateCtx) Err() error { return nil }

// TestStoreCallReturnedCounts: a call of the Store that returned when its
// context ended has its result, not an unknown outcome.
func TestStoreCallReturnedCounts(t *testing.T) {
	d := &Domain{}
	ctx := lateCtx{Context: context.Background(), done: make(chan struct{})}
	close(ctx.done)
	for range 64 {
		v, err := storeCall(ctx, d, "Load", func() (int, error) { return 1, nil })
		if err == nil && v != 1 {
			t.Fatalf("storeCall = %v, %v", v, err)
		}
		d.abandoned = nil
	}
}
