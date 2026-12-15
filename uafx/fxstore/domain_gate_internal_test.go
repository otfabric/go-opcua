// SPDX-License-Identifier: MIT

package fxstore

import (
	"context"
	"errors"
	"testing"
	"time"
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
