// SPDX-License-Identifier: MIT

package fxcm

import (
	"context"
	"errors"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/internal/callback"
	"github.com/otfabric/go-opcua/uafx/fxstore"
)

// TestStoreWriteGate: the writes of the store are ordered by a gate whose
// wait is bounded by StoreTimeout: a write that waits longer is not made
// (fxstore.ErrBusy), one that gets it meanwhile is; the readers take only
// mu, which no write holds while the store runs.
func TestStoreWriteGate(t *testing.T) {
	ctx := context.Background()
	d, err := fxstore.OpenDomain(ctx, &fxstore.MemoryStore{}, fxstore.DomainOptions{Namespace: "cm", Owner: "o"})
	if err != nil {
		t.Fatal(err)
	}
	p := &persistence{m: &Manager{}, d: d, timeout: 20 * time.Millisecond, gate: make(chan struct{}, 1),
		failed: map[string]error{}, owed: map[string][]OwedWork{}}
	p.m.log = callback.NewLogger(slog.New(slog.DiscardHandler))
	put := fxstore.Batch{Puts: map[string][]byte{"x": []byte("1")}}

	p.gate <- struct{}{}
	if o, err := p.write(put, 0); o != fxstore.NotCommitted || !errors.Is(err, fxstore.ErrBusy) {
		t.Fatalf("write = %v, %v", o, err)
	}
	_ = p.status() // a reader does not wait for the gate
	p.timeout = 5 * time.Second
	done := make(chan fxstore.Outcome, 1)
	go func() {
		o, _ := p.write(put, 0)
		done <- o
	}()
	time.Sleep(20 * time.Millisecond)
	<-p.gate
	if o := <-done; o != fxstore.Committed {
		t.Fatalf("write = %v", o)
	}
	if o, _ := p.write(put, 0); o != fxstore.Committed {
		t.Fatalf("write = %v", o)
	}

	// mu is free while the store runs: the readers answer.
	bs := &blockingStore{entered: make(chan struct{}), release: make(chan struct{})}
	p.d, err = fxstore.OpenDomain(ctx, bs, fxstore.DomainOptions{Namespace: "cm", Owner: "o"})
	if err != nil {
		t.Fatal(err)
	}
	bs.block.Store(true)
	go func() {
		o, _ := p.write(put, 0)
		done <- o
	}()
	<-bs.entered
	_ = p.status()
	if err := p.checkKey(SetKey{Name: "s"}); err != nil {
		t.Fatalf("checkKey = %v", err)
	}
	close(bs.release)
	if o := <-done; o != fxstore.Committed {
		t.Fatalf("write = %v", o)
	}
}

// blockingStore holds an Apply, when block is set, until release is closed.
type blockingStore struct {
	fxstore.MemoryStore
	block   atomic.Bool
	entered chan struct{}
	release chan struct{}
}

func (s *blockingStore) Apply(ctx context.Context, b fxstore.Batch) error {
	if s.block.Swap(false) {
		close(s.entered)
		<-s.release
	}
	return s.MemoryStore.Apply(ctx, b)
}
