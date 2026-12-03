// SPDX-License-Identifier: MIT

package fxstore_test

import (
	"context"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/uafx/fxstore"
)

// failingStore is a Store whose next Apply or Load, as armed, panics or
// ends the goroutine, after (apply) or before (load) the MemoryStore under
// it ran.
type failingStore struct {
	*fxstore.MemoryStore
	apply, load atomic.Int32 // 1 panics, 2 ends the goroutine
}

func failAs(m int32) {
	switch m {
	case 1:
		panic("test: store panics")
	case 2:
		runtime.Goexit()
	}
}

func (f *failingStore) Apply(ctx context.Context, b fxstore.Batch) error {
	err := f.MemoryStore.Apply(ctx, b)
	failAs(f.apply.Swap(0))
	return err
}

func (f *failingStore) Load(ctx context.Context) (map[string][]byte, error) {
	failAs(f.load.Swap(0))
	return f.MemoryStore.Load(ctx)
}

// onOwnGoroutine runs f on a goroutine of its own and waits for it.
func onOwnGoroutine(t *testing.T, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		f()
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("blocked")
	}
}

// TestDomainStoreFails: an Apply of the Store that panics or ends the
// goroutine has an unknown outcome. The domain is fenced and not locked, and
// Settle finds out what the store holds; a Load that panics during Settle is
// an error of it, and the domain stays fenced until a Settle succeeds.
func TestDomainStoreFails(t *testing.T) {
	ctx := context.Background()
	for name, mode := range map[string]int32{"panics": 1, "exits": 2} {
		t.Run(name, func(t *testing.T) {
			f := &failingStore{MemoryStore: &fxstore.MemoryStore{}}
			d := open(t, f)
			apply(t, d, put("a", "1"), fxstore.Committed)
			f.apply.Store(mode)
			var o fxstore.Outcome
			onOwnGoroutine(t, func() { o, _ = d.Apply(ctx, put("b", "2")) })
			if mode == 1 && o != fxstore.Unknown {
				t.Fatalf("Apply = %v; want Unknown", o)
			}
			if st := d.Status(); !st.Fenced || st.Unresolved == nil {
				t.Fatalf("Status after the failed Apply = %+v", st)
			}
			f.load.Store(1)
			if ok, err := d.Settle(ctx); ok || err == nil {
				t.Fatalf("Settle with a panicking Load = %v, %v", ok, err)
			}
			if ok, err := d.Settle(ctx); !ok || err != nil {
				t.Fatalf("Settle = %v, %v", ok, err)
			}
			// The Apply reached the MemoryStore before failing.
			if _, has := d.State()["b"]; !has {
				t.Fatalf("State after Settle = %v", d.State())
			}
			apply(t, d, put("c", "3"), fxstore.Committed)
		})
	}
}

// TestDomainConfirmPanics: a confirming Apply of Settle that panics is an
// unknown outcome too; a later Settle completes.
func TestDomainConfirmPanics(t *testing.T) {
	ctx := context.Background()
	f := &failingStore{MemoryStore: &fxstore.MemoryStore{}}
	d := open(t, f)
	f.apply.Store(1)
	apply(t, d, put("a", "1"), fxstore.Unknown)
	f.apply.Store(1)
	if ok, err := d.Settle(ctx); ok || err == nil {
		t.Fatalf("Settle with a panicking confirmation = %v, %v", ok, err)
	}
	if ok, err := d.Settle(ctx); !ok || err != nil {
		t.Fatalf("Settle = %v, %v", ok, err)
	}
	apply(t, d, put("b", "2"), fxstore.Committed)
}
