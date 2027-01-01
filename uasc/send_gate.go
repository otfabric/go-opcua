// SPDX-License-Identifier: MIT

package uasc

import (
	"context"
	"sync"
)

// sendGate keeps requests and token renewal apart: every request holds the
// read side while it is written to the connection and a renewal holds the
// write side. A renewal therefore starts only when no request is half-way
// out, and no request picks a channel instance while the token is being
// replaced. Unlike a sync.RWMutex its waits end with their context: a
// request waits for a renewal, whose signer may be application code, only as
// long as its context allows.
//
// Neither side keeps the other out for good: a writer that waits keeps new
// readers out, and the readers that wait when a writer releases the gate have it
// before the next writer.
type sendGate struct {
	mu      sync.Mutex
	readers int
	writer  bool
	waiting int           // writers waiting
	wake    chan struct{} // closed when a writer may try again; nil when none waits
	next    *readerBatch  // the readers waiting, nil for none
}

// readerBatch is the readers that get the gate together.
type readerBatch struct {
	n        int
	admitted chan struct{} // closed once they have the gate
}

// freeLocked gives the gate to those who wait after a release: the readers if
// readersFirst or no writer waits, else a writer.
func (g *sendGate) freeLocked(readersFirst bool) {
	if g.writer {
		return
	}
	if g.next != nil && (readersFirst || g.waiting == 0) {
		g.readers += g.next.n
		close(g.next.admitted)
		g.next = nil
	}
	if g.readers == 0 && g.wake != nil {
		close(g.wake)
		g.wake = nil
	}
}

// RLock takes the read side, waiting as long as ctx allows.
func (g *sendGate) RLock(ctx context.Context) error {
	if g.TryRLock() {
		return nil
	}
	g.mu.Lock()
	if g.next == nil {
		g.next = &readerBatch{admitted: make(chan struct{})}
	}
	b := g.next
	b.n++
	g.freeLocked(false) // released meanwhile
	g.mu.Unlock()
	select {
	case <-b.admitted:
		return nil
	case <-ctx.Done():
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.next != b { // admitted at the same moment
		g.readers--
		g.freeLocked(false)
		return ctx.Err()
	}
	if b.n--; b.n == 0 {
		g.next = nil
	}
	return ctx.Err()
}

// TryRLock takes the read side if it is free now.
func (g *sendGate) TryRLock() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.writer || g.waiting > 0 {
		return false
	}
	g.readers++
	return true
}

// RUnlock releases the read side.
func (g *sendGate) RUnlock() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.readers--
	g.freeLocked(false)
}

// Lock takes the write side, waiting as long as ctx allows.
func (g *sendGate) Lock(ctx context.Context) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	for g.writer || g.readers > 0 {
		if g.wake == nil {
			g.wake = make(chan struct{})
		}
		wake := g.wake
		g.waiting++
		g.mu.Unlock()
		var err error
		select {
		case <-wake:
		case <-ctx.Done():
			err = ctx.Err()
		}
		g.mu.Lock()
		g.waiting--
		if err != nil {
			g.freeLocked(false) // readers held back by this writer go on
			return err
		}
	}
	g.writer = true
	return nil
}

// Unlock releases the write side.
func (g *sendGate) Unlock() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.writer = false
	g.freeLocked(true)
}
