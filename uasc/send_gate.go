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
// long as its context allows. A writer that waits keeps new readers out.
type sendGate struct {
	mu      sync.Mutex
	readers int
	writer  bool
	waiting int           // writers waiting
	wake    chan struct{} // closed on every release; nil when nobody waits
}

// waitLocked returns the channel closed at the next release.
func (g *sendGate) waitLocked() <-chan struct{} {
	if g.wake == nil {
		g.wake = make(chan struct{})
	}
	return g.wake
}

// wakeLocked wakes every waiter.
func (g *sendGate) wakeLocked() {
	if g.wake != nil {
		close(g.wake)
		g.wake = nil
	}
}

// wait releases mu, waits for a release or the end of ctx, and takes mu
// again.
func (g *sendGate) wait(ctx context.Context) error {
	ch := g.waitLocked()
	g.mu.Unlock()
	var err error
	select {
	case <-ch:
	case <-ctx.Done():
		err = ctx.Err()
	}
	g.mu.Lock()
	return err
}

// RLock takes the read side, waiting as long as ctx allows.
func (g *sendGate) RLock(ctx context.Context) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	for g.writer || g.waiting > 0 {
		if err := g.wait(ctx); err != nil {
			return err
		}
	}
	g.readers++
	return nil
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
	if g.readers == 0 {
		g.wakeLocked()
	}
}

// Lock takes the write side, waiting as long as ctx allows.
func (g *sendGate) Lock(ctx context.Context) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.waiting++
	defer func() { g.waiting-- }()
	for g.writer || g.readers > 0 {
		if err := g.wait(ctx); err != nil {
			g.wakeLocked() // readers held back by this writer go on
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
	g.wakeLocked()
}
