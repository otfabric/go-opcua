// SPDX-License-Identifier: MIT

package security

import (
	"maps"
	"time"
)

// acquire takes the gate of the changes that may write a store, waiting at
// most WithStoreWait for the change that has it (ErrStoreBusy). It is
// called without ks.mu and the mu of a KeyPusher; release gives it back.
func (ks *KeyService) acquire() error { return acquireGate(ks.gate, ks.storeWait) }

// acquireGate takes gate, waiting at most wait (ErrStoreBusy).
func acquireGate(gate chan struct{}, wait time.Duration) error {
	select {
	case gate <- struct{}{}:
		return nil
	default:
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case gate <- struct{}{}:
		return nil
	case <-t.C:
		return ErrStoreBusy
	}
}

// acquireWith takes the gate of p, unless it is nil, and that of ks, in
// this order: a change of both domains. The push targets stay fenced until
// the SecurityGroups are written.
func (ks *KeyService) acquireWith(p *KeyPusher) (release func(), err error) {
	if p != nil {
		if err := p.acquire(); err != nil {
			return nil, err
		}
	}
	if err := ks.acquire(); err != nil {
		if p != nil {
			p.release()
		}
		return nil, err
	}
	return func() {
		ks.release()
		if p != nil {
			p.release()
		}
	}, nil
}

// acquire takes the gate of the changes of the push targets of p, waiting
// at most the WithStoreWait of its KeyService (ErrStoreBusy).
func (p *KeyPusher) acquire() error { return acquireGate(p.gate, p.ks.storeWait) }

func (p *KeyPusher) release() { <-p.gate }

// tryAcquire takes the gate of p if no change has it.
func (p *KeyPusher) tryAcquire() bool {
	select {
	case p.gate <- struct{}{}:
		return true
	default:
		return false
	}
}

// locked runs f with the gate of p and p.mu: a change of the push targets.
// The lock is released with defer: f calls the store (KeyPusherConfig.Store),
// application code that may panic or end the goroutine (runtime.Goexit), which
// storeLocked calls without p.mu. The changes of f follow a store that
// returned, so that one that does not return changes nothing.
func (p *KeyPusher) locked(f func() error) error {
	if err := p.acquire(); err != nil {
		return err
	}
	defer p.release()
	p.lock()
	defer p.mu.Unlock()
	return f()
}

// unlocked runs call, the store of p, without p.mu, and without ks.mu as
// well inside a change of both domains (withKS). The caller has the gate of
// p: no other change of the push targets runs meanwhile.
func (p *KeyPusher) unlocked(call func() error) error {
	if p.withKS {
		return p.ks.unlocked(call)
	}
	p.mu.Unlock()
	defer p.mu.Lock()
	return call()
}

// without runs f, which is no store, without p.mu.
func (p *KeyPusher) without(f func() error) error {
	p.mu.Unlock()
	defer p.mu.Lock()
	return f()
}

// tryAcquire takes the gate if no change has it.
func (ks *KeyService) tryAcquire() bool {
	select {
	case ks.gate <- struct{}{}:
		return true
	default:
		return false
	}
}

func (ks *KeyService) release() { <-ks.gate }

// gated runs f with the gate: a change that may write a store.
func (ks *KeyService) gated(f func() error) error {
	if err := ks.acquire(); err != nil {
		return err
	}
	defer ks.release()
	return f()
}

// unlocked runs call, a store, without ks.mu and the mu of the KeyPusher of
// lockWith, which it takes again also when call panics or ends the
// goroutine. The caller has the gate: no other change runs meanwhile;
// readers do, and SecurityGroups that are not frozen rotate.
func (ks *KeyService) unlocked(call func() error) error {
	p := ks.heldP
	ks.mu.Unlock()
	if p != nil {
		p.mu.Unlock()
	}
	defer func() { // no clock: a relock after the call, also after a failure
		if p != nil {
			p.mu.Lock()
		}
		ks.mu.Lock()
	}()
	return call()
}

// reserveLaterLocked starts a write of the reservations of all
// SecurityGroups, unless a change writes the store, or one was started
// within a second: a key change on time that needs a SecurityTokenId after
// a reservation does not wait for the store (ErrStoreBusy meanwhile).
func (ks *KeyService) reserveLaterLocked() {
	now := ks.clockAt()
	if now.Sub(ks.reserveTry) < time.Second && !now.Before(ks.reserveTry) {
		return
	}
	if !ks.tryAcquire() {
		return
	}
	ks.reserveTry = now
	go ks.writeReservations()
}

// writeReservations writes the reservations of all SecurityGroups, with the gate,
// which it releases. A store that fails, panics or ends the goroutine leaves
// the KeyService behind, as a change it made would.
func (ks *KeyService) writeReservations() {
	defer ks.release()
	defer func() { _ = recover() }() // the error of no caller: the KeyService stays behind
	ks.lock()
	defer ks.mu.Unlock()
	// Enough for the key changes on time by now: each group as it would
	// rotate, without handing out its keys.
	now := ks.clockAt()
	for id, g := range ks.groups {
		n := *g
		if ks.rotateLocked(&n, now) != nil {
			continue
		}
		ahead := advanceTokenID(n.last(), ks.reserve)
		if a, ok := ks.attempted[id]; !ok || tokenDistance(a, ahead) < tokenIDs/2 {
			ks.attempted[id] = ahead
		}
	}
	groups := maps.Clone(ks.groups)
	_ = ks.storeLocked(groups, ks.removedAfter(groups))
}
