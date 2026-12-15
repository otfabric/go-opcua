// SPDX-License-Identifier: MIT

package security

import (
	"maps"
	"time"
)

// acquire takes the gate of the changes that may write a store, waiting at
// most WithStoreWait for the change that has it (ErrStoreBusy). It is
// called without ks.mu and the mu of a KeyPusher; release gives it back.
func (ks *KeyService) acquire() error {
	select {
	case ks.gate <- struct{}{}:
		return nil
	default:
	}
	t := time.NewTimer(ks.storeWait)
	defer t.Stop()
	select {
	case ks.gate <- struct{}{}:
		return nil
	case <-t.C:
		return ErrStoreBusy
	}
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
	defer func() {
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
	now := ks.now()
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
	ks.mu.Lock()
	defer ks.mu.Unlock()
	// Enough for the key changes on time by now: each group as it would
	// rotate, without handing out its keys.
	now := ks.now()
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
