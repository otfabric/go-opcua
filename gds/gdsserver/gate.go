// SPDX-License-Identifier: MIT

package gdsserver

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/otfabric/go-opcua/internal/modulemethod"
	"github.com/otfabric/go-opcua/ua"
)

// ErrStoreBusy is the error of a change that waited Config.StoreWait for
// another one that writes the Store. Nothing is changed. It wraps
// ua.StatusBadServerTooBusy, which the methods of the GDS return.
var ErrStoreBusy = fmt.Errorf("gdsserver: a write of the store is in progress: %w", ua.StatusBadServerTooBusy)

// lockChange begins a change of the state: it takes the gate, waiting at
// most Config.StoreWait (Bad_ServerTooBusy) and until ctx ends
// (Bad_Timeout), then mu. The change writes the
// Store without mu (unlocked) and no other change is made meanwhile; the
// state is read as it is. A Store that does not return keeps the gate: no
// timeout ends a write.
//
// The wait is made without the lock of the requests that ctx holds
// (modulemethod.Outside): the change that holds the gate takes that lock
// again when its write returns.
func (g *GDS) lockChange(ctx context.Context) ua.StatusCode {
	sc := ua.StatusOK
	select {
	case g.gate <- struct{}{}:
	default:
		modulemethod.Outside(ctx, func(context.Context) {
			t := time.NewTimer(g.cfg.StoreWait)
			defer t.Stop()
			select {
			case g.gate <- struct{}{}:
			case <-t.C:
				sc = ua.StatusBadServerTooBusy
			case <-ctx.Done():
				sc = ua.StatusBadTimeout
			}
		})
	}
	if sc == ua.StatusOK {
		// The clock of the application fails (panics, ends the goroutine)
		// before mu is taken: the gate is given back.
		taken := false
		defer func() {
			if !taken {
				<-g.gate
			}
		}()
		g.lock()
		taken = true
	}
	return sc
}

// unlockChange ends the change lockChange began.
func (g *GDS) unlockChange() {
	g.mu.Unlock()
	<-g.gate
}

// tryGateLocked takes the gate for a change that a reader holding mu
// makes in passing (the renewal of a CRL): it reports false, and the
// change is left for later, when another change holds it.
func (g *GDS) tryGateLocked() bool {
	select {
	case g.gate <- struct{}{}:
		return true
	default:
		return false
	}
}

// unlocked calls write, a write of the Store, without mu and without the
// lock of the requests that ctx holds (modulemethod.Outside), with ctx
// without it. The caller holds mu and the gate; mu is held again when it
// returns, also when write panics.
func (g *GDS) unlocked(ctx context.Context, write func(ctx context.Context) error) error {
	at := g.at
	g.mu.Unlock()
	defer func() {
		g.mu.Lock()
		g.at = at
	}()
	var err error
	modulemethod.Outside(ctx, func(ctx context.Context) { err = write(ctx) })
	return err
}

// completed reports whether FinishRequest completed the request: its
// application has the certificate issued for it.
func (g *GDS) completed(r *Request) bool {
	app := g.apps[r.ApplicationID]
	return app != nil && slices.ContainsFunc(app.Certificates, func(c *IssuedCertificate) bool { return c.RequestID == r.ID })
}

// lock takes mu for an operation at the time of the clock, read before.
func (g *GDS) lock() {
	at := g.now()
	g.mu.Lock()
	g.at = at
}
