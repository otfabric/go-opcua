// SPDX-License-Identifier: MIT

package opcua

import (
	"context"
	"sync"
)

// ctxGate serializes work that sends requests: a capacity-1 channel taken
// for the duration of the work, waited for only as long as the context of
// the caller allows (design callback-isolation §4.1, R2). Unlike a mutex it is
// never waited for without bound. The zero value is ready to use.
type ctxGate struct {
	once sync.Once
	ch   chan struct{}
}

func (g *ctxGate) channel() chan struct{} {
	g.once.Do(func() { g.ch = make(chan struct{}, 1) })
	return g.ch
}

// acquire takes the gate, or returns the error of ctx when it ends first.
func (g *ctxGate) acquire(ctx context.Context) error {
	select {
	case g.channel() <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// release gives the gate back.
func (g *ctxGate) release() { <-g.channel() }
