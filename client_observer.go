// SPDX-License-Identifier: MIT

package opcua

import (
	"context"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/internal/goid"
	"github.com/otfabric/go-opcua/internal/stats"
)

// maxObserverEvents bounds the events the observer lane holds. A limit of
// this library.
const maxObserverEvents = 64

// observerEvent is one call of a handler of the application: a state
// change (the ConnStateHandler and the ConnStateChan), a
// SubscriptionRecoveryEvent, a ServerStateEvent or a DeliveryEvent.
type observerEvent struct {
	state    *ConnState
	recovery *SubscriptionRecoveryEvent
	server   *ServerStateEvent
	delivery *DeliveryEvent
}

// observer runs the handlers of the application that tell it what the
// client did (design callback-isolation §11.2) on a goroutine of its own,
// in order. Nothing the client does waits for them: an event is queued and
// never blocks. A state change is never dropped: when the queue is full it
// takes the place of the state change queued last (the latest state wins,
// counted as coalesced), or, with none queued, of the oldest event. Other
// events that do not fit are dropped and counted. A panic of a handler is recovered and logged; a handler
// that ends the goroutine (runtime.Goexit) is logged and the goroutine is
// started again.
type observer struct {
	c *Client

	mu      sync.Mutex
	q       []observerEvent
	running bool // a goroutine delivers the queue
	idle    chan struct{}

	// goroutine is the id of the goroutine that delivers the queue, 0
	// without one: a handler that calls Close does not wait for itself.
	goroutine atomic.Uint64

	coalesced atomic.Uint64
	dropped   atomic.Uint64
}

func newObserver(c *Client) *observer {
	o := &observer{c: c, idle: make(chan struct{})}
	close(o.idle)
	return o
}

// wanted reports whether the application has a handler for ev.
func (o *observer) wanted(ev observerEvent) bool {
	c := o.c
	switch {
	case ev.state != nil:
		return c.stateFunc != nil || c.stateCh != nil
	case ev.recovery != nil:
		return c.recoveryFunc != nil
	case ev.delivery != nil:
		return c.cfg.deliveryFunc != nil
	default:
		return c.cfg.serverStateFunc != nil
	}
}

// push queues ev. It never blocks.
func (o *observer) push(ev observerEvent) {
	if o == nil || !o.wanted(ev) {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.q) >= maxObserverEvents {
		if ev.state == nil {
			o.dropped.Add(1)
			stats.Client().Add("ObserverEventsDropped", 1)
			return
		}
		// Make room: the state change queued last goes, or else the
		// oldest event.
		if i := lastState(o.q); i >= 0 {
			o.q = slices.Delete(o.q, i, i+1)
			o.coalesced.Add(1)
			stats.Client().Add("StateChangesCoalesced", 1)
		} else {
			o.q = slices.Delete(o.q, 0, 1)
			o.dropped.Add(1)
			stats.Client().Add("ObserverEventsDropped", 1)
		}
	}
	o.q = append(o.q, ev)
	if !o.running {
		o.running = true
		o.idle = make(chan struct{})
		go o.run()
	}
}

// lastState returns the index of the state change queued last, -1 without
// one.
func lastState(q []observerEvent) int {
	for i := len(q) - 1; i >= 0; i-- {
		if q[i].state != nil {
			return i
		}
	}
	return -1
}

// run delivers the queue until it is empty.
func (o *observer) run() {
	o.goroutine.Store(goid.ID())
	returned := false
	defer func() {
		if returned {
			return
		}
		// A handler ended the goroutine: the event it ran is done, the
		// rest is delivered by a new goroutine.
		o.goroutine.Store(0)
		o.c.cfg.logger.Error("a callback ended a goroutine of the client, starting it again", "worker", "observer", "error", errors.ErrCallbackExited)
		go o.run()
	}()
	for {
		o.mu.Lock()
		if len(o.q) == 0 {
			o.goroutine.Store(0)
			o.running = false
			close(o.idle)
			o.mu.Unlock()
			returned = true
			return
		}
		ev := o.q[0]
		o.q[0] = observerEvent{}
		o.q = o.q[1:]
		o.mu.Unlock()
		o.deliver(ev)
	}
}

// deliver calls the handler of ev.
func (o *observer) deliver(ev observerEvent) {
	c := o.c
	switch {
	case ev.state != nil:
		if c.stateCh != nil {
			// A channel with room takes the state even after Close.
			select {
			case c.stateCh <- *ev.state:
			default:
				select {
				case c.stateCh <- *ev.state:
				case <-c.observerStop:
				}
			}
		}
		if c.stateFunc != nil {
			c.callStateFunc(*ev.state)
		}
	case ev.recovery != nil:
		c.callRecoveryFunc(*ev.recovery)
	case ev.delivery != nil:
		c.callDeliveryFunc(*ev.delivery)
	default:
		c.callServerStateFunc(*ev.server)
	}
}

// observerWait bounds the wait of Connect and Close for the handlers, a
// limit of this library.
const observerWait = 10 * time.Second

// drainObserver waits until the handlers of the application ran for the
// events queued so far, as long as ctx allows and at most observerWait.
func (c *Client) drainObserver(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, observerWait)
	defer cancel()
	c.obs.drain(ctx)
}

// drain waits until the queued events were delivered, or ctx is done. It
// returns at once on the goroutine of the observer: a handler that calls
// Close does not wait for itself.
func (o *observer) drain(ctx context.Context) {
	if o == nil || o.goroutine.Load() == goid.ID() {
		return
	}
	o.mu.Lock()
	idle := o.idle
	o.mu.Unlock()
	select {
	case <-idle:
	case <-ctx.Done():
	}
}
