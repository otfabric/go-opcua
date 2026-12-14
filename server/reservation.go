package server

import (
	"context"
	"slices"
	"sync"
)

// reservation serialises the changes of a domain of the server without a lock
// held while they run, so that the application code a change calls runs
// without a lock of the server: the PubSub transaction (the configuration, with
// the PubSubConfigurationHook, the PubSubConfigurationRestorer, the
// OperationGuards and the NameSpaces a change calls) and the changes of the
// KeyCredentials (with their save function and the validator of client
// certificates), and the Value of a Node from its read to its write (with
// UpdateValue's update and the NameSpace of the application). One holder at
// a time; others wait for it in the order they came (for the PubSub
// transaction, Part 14 §9.1.2 asks to delay rather than fail parallel
// access); a wait with a context ends with it, and a free reservation is
// taken also with a context that ended. It is not reentrant: a holder that
// waits for it again waits forever, as with the mutexes it replaced.
type reservation struct {
	mu   sync.Mutex
	held bool
	// waiters are closed in order, each when the reservation is handed to it.
	waiters []chan struct{}
	// givingUp, if set, runs when a wait ended by its context gives up (tests).
	givingUp func()
}

// begin waits until the reservation is handed to it, or returns the error of
// ctx once that ends first.
func (t *reservation) begin(ctx context.Context) error {
	t.mu.Lock()
	if !t.held {
		t.held = true
		t.mu.Unlock()
		return nil
	}
	w := make(chan struct{})
	t.waiters = append(t.waiters, w)
	giveUp := t.givingUp
	t.mu.Unlock()
	select {
	case <-w:
		return nil
	case <-ctx.Done():
	}
	if giveUp != nil {
		giveUp()
	}
	t.mu.Lock()
	select {
	case <-w:
		// Handed over meanwhile: hand it on.
		t.mu.Unlock()
		t.end()
	default:
		t.waiters = slices.DeleteFunc(t.waiters, func(x chan struct{}) bool { return x == w })
		t.mu.Unlock()
	}
	return ctx.Err()
}

// tryBegin takes the reservation if it is free, without waiting.
func (t *reservation) tryBegin() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.held {
		return false
	}
	t.held = true
	return true
}

// hold is begin without an end of the wait: for the server's own work and for
// the API that has no context.
func (t *reservation) hold() { _ = t.begin(context.Background()) }

// end ends the reservation its holder took, handing it to the first waiter.
func (t *reservation) end() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.held {
		panic("server: end of a reservation that is not held")
	}
	if len(t.waiters) == 0 {
		t.held = false
		return
	}
	close(t.waiters[0])
	t.waiters = t.waiters[1:]
}
