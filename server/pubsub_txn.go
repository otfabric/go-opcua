package server

import (
	"context"
	"slices"
	"sync"
)

// pubsubTxn is the PubSub transaction: a reservation of the PubSub
// configuration, not a lock held while it runs. One holder at a time reads
// and changes the configuration; the PubSubConfigurationHook, the
// PubSubConfigurationRestorer, the OperationGuards and the NameSpaces it calls
// run without a lock of the server. Others wait for it in the order they came,
// delaying rather than failing parallel access (Part 14 §9.1.2); a wait with a
// context ends with it. It is not reentrant: a holder that waits for it again
// waits forever, as with the mutex it replaced.
type pubsubTxn struct {
	mu   sync.Mutex
	held bool
	// waiters are closed in order, each when the transaction is handed to it.
	waiters []chan struct{}
	// givingUp, if set, runs when a wait ended by its context gives up (tests).
	givingUp func()
}

// begin waits until the transaction is handed to it, or returns the error of
// ctx once that ends first.
func (t *pubsubTxn) begin(ctx context.Context) error {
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

// hold is begin without an end of the wait: for the server's own work and for
// the API that has no context.
func (t *pubsubTxn) hold() { _ = t.begin(context.Background()) }

// end ends the transaction its holder took, handing it to the first waiter.
func (t *pubsubTxn) end() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.held {
		panic("server: end of a PubSub transaction that is not held")
	}
	if len(t.waiters) == 0 {
		t.held = false
		return
	}
	close(t.waiters[0])
	t.waiters = t.waiters[1:]
}
