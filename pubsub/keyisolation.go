// SPDX-License-Identifier: MIT

package pubsub

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/otfabric/go-opcua/internal/callback"
	"github.com/otfabric/go-opcua/internal/keysrc"
	"github.com/otfabric/go-opcua/pubsub/security"
)

// keyCallLimit is how long a worker of the runtime (the publish loop, the
// receive goroutine of a transport) waits for a KeySource of the
// application: the message waits for its keys that long at most.
var keyCallLimit = time.Second

// keyCallWorkers is the number of calls of KeySources of the application
// that may run at a time, late ones included.
const keyCallWorkers = 16

// errKeysLate is the error of a call of a KeySource of the application that
// did not return within keyCallLimit, or found no free worker: the message
// fails, as with a source that has no keys.
var errKeysLate = fmt.Errorf("pubsub: the KeySource did not answer in time: %w", security.ErrNoKeys)

// keyCalls holds the executor of the KeySources of the application, made
// when first needed.
type keyCalls struct {
	once sync.Once
	exec *callback.Executor
}

func (k *keyCalls) executor() *callback.Executor {
	k.once.Do(func() {
		b := callback.DefaultBudgets()
		b[callback.Data] = callback.Budget{Workers: keyCallWorkers, PerResource: keyCallWorkers, Limit: keyCallLimit}
		k.exec = callback.New(callback.NewAccount(b), callback.Config{})
	})
	return k.exec
}

// close closes the executor, if it was made, within d.
func (k *keyCalls) close(d time.Duration) bool {
	k.once.Do(func() {})
	if k.exec == nil {
		return true
	}
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	return k.exec.Close(ctx) == nil
}

// isolated returns ks for the workers of the runtime: itself when it runs
// only library code (keysrc), otherwise an isolatedSource.
func (p *PubSub) isolated(ks security.KeySource) security.KeySource {
	if keysrc.Native(ks) {
		return ks
	}
	return isolatedSource{p: p, ks: ks}
}

// isolatedSource runs a KeySource of the application with a deadline, off
// the worker that needs the keys (§4.1: keys are a data provider): a call
// that panics, ends its goroutine, does not return within keyCallLimit or
// finds no free worker fails, and its late result is discarded.
type isolatedSource struct {
	p  *PubSub
	ks security.KeySource
}

func (s isolatedSource) do(f func() error) error {
	o := s.p.keys.executor().Do(context.Background(), callback.Data, "KeySource", "", func(context.Context) error {
		err := errKeysPanic
		s.p.protect("KeySource", func() { err = f() }) // counted with the runtime's panics and exits
		return err
	})
	switch o.Kind {
	case callback.Done:
		return o.Err
	case callback.Panicked, callback.Exited:
		return errKeysPanic
	default:
		return errKeysLate
	}
}

// Policy is nil when the call failed, which makes the encoder or decoder
// fail.
func (s isolatedSource) Policy() security.Policy {
	type result struct{ p security.Policy }
	ch := make(chan result, 1)
	if s.do(func() error { ch <- result{s.ks.Policy()}; return nil }) != nil {
		return nil
	}
	return (<-ch).p
}

func (s isolatedSource) CurrentKeys() (*security.Keys, error) {
	return s.keys(s.ks.CurrentKeys)
}

func (s isolatedSource) KeysForToken(tokenID uint32) (*security.Keys, error) {
	return s.keys(func() (*security.Keys, error) { return s.ks.KeysForToken(tokenID) })
}

// keys runs f and returns its keys, which only a call that returned in time
// hands over.
func (s isolatedSource) keys(f func() (*security.Keys, error)) (*security.Keys, error) {
	ch := make(chan *security.Keys, 1)
	err := s.do(func() error {
		k, err := f()
		ch <- k
		return err
	})
	if errors.Is(err, errKeysLate) || errors.Is(err, errKeysPanic) {
		return nil, err
	}
	return <-ch, err
}

// RequestKeys asks the KeySource for new keys, if it can fetch them.
func (s isolatedSource) RequestKeys() {
	if r, ok := s.ks.(security.KeyRequester); ok {
		_ = s.do(func() error { r.RequestKeys(); return nil })
	}
}

// The wrappers of the runtime run only library code on the workers: their
// KeySource is native or isolated.
func init() {
	keysrc.Register(func(isolatedSource) bool { return true })
	keysrc.Register(func(*gatedSource) bool { return true })
}
