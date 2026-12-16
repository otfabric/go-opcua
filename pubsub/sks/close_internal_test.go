// SPDX-License-Identifier: MIT

package sks

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/callback"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
)

// TestCloseBounded: application code that does not return holds Close of a
// KeySource or a Puller no longer than the shutdown bound.
func TestCloseBounded(t *testing.T) {
	old := closeBound
	closeBound = 20 * time.Millisecond
	cleanup.Register(t, func() { closeBound = old })
	lane := func() *callback.Lane[func()] { return callback.NewLane(observerQueue, 0, func(f func()) { f() }) }

	s := &KeySource{stop: make(chan struct{}), done: make(chan struct{}), obs: lane()}
	require.ErrorIs(t, s.Close(), ErrCloseTimeout, "a refresh that does not end")
	require.Zero(t, s.Dropped())

	p := &Puller{stop: make(chan struct{}), done: make(chan struct{}), obs: lane(), sources: map[string]*KeySource{}, pending: map[string]*pullFetch{}}
	require.ErrorIs(t, p.Close(), ErrCloseTimeout, "a loop that does not end")
	require.ErrorIs(t, p.Close(), ErrCloseTimeout, "later calls return what the first returned")
	require.Zero(t, p.Dropped())
	require.Zero(t, p.ObserverPanics())

	// An observer that does not return, with the loop ended.
	release := make(chan struct{})
	cleanup.Register(t, func() { close(release) })
	for _, closer := range []func(obs *callback.Lane[func()]) func() error{
		func(obs *callback.Lane[func()]) func() error {
			s := &KeySource{stop: make(chan struct{}), done: make(chan struct{}), obs: obs}
			close(s.done)
			return s.Close
		},
		func(obs *callback.Lane[func()]) func() error {
			p := &Puller{stop: make(chan struct{}), done: make(chan struct{}), obs: obs, sources: map[string]*KeySource{}, pending: map[string]*pullFetch{}}
			close(p.done)
			return p.Close
		},
	} {
		obs := lane()
		obs.Push(func() { <-release }, 0)
		require.ErrorIs(t, closer(obs)(), ErrCloseTimeout)
	}

	// Panics and exits of the observers are counted.
	obs := lane()
	obs.Push(func() { panic("observer") }, 0)
	s = &KeySource{stop: make(chan struct{}), done: make(chan struct{}), obs: obs}
	close(s.done)
	require.NoError(t, s.Close())
	require.Equal(t, uint64(1), s.ObserverPanics())
}
