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
	require.NoError(t, p.Close(), "once")
}
