// SPDX-License-Identifier: MIT

package opcua

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestCtxGate: the zero value serializes, and a wait ends with the context.
func TestCtxGate(t *testing.T) {
	t.Parallel()
	var g ctxGate
	ctx := context.Background()
	require.NoError(t, g.acquire(ctx))
	short, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()
	require.ErrorIs(t, g.acquire(short), context.DeadlineExceeded)
	g.release()
	require.NoError(t, g.acquire(ctx))
	g.release()
}

// TestActivationWaitsBounded: an activation waits for another one in
// progress only as long as its context allows, and then sends nothing.
func TestActivationWaitsBounded(t *testing.T) {
	t.Parallel()
	c := &Client{cfg: &Config{}}
	s := &Session{}
	require.NoError(t, s.activation.acquire(context.Background()))
	defer s.activation.release()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	outcome, err := c.sendActivateSession(ctx, s, activation{})
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Equal(t, activationNotSent, outcome)
}
