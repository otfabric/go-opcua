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

// TestLacksEphemeralKeyWaits: the check waits for an activation in
// progress, which brings the next key, as long as its context allows.
func TestLacksEphemeralKeyWaits(t *testing.T) {
	t.Parallel()
	s := &Session{}
	ctx := context.Background()
	lacks, err := s.lacksEphemeralKey(ctx, "")
	require.NoError(t, err)
	require.False(t, lacks)
	require.NoError(t, s.activation.acquire(ctx))
	short, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()
	_, err = s.lacksEphemeralKey(short, "p")
	require.ErrorIs(t, err, context.DeadlineExceeded)
	s.setServerEphemeralKey([]byte{1}, "p")
	s.activation.release()
	lacks, err = s.lacksEphemeralKey(ctx, "p")
	require.NoError(t, err)
	require.False(t, lacks)
	lacks, err = s.lacksEphemeralKey(ctx, "q")
	require.NoError(t, err)
	require.True(t, lacks)
}
