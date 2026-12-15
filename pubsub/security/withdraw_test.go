// SPDX-License-Identifier: MIT

package security

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/fakeclock"
	"github.com/otfabric/go-opcua/ua"
)

// TestKeyService_Withdraw: InvalidateKeys and RemoveSecurityGroup withdraw
// the keys before the write: none is handed out while it runs, nor after it
// failed, until a write of new keys returns nil (OPC 10000-14 §8.4.2,
// §8.3.2). ForceKeyRotation does not withdraw, and keeps withdrawn keys so.
func TestKeyService_Withdraw(t *testing.T) {
	ctx := context.Background()
	st := newHeldStore()
	ks, err := OpenKeyService(ctx, st, WithClock(fakeclock.New(pushStart).Now))
	require.NoError(t, err)
	require.NoError(t, ks.AddSecurityGroup(storeGroup("a", 1)))
	src, err := ks.KeySource("a")
	require.NoError(t, err)
	withdrawn := func() {
		t.Helper()
		_, err := ks.GetSecurityKeys("a", 0, 0)
		require.ErrorIs(t, err, ErrKeysWithdrawn)
		require.ErrorIs(t, err, ErrNoKeys)
		require.Equal(t, ua.StatusBadInvalidState, StatusCode(err))
		_, err = src.KeysForToken(1)
		require.ErrorIs(t, err, ErrKeysWithdrawn)
		_, err = src.CurrentKeys()
		require.ErrorIs(t, err, ErrKeysWithdrawn)
	}

	st.holdNext(nil)
	done := make(chan error, 1)
	go func() { done <- ks.InvalidateKeys("a") }()
	<-st.entered
	withdrawn()
	close(st.proceed)
	require.NoError(t, <-done)
	k, err := ks.GetSecurityKeys("a", 0, 0)
	require.NoError(t, err)
	require.Equal(t, uint32(3), k.FirstTokenID)

	st.set(errStore)
	require.ErrorIs(t, ks.InvalidateKeys("a"), errStore)
	withdrawn()
	require.ErrorIs(t, ks.RemoveSecurityGroup("a"), errStore)
	withdrawn()
	st.set(nil)
	require.NoError(t, ks.ForceKeyRotation("a"))
	withdrawn()
	require.NoError(t, ks.InvalidateKeys("a"))
	_, err = ks.GetSecurityKeys("a", 0, 0)
	require.NoError(t, err)
}
