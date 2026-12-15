// SPDX-License-Identifier: MIT

package security

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/fakeclock"
)

// TestKeyService_Reservation: key changes on time within the reserved
// SecurityTokenIds need no write; one that would hand out a key after them
// writes a new reservation first, and changes nothing when the store
// refuses it (fail closed). A restart starts after the reservation.
func TestKeyService_Reservation(t *testing.T) {
	ctx := context.Background()
	clk := fakeclock.New(pushStart)
	st := &memStore{}
	ks, err := OpenKeyService(ctx, st, WithClock(clk.Now), WithReservedTokenIDs(3))
	require.NoError(t, err)
	require.NoError(t, ks.AddSecurityGroup(storeGroup("a", 1))) // keys 1, 2; reserved 5
	writes := st.writes
	groups, _, _ := st.stored()
	require.Equal(t, uint32(5), groups[0].LastTokenID)

	// Keys 3 to 5 are reserved.
	clk.Advance(30 * time.Minute)
	cur, err := ks.CurrentTokenID("a")
	require.NoError(t, err)
	require.Equal(t, uint32(4), cur)
	require.Equal(t, writes, st.writes, "within the reservation")

	// Key 6 is not: refused, nothing changes and no key is handed out.
	clk.Advance(10 * time.Minute)
	st.set(errStore)
	_, err = ks.GetSecurityKeys("a", 0, 1)
	require.ErrorIs(t, err, errStore)
	ks.mu.Lock()
	require.Equal(t, uint32(5), ks.groups["a"].last())
	ks.mu.Unlock()

	// Written: key 6 with the reservation up to 9.
	st.set(nil)
	k, err := ks.GetSecurityKeys("a", 0, 1)
	require.NoError(t, err)
	require.Equal(t, uint32(5), k.FirstTokenID)
	groups, _, _ = st.stored()
	require.Equal(t, uint32(9), groups[0].LastTokenID)

	// A restart starts after 9, 3 more and the KeyLifetime.
	ks, err = OpenKeyService(ctx, st, WithClock(clk.Now), WithReservedTokenIDs(3))
	require.NoError(t, err)
	cur, err = ks.CurrentTokenID("a")
	require.NoError(t, err)
	require.Equal(t, uint32(9+3+1), cur)
}

// TestTokenDistance: within one cycle of the SecurityTokenIds, across the
// wraparound.
func TestTokenDistance(t *testing.T) {
	require.Equal(t, uint64(0), tokenDistance(7, 7))
	require.Equal(t, uint64(3), tokenDistance(7, 10))
	require.Equal(t, uint64(2), tokenDistance(0xFFFFFFFF, 2))
	require.Equal(t, uint64(tokenIDs-1), tokenDistance(2, 1))
}
