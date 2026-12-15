// SPDX-License-Identifier: MIT

package security

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/fakeclock"
	"github.com/otfabric/go-opcua/ua"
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

// TestKeyService_ReservationFailures: a rotation whose keys cannot be made,
// or whose write ends without an outcome, changes nothing; the next write
// reserves after the uncertain one.
func TestKeyService_ReservationFailures(t *testing.T) {
	ctx := context.Background()
	clk := fakeclock.New(pushStart)
	st := &memStore{}
	rnd := &switchReader{}
	ks, err := OpenKeyService(ctx, st, WithClock(clk.Now), WithReservedTokenIDs(1), WithRandom(rnd))
	require.NoError(t, err)
	require.NoError(t, ks.AddSecurityGroup(storeGroup("a", 0))) // key 1; reserved 2
	clk.Advance(20 * time.Minute)                               // keys 2 and 3

	rnd.fail.Store(true)
	_, err = ks.GetSecurityKeys("a", 0, 0)
	require.ErrorIs(t, err, ua.StatusBadInternalError)
	rnd.fail.Store(false)

	st.failNext(func() { panic("store") })
	require.Panics(t, func() { _, _ = ks.GetSecurityKeys("a", 0, 0) })
	ks.mu.Lock()
	require.Equal(t, uint32(1), ks.groups["a"].last())
	require.Equal(t, uint32(2), ks.groups["a"].reserved)
	require.Equal(t, uint32(4), ks.attempted["a"], "the uncertain write")
	ks.mu.Unlock()

	// Back a KeyLifetime: the next write would reserve 3, below 4.
	clk.Advance(-10 * time.Minute)
	require.NoError(t, ks.InvalidateKeys("a")) // key 2: reserved 3, or 4
	groups, _, _ := st.stored()
	require.Equal(t, uint32(4), groups[0].LastTokenID)
}

// TestReservedTokenIDsOption: the default, the bound and a reservation
// across the wraparound.
func TestReservedTokenIDsOption(t *testing.T) {
	require.Equal(t, uint64(DefaultReservedTokenIDs), NewKeyService(WithReservedTokenIDs(0)).reserve)
	require.Equal(t, uint64(MaxReservedTokenIDs), NewKeyService(WithReservedTokenIDs(1<<40)).reserve)
	ks := NewKeyService(WithReservedTokenIDs(3))
	g := &sksGroup{cfg: SecurityGroupConfig{SecurityGroupID: "a"}, entries: []sksKey{{id: 0xFFFFFFFE}}}
	require.Equal(t, uint32(2), ks.reservation(g))
	ks.attempted["a"] = 5
	require.Equal(t, uint32(5), ks.reservation(g), "after an uncertain write")
	ks.attempted["a"] = 0xFFFFFFF0
	require.Equal(t, uint32(2), ks.reservation(g), "an older one")
}
