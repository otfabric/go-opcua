// SPDX-License-Identifier: MIT

package security

import (
	"context"
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/fakeclock"
	"github.com/otfabric/go-opcua/ua"
)

// settle waits for a write of ks that is in progress.
func settle(t *testing.T, ks *KeyService) {
	t.Helper()
	require.NoError(t, ks.gated(func() error { return nil }))
}

// TestKeyService_Reservation: key changes on time within the reserved
// SecurityTokenIds need no write; past half of the reservation a write of a
// new one starts. One that would hand out a key after it fails closed
// (ErrStoreBusy) and starts the write, also when the store refuses it, and
// is made once the write returned nil. A restart starts after the
// reservation.
func TestKeyService_Reservation(t *testing.T) {
	ctx := context.Background()
	clk := fakeclock.New(pushStart)
	st := &memStore{}
	ks, err := OpenKeyService(ctx, st, WithClock(clk.Now), WithReservedTokenIDs(4))
	require.NoError(t, err)
	require.NoError(t, ks.AddSecurityGroup(storeGroup("a", 1))) // keys 1, 2; reserved 6
	writes := st.writes
	stored := func() uint32 {
		groups, _, _ := st.stored()
		return groups[0].LastTokenID
	}
	require.Equal(t, uint32(6), stored())
	last := func() uint32 {
		ks.mu.Lock()
		defer ks.mu.Unlock()
		return ks.groups["a"].last()
	}

	// Keys 3 and 4: within the first half.
	clk.Advance(20 * time.Minute)
	cur, err := ks.CurrentTokenID("a")
	require.NoError(t, err)
	require.Equal(t, uint32(3), cur)
	settle(t, ks)
	require.Equal(t, writes, st.writes, "within the reservation")
	// Key 5: past half; written with the keys of the time it is written.
	clk.Advance(10 * time.Minute)
	_, err = ks.CurrentTokenID("a")
	require.NoError(t, err)
	settle(t, ks)
	require.Equal(t, uint32(5+4), stored())

	// Keys after 9 are not reserved: refused, nothing changes and no key
	// is handed out, also when asked again within a second.
	st.set(errStore)
	clk.Advance(50 * time.Minute)
	for range 2 {
		_, err = ks.GetSecurityKeys("a", 0, 1)
		require.ErrorIs(t, err, ErrStoreBusy)
		require.Equal(t, ua.StatusBadServerTooBusy, StatusCode(err))
		settle(t, ks)
	}
	require.Equal(t, uint32(5), last())

	// Written: keys up to 10 with the reservation up to 14.
	st.set(nil)
	clk.Advance(time.Second)
	_, err = ks.GetSecurityKeys("a", 0, 1)
	require.ErrorIs(t, err, ErrStoreBusy)
	settle(t, ks)
	k, err := ks.GetSecurityKeys("a", 0, 1)
	require.NoError(t, err)
	require.Equal(t, uint32(9), k.FirstTokenID)
	require.Equal(t, uint32(10+4), stored())

	// A restart starts after 14, 4 more and the KeyLifetimes since the key
	// that was current when the reservation was written: 5.
	ks, err = OpenKeyService(ctx, st, WithClock(clk.Now), WithReservedTokenIDs(4))
	require.NoError(t, err)
	cur, err = ks.CurrentTokenID("a")
	require.NoError(t, err)
	require.Equal(t, uint32(14+4+5), cur)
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
	ks.rand.used.Store(true) // the next lock reads a seed from rnd
	_, err = ks.GetSecurityKeys("a", 0, 0)
	require.ErrorIs(t, err, ua.StatusBadInternalError)
	rnd.fail.Store(false)

	// The write a key change on time starts panics: the KeyService stays
	// as it was.
	st.failNext(func() { panic("store") })
	_, err = ks.GetSecurityKeys("a", 0, 0)
	require.ErrorIs(t, err, ErrStoreBusy)
	settle(t, ks)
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
	require.Equal(t, uint64(MaxReservedTokenIDs), NewKeyService(WithReservedTokenIDs(math.MaxInt)).reserve)
	ks := NewKeyService(WithReservedTokenIDs(3))
	g := &sksGroup{cfg: SecurityGroupConfig{SecurityGroupID: "a"}, entries: []sksKey{{id: 0xFFFFFFFE}}}
	require.Equal(t, uint32(2), ks.reservation(g))
	ks.attempted["a"] = 5
	require.Equal(t, uint32(5), ks.reservation(g), "after an uncertain write")
	ks.attempted["a"] = 0xFFFFFFF0
	require.Equal(t, uint32(2), ks.reservation(g), "an older one")
}
