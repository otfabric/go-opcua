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

// TestKeyService_Tombstone: a SecurityGroup created with the id of one
// removed starts after its reservation while the keys of the removed one may
// be held ((MaxPastKeyCount+MaxFutureKeyCount+1) KeyLifetimes), and at 1
// after that, with and without a store, also after a restart.
func TestKeyService_Tombstone(t *testing.T) {
	ctx := context.Background()
	for _, stored := range []bool{false, true} {
		clk := fakeclock.New(pushStart)
		st := &memStore{}
		open := func() *KeyService {
			t.Helper()
			if !stored {
				return NewKeyService(WithClock(clk.Now), WithReservedTokenIDs(3))
			}
			ks, err := OpenKeyService(ctx, st, WithClock(clk.Now), WithReservedTokenIDs(3))
			require.NoError(t, err)
			return ks
		}
		ks := open()
		require.NoError(t, ks.AddSecurityGroup(storeGroup("a", 2))) // keys 1 to 3; reserved 6
		require.NoError(t, ks.RemoveSecurityGroup("a"))
		if stored {
			groups, _, _ := st.stored()
			require.Equal(t, []StoredGroup{{Config: SecurityGroupConfig{SecurityGroupID: "a"}, LastTokenID: 6,
				RemovedUntil: clk.Now().Add(4 * 10 * time.Minute)}}, groups)
			ks = open()
		}
		require.NoError(t, ks.AddSecurityGroup(storeGroup("a", 2)))
		cur, err := ks.CurrentTokenID("a")
		require.NoError(t, err)
		require.Equal(t, uint32(7), cur, "stored %v", stored)

		// Removed again: the keys 7 to 9 are held until 40 minutes after.
		require.NoError(t, ks.RemoveSecurityGroup("a"))
		clk.Advance(40*time.Minute - time.Nanosecond)
		if stored {
			ks = open()
		}
		require.NoError(t, ks.AddSecurityGroup(storeGroup("b", 0))) // a write
		require.Contains(t, ks.removed, "a")
		clk.Advance(time.Nanosecond)
		require.NoError(t, ks.AddSecurityGroup(storeGroup("a", 2)))
		cur, err = ks.CurrentTokenID("a")
		require.NoError(t, err)
		require.Equal(t, uint32(1), cur, "expired; stored %v", stored)
		if stored {
			groups, _, _ := st.stored()
			for _, g := range groups {
				require.Zero(t, g.RemovedUntil, g.Config.SecurityGroupID)
			}
		}
	}
}

// TestOpenKeyService_Tombstones: a removed SecurityGroup stored twice, or
// with a SecurityGroup of its id, does not open; an expired one is dropped.
func TestOpenKeyService_Tombstones(t *testing.T) {
	ctx := context.Background()
	clk := fakeclock.New(pushStart)
	removed := StoredGroup{Config: SecurityGroupConfig{SecurityGroupID: "a"}, LastTokenID: 9, RemovedUntil: clk.Now().Add(time.Hour)}
	expired := removed
	expired.RemovedUntil = clk.Now()
	live := StoredGroup{Config: storeGroup("a", 0), LastTokenID: 1, Since: clk.Now()}
	for name, groups := range map[string][]StoredGroup{
		"twice": {removed, expired}, "live": {removed, live}, "expired and live": {live, expired},
	} {
		_, err := OpenKeyService(ctx, &memStore{groups: groups}, WithClock(clk.Now))
		require.ErrorIs(t, err, ua.StatusBadNodeIDExists, name)
	}
	st := &memStore{groups: []StoredGroup{expired}}
	ks, err := OpenKeyService(ctx, st, WithClock(clk.Now))
	require.NoError(t, err)
	require.Empty(t, ks.removed)
	groups, _, _ := st.stored()
	require.Empty(t, groups, "written without it")

	// A store that dropped RemovedUntil restores no SecurityGroup.
	dropped := removed
	dropped.RemovedUntil = time.Time{}
	_, err = OpenKeyService(ctx, &memStore{groups: []StoredGroup{dropped}}, WithClock(clk.Now))
	require.Error(t, err)
}

// TestKeysHeld: the time the keys of a removed SecurityGroup may be held,
// bounded.
func TestKeysHeld(t *testing.T) {
	cfg := storeGroup("a", 2)
	require.Equal(t, 40*time.Minute, keysHeld(&cfg))
	cfg.KeyLifetime = maxKeysHeld / 2
	require.Equal(t, maxKeysHeld, keysHeld(&cfg))
}
