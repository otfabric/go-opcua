// SPDX-License-Identifier: MIT

package security

import (
	"context"
	"errors"
	"math"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/fakeclock"
	"github.com/otfabric/go-opcua/ua"
)

// uncertainWrites are the ways a write of a store ends without being known to
// be durable: a panic, runtime.Goexit, or an error. Each happens before or
// after the store holds the write (failNextWith).
var uncertainWrites = []struct {
	name string
	fail func() error
}{
	{"panic", func() error { panic("store bug") }},
	{"Goexit", func() error { runtime.Goexit(); return nil }},
	{"error", func() error { return errStore }},
}

// failed requires that a call whose store write failed the way of kind did not
// return, or returned Bad_InternalError for an error.
func failed(t *testing.T, kind string, f func() error) {
	t.Helper()
	var err error
	returned := returns(t, func() { err = f() })
	if kind != "error" {
		require.False(t, returned)
		return
	}
	require.True(t, returned)
	require.ErrorIs(t, err, ua.StatusBadInternalError)
}

func (ks *KeyService) isBehind() bool {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	return ks.behind
}

func (p *KeyPusher) isBehind() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.behind
}

// snapshot returns a store with what m holds, as found by a restart.
func (m *memStore) snapshot() *memStore {
	g, tg, f := m.stored()
	return &memStore{groups: slices.Clone(g), targets: slices.Clone(tg), folders: slices.Clone(f)}
}

// handedOut returns the SecurityTokenId of the last key of every group that
// GetSecurityKeys hands out now.
func handedOut(t *testing.T, ks *KeyService) map[string]uint32 {
	t.Helper()
	out := map[string]uint32{}
	for _, g := range ks.SecurityGroups() {
		k, err := ks.GetSecurityKeys(g.SecurityGroupID, 0, math.MaxUint32)
		if errors.Is(err, ErrKeysWithdrawn) {
			continue // none handed out
		}
		require.NoError(t, err)
		out[g.SecurityGroupID] = k.FirstTokenID + uint32(len(k.Keys)) - 1
	}
	return out
}

// restartFrom opens a KeyService on what st holds, and requires that every
// group it shares with handed has keys after those handed out.
func restartFrom(t *testing.T, st *memStore, clk *fakeclock.Clock, handed map[string]uint32) *KeyService {
	t.Helper()
	ks, err := OpenKeyService(context.Background(), st.snapshot(), WithClock(clk.Now))
	require.NoError(t, err)
	for id, last := range handed {
		if _, ok := ks.SecurityGroup(id); !ok {
			continue
		}
		cur, err := ks.CurrentTokenID(id)
		require.NoError(t, err)
		require.Greater(t, cur, last, "SecurityGroup %q", id)
	}
	return ks
}

// requireSettled requires that the store holds what ks has.
func requireSettled(t *testing.T, ks *KeyService, st *memStore) {
	t.Helper()
	require.False(t, ks.isBehind())
	ks.mu.Lock()
	want := ks.storedGroups(ks.groups, ks.removed)
	ks.mu.Unlock()
	got, _, _ := st.stored()
	require.Equal(t, want, got)
}

// TestKeyService_StoreUncertain: a write of the SecurityGroups that panics,
// ends the goroutine or fails, before or after the store holds it, leaves the
// KeyService as it was and behind its store. Until the SecurityGroups are
// written again a change that the store refuses is not made; SettleUpdate or
// the next change writes them. A restart from either state the store holds,
// before and after that, gives every group SecurityTokenIds after those handed
// out.
func TestKeyService_StoreUncertain(t *testing.T) {
	modified := storeGroup("a", 2)
	modified.SecurityPolicyURI = PolicyURIAes256CTR
	changes := map[string]func(ks *KeyService) error{
		"add":        func(ks *KeyService) error { return ks.AddSecurityGroup(storeGroup("c", 2)) },
		"remove":     func(ks *KeyService) error { return ks.RemoveSecurityGroup("a") },
		"invalidate": func(ks *KeyService) error { return ks.InvalidateKeys("a") },
		"rotate":     func(ks *KeyService) error { return ks.ForceKeyRotation("a") },
		"update": func(ks *KeyService) error {
			_, err := ks.UpdateConfiguration(nil, ConfigurationUpdate{
				RemoveGroups: []string{"b"}, AddGroups: []SecurityGroupConfig{storeGroup("c", 2)}, ModifyGroups: []SecurityGroupConfig{modified},
			})
			return err
		},
	}
	for _, kind := range uncertainWrites {
		for _, committed := range []bool{false, true} {
			for name, change := range changes {
				for _, settle := range []string{"SettleUpdate", "next change"} {
					t.Run(kind.name+"/"+map[bool]string{false: "not committed", true: "committed"}[committed]+"/"+name+"/"+settle, func(t *testing.T) {
						clk := fakeclock.New(pushStart)
						st := &memStore{}
						ks, err := OpenKeyService(context.Background(), st, WithClock(clk.Now))
						require.NoError(t, err)
						require.NoError(t, ks.AddSecurityGroup(storeGroup("a", 2)))
						require.NoError(t, ks.AddSecurityGroup(storeGroup("b", 2)))
						clk.Advance(15 * time.Minute)
						groups := ks.SecurityGroups()
						token, err := ks.CurrentTokenID("a")
						require.NoError(t, err)
						before := st.snapshot()
						events := 0
						cancel := ks.OnChange(func(GroupEvent) { events++ })
						defer cancel()

						st.failNextWith(kind.fail, committed)
						failed(t, kind.name, func() error { return change(ks) })
						require.Equal(t, groups, ks.SecurityGroups())
						now, err := ks.CurrentTokenID("a")
						if name == "remove" || name == "invalidate" || name == "update" {
							// Withdrawn before the write, whatever its outcome.
							require.ErrorIs(t, err, ErrKeysWithdrawn)
						} else {
							require.NoError(t, err)
							require.Equal(t, token, now)
						}
						require.Zero(t, events)
						require.True(t, ks.isBehind())
						held := st.snapshot()
						if committed {
							require.NotEqual(t, before.groups, held.groups)
						} else {
							require.Equal(t, before.groups, held.groups)
						}

						// Keys are handed out and change meanwhile.
						clk.Advance(25 * time.Minute)
						handed := handedOut(t, ks)
						restarted := restartFrom(t, held, clk, handed)
						if !committed {
							require.Equal(t, groups, restarted.SecurityGroups())
						}

						// Fenced: a change the store refuses is not made.
						st.set(errStore)
						require.ErrorIs(t, ks.AddSecurityGroup(storeGroup("z", 1)), ua.StatusBadInternalError)
						require.ErrorIs(t, ks.SettleUpdate(nil), ua.StatusBadInternalError)
						require.Equal(t, groups, ks.SecurityGroups())
						require.True(t, ks.isBehind())
						st.set(nil)

						if settle == "SettleUpdate" {
							succeeds(t, func() error { return ks.SettleUpdate(nil) })
						} else {
							succeeds(t, func() error { return ks.AddSecurityGroup(storeGroup("z", 1)) })
						}
						requireSettled(t, ks, st)
						restartFrom(t, st, clk, handedOut(t, ks))

						// The change is made by the next call, and is the one the
						// store held.
						succeeds(t, func() error { return change(ks) })
						requireSettled(t, ks, st)
						if committed && settle == "SettleUpdate" {
							require.Equal(t, restarted.SecurityGroups(), ks.SecurityGroups())
						}
						restartFrom(t, st, clk, handedOut(t, ks))
					})
				}
			}
		}
	}
}

// TestKeyService_InvalidatedKeysStayInvalid: keys that InvalidateKeys
// invalidated are not handed out again after a later write fails, after it is
// settled, or after a restart from either state of the store.
func TestKeyService_InvalidatedKeysStayInvalid(t *testing.T) {
	for _, kind := range uncertainWrites {
		for _, committed := range []bool{false, true} {
			clk := fakeclock.New(pushStart)
			st := &memStore{}
			ks, err := OpenKeyService(context.Background(), st, WithClock(clk.Now))
			require.NoError(t, err)
			require.NoError(t, ks.AddSecurityGroup(storeGroup("a", 2)))
			old, err := ks.GetSecurityKeys("a", 0, math.MaxUint32)
			require.NoError(t, err)
			require.NoError(t, ks.InvalidateKeys("a"))
			gone := func(ks *KeyService) {
				t.Helper()
				src, err := ks.KeySource("a")
				require.NoError(t, err)
				for i := range old.Keys {
					_, err := src.KeysForToken(old.FirstTokenID + uint32(i))
					require.ErrorIs(t, err, ErrNoKeys)
				}
			}

			st.failNextWith(kind.fail, committed)
			failed(t, kind.name, func() error { return ks.ForceKeyRotation("a") })
			gone(ks)
			gone(restartFrom(t, st, clk, handedOut(t, ks)))
			succeeds(t, func() error { return ks.SettleUpdate(nil) })
			gone(ks)
			gone(restartFrom(t, st, clk, handedOut(t, ks)))
		}
	}
}

// TestKeyPusher_StoreUncertain: a write of the push targets that panics, ends
// the goroutine or fails, before or after the store holds it, leaves the
// KeyPusher as it was and behind its store, until SettleUpdate or the next
// change writes them. A restart from either state the store holds restores
// that state.
func TestKeyPusher_StoreUncertain(t *testing.T) {
	changes := map[string]func(r *updateRig) error{
		"add":           func(r *updateRig) error { return r.p.AddPushTarget(pushTestTarget("urn:n")) },
		"remove":        func(r *updateRig) error { return r.p.RemovePushTarget("urn:t") },
		"add folder":    func(r *updateRig) error { return r.p.AddFolder("v", "w") },
		"remove folder": func(r *updateRig) error { return r.p.RemoveFolder("x") },
		"connect":       func(r *updateRig) error { _, err := r.p.ConnectSecurityGroup("urn:u", "a"); return err },
		"disconnect":    func(r *updateRig) error { return r.p.DisconnectSecurityGroup("urn:t", "b") },
		"update": func(r *updateRig) error {
			_, err := r.ks.UpdateConfiguration(r.p, ConfigurationUpdate{AddTargets: []StoredTarget{updateTarget("urn:n", "b")}})
			return err
		},
	}
	for _, kind := range uncertainWrites {
		for _, committed := range []bool{false, true} {
			for name, change := range changes {
				for _, settle := range []string{"SettleUpdate", "next change"} {
					t.Run(kind.name+"/"+map[bool]string{false: "not committed", true: "committed"}[committed]+"/"+name+"/"+settle, func(t *testing.T) {
						r := newUpdateRig(t, 1)
						u := pushTestTarget("urn:u")
						u.Folder = []string{"x"}
						require.NoError(t, r.p.AddPushTarget(u))
						_, err := r.p.ConnectSecurityGroup("urn:u", "b")
						require.NoError(t, err)
						r.same()
						_, t0, f0 := r.state()
						before := r.pushed.snapshot()

						r.pushed.failNextWith(kind.fail, committed)
						failed(t, kind.name, func() error { return change(r) })
						_, t1, f1 := r.state()
						require.Equal(t, t0, t1)
						require.Equal(t, f0, f1)
						require.True(t, r.p.isBehind())
						require.False(t, r.ks.isBehind())
						held := r.pushed.snapshot()
						if committed {
							require.NotEqual(t, [2]any{before.targets, before.folders}, [2]any{held.targets, held.folders})
						} else {
							require.Equal(t, [2]any{before.targets, before.folders}, [2]any{held.targets, held.folders})
						}
						// A restart has what the store holds.
						restarted, err := NewKeyPusher(r.ks, KeyPusherConfig{Dial: r.net.dial, Store: held})
						require.NoError(t, err)
						var uris []string
						for _, s := range restarted.PushTargets() {
							uris = append(uris, s.ApplicationURI)
						}
						require.NoError(t, restarted.Close())
						var want []string
						for _, s := range held.targets {
							want = append(want, s.ApplicationURI)
						}
						require.Equal(t, want, uris)

						if settle == "SettleUpdate" {
							succeeds(t, func() error { return r.ks.SettleUpdate(r.p) })
						} else {
							succeeds(t, func() error { return r.p.AddFolder("settled") })
						}
						require.False(t, r.p.isBehind())
						r.same()
						succeeds(t, func() error { return change(r) })
						// A change writes all push targets as the pusher has them.
						succeeds(t, func() error { return r.p.AddFolder("final") })
						r.same()
					})
				}
			}
		}
	}
}

// TestKeyPusher_FencedWhileGroupsUncertain: while the store of the KeyService
// may not hold its SecurityGroups, a push target is connected to one only after
// they are written again; when the store refuses that, nothing is connected.
func TestKeyPusher_FencedWhileGroupsUncertain(t *testing.T) {
	for _, kind := range uncertainWrites {
		for _, committed := range []bool{false, true} {
			r := newUpdateRig(t, 1)
			require.NoError(t, r.p.AddPushTarget(pushTestTarget("urn:u")))
			r.groups.failNextWith(kind.fail, committed)
			failed(t, kind.name, func() error { return r.ks.InvalidateKeys("a") })
			require.True(t, r.ks.isBehind())
			_, t0, _ := r.state()
			targets := r.pushed.snapshot().targets

			r.groups.set(errStore)
			_, err := r.p.ConnectSecurityGroup("urn:u", "a")
			require.ErrorIs(t, err, ua.StatusBadInternalError)
			_, err = r.ks.UpdateConfiguration(r.p, ConfigurationUpdate{AddTargets: []StoredTarget{updateTarget("urn:n", "b")}})
			require.ErrorIs(t, err, ua.StatusBadInternalError)
			_, t1, _ := r.state()
			require.Equal(t, t0, t1)
			require.Equal(t, targets, r.pushed.snapshot().targets)
			require.True(t, r.ks.isBehind())

			r.groups.set(nil)
			_, err = r.p.ConnectSecurityGroup("urn:u", "a")
			require.NoError(t, err)
			require.False(t, r.ks.isBehind())
			r.same()
		}
	}
}

// TestNewKeyPusher_StoreFails: a store that panics or ends the goroutine while
// NewKeyPusher restores it leaves no function registered with the KeyService.
func TestNewKeyPusher_StoreFails(t *testing.T) {
	for _, f := range storeFailures {
		t.Run(f.name, func(t *testing.T) {
			ks := NewKeyService()
			// A stale connection, which restore writes away.
			st := &memStore{targets: []StoredTarget{{PushTarget: pushTestTarget("urn:t"), SecurityGroups: []string{"gone"}}}}
			st.failNext(f.fail)
			require.False(t, returns(t, func() {
				_, _ = NewKeyPusher(ks, KeyPusherConfig{Dial: (&fakePushNet{}).dial, Store: st})
			}))
			ks.mu.Lock()
			defer ks.mu.Unlock()
			require.Empty(t, ks.listeners)
			require.Empty(t, ks.rekeyed)
		})
	}
}
