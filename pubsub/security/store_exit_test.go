// SPDX-License-Identifier: MIT

package security

import (
	"context"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/fakeclock"
)

// storeFailures are the ways a call of a store ends without returning.
var storeFailures = []struct {
	name string
	fail func()
}{
	{"panic", func() { panic("store bug") }},
	{"Goexit", runtime.Goexit},
}

// returns runs f on a goroutine of its own and reports whether it returned;
// a panic of f is recovered. A lock that a failure left held blocks f: t
// fails when f does not end in time.
func returns(t *testing.T, f func()) bool {
	t.Helper()
	done := make(chan bool, 1)
	go func() {
		returned := false
		defer func() {
			_ = recover()
			done <- returned
		}()
		f()
		returned = true
	}()
	select {
	case r := <-done:
		return r
	case <-time.After(10 * time.Second):
		t.Fatal("the call blocked: a lock was left held")
		return false
	}
}

// succeeds requires that f returns, without an error.
func succeeds(t *testing.T, f func() error) {
	t.Helper()
	var err error
	require.True(t, returns(t, func() { err = f() }))
	require.NoError(t, err)
}

// TestKeyService_StoreFails: a store of OpenKeyService that panics or ends the
// goroutine (runtime.Goexit) leaves no lock held and changes nothing; the
// change is made by the next call.
func TestKeyService_StoreFails(t *testing.T) {
	for _, f := range storeFailures {
		for name, change := range map[string]func(ks *KeyService) error{
			"add":        func(ks *KeyService) error { return ks.AddSecurityGroup(storeGroup("c", 1)) },
			"remove":     func(ks *KeyService) error { return ks.RemoveSecurityGroup("a") },
			"invalidate": func(ks *KeyService) error { return ks.InvalidateKeys("a") },
			"rotate":     func(ks *KeyService) error { return ks.ForceKeyRotation("a") },
			"update": func(ks *KeyService) error {
				_, err := ks.UpdateConfiguration(nil, ConfigurationUpdate{RemoveGroups: []string{"b"}, AddGroups: []SecurityGroupConfig{storeGroup("c", 1)}})
				return err
			},
		} {
			t.Run(f.name+"/"+name, func(t *testing.T) {
				st := &memStore{}
				ks, err := OpenKeyService(context.Background(), st, WithClock(fakeclock.New(pushStart).Now))
				require.NoError(t, err)
				require.NoError(t, ks.AddSecurityGroup(storeGroup("a", 1)))
				require.NoError(t, ks.AddSecurityGroup(storeGroup("b", 1)))
				groups := ks.SecurityGroups()
				token, err := ks.CurrentTokenID("a")
				require.NoError(t, err)
				events := 0
				cancel := ks.OnChange(func(GroupEvent) { events++ })
				defer cancel()

				st.failNext(f.fail)
				require.False(t, returns(t, func() { _ = change(ks) }))
				require.Equal(t, groups, ks.SecurityGroups())
				now, err := ks.CurrentTokenID("a")
				if name == "remove" || name == "invalidate" {
					require.ErrorIs(t, err, ErrKeysWithdrawn, "withdrawn before the write")
				} else {
					require.NoError(t, err)
					require.Equal(t, token, now)
				}
				require.Zero(t, events)

				succeeds(t, func() error { return change(ks) })
				succeeds(t, func() error { return ks.SettleUpdate(nil) })
				stored, _, _ := st.stored()
				var configs []SecurityGroupConfig
				for _, g := range stored {
					if g.RemovedUntil.IsZero() {
						configs = append(configs, g.Config)
					}
				}
				require.Equal(t, ks.SecurityGroups(), configs)
			})
		}
	}
}

// TestKeyPusher_StoreFails: a store of a KeyPusher that panics or ends the
// goroutine leaves no lock held and changes nothing; the change is made by the
// next call, and SettleUpdate writes what a store may have missed.
func TestKeyPusher_StoreFails(t *testing.T) {
	for _, f := range storeFailures {
		for name, change := range map[string]func(r *updateRig) error{
			"add":           func(r *updateRig) error { return r.p.AddPushTarget(pushTestTarget("urn:n")) },
			"remove":        func(r *updateRig) error { return r.p.RemovePushTarget("urn:t") },
			"add folder":    func(r *updateRig) error { return r.p.AddFolder("v", "w") },
			"remove folder": func(r *updateRig) error { return r.p.RemoveFolder("x") },
			"connect":       func(r *updateRig) error { _, err := r.p.ConnectSecurityGroup("urn:u", "a"); return err },
			"disconnect":    func(r *updateRig) error { return r.p.DisconnectSecurityGroup("urn:t", "b") },
			"update": func(r *updateRig) error {
				_, err := r.ks.UpdateConfiguration(r.p, ConfigurationUpdate{RemoveGroups: []string{"a"}, AddTargets: []StoredTarget{updateTarget("urn:n", "b")}})
				return err
			},
		} {
			t.Run(f.name+"/"+name, func(t *testing.T) {
				r := newUpdateRig(t, 1)
				u := pushTestTarget("urn:u")
				u.Folder = []string{"x"}
				require.NoError(t, r.p.AddPushTarget(u))
				_, err := r.p.ConnectSecurityGroup("urn:u", "b")
				require.NoError(t, err)
				r.same()
				g0, t0, f0 := r.state()

				r.pushed.failNext(f.fail)
				require.False(t, returns(t, func() { _ = change(r) }))
				g1, t1, f1 := r.state()
				require.Equal(t, g0, g1)
				require.Equal(t, t0, t1)
				require.Equal(t, f0, f1)
				require.Empty(t, r.takeEvents())

				succeeds(t, func() error { return change(r) })
				succeeds(t, func() error { return r.ks.SettleUpdate(r.p) })
				// A change writes all push targets as the pusher has them.
				succeeds(t, func() error { return r.p.AddFolder("settled") })
				r.same()
			})
		}
	}
}

// TestKeyPusher_StoreFailsFollowingGroups: a store that panics or ends the
// goroutine while the KeyPusher follows the removal or addition of a
// SecurityGroup leaves no lock held, and the store is written again.
func TestKeyPusher_StoreFailsFollowingGroups(t *testing.T) {
	for _, f := range storeFailures {
		t.Run(f.name, func(t *testing.T) {
			r := newUpdateRig(t, 1)
			r.pushed.failNext(f.fail)
			// The group is removed; the pusher that follows it fails to store.
			returns(t, func() { _ = r.ks.RemoveSecurityGroup("a") })
			require.Equal(t, []string{"b"}, r.connected("urn:t"))
			// The next addition writes the store again, and fails too.
			r.pushed.failNext(f.fail)
			returns(t, func() { _ = r.ks.AddSecurityGroup(storeGroup("c", 1)) })
			succeeds(t, func() error { return r.p.AddFolder("v") })
			succeeds(t, func() error { return r.ks.SettleUpdate(r.p) })
			r.same()
		})
	}
}

// TestUpdateConfiguration_UndoStoreFails: the undo of an update whose store
// panics or ends the goroutine leaves no lock held and changes nothing; the
// next undo makes it.
func TestUpdateConfiguration_UndoStoreFails(t *testing.T) {
	for _, f := range storeFailures {
		t.Run(f.name, func(t *testing.T) {
			r := newUpdateRig(t, 1)
			undo, err := r.ks.UpdateConfiguration(r.p, ConfigurationUpdate{AddTargets: []StoredTarget{updateTarget("urn:n", "b")}})
			require.NoError(t, err)
			g0, t0, _ := r.state()
			r.pushed.failNext(f.fail)
			require.False(t, returns(t, func() { _ = undo() }))
			g1, t1, _ := r.state()
			require.Equal(t, g0, g1)
			require.Equal(t, t0, t1)
			succeeds(t, undo)
			_, ok := r.p.PushTarget("urn:n")
			require.False(t, ok)
			succeeds(t, func() error { return r.ks.SettleUpdate(r.p) })
			r.same()
		})
	}
}
