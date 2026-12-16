// SPDX-License-Identifier: MIT

package security

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/fakeclock"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
)

// memStore is a SecurityGroupStore and PushTargetStore in memory.
type memStore struct {
	mu      sync.Mutex
	groups  []StoredGroup
	targets []StoredTarget
	folders [][]string
	err     error // of the next calls
	writes  int
	// fail, if not nil, is called by the next write, which it ends: it
	// panics, ends the goroutine (runtime.Goexit) or returns an error. With
	// failCommitted the write is made before.
	fail          func() error
	failCommitted bool
}

// failNext makes the next write call f, which does not return, before it
// writes.
func (m *memStore) failNext(f func()) {
	m.failNextWith(func() error { f(); return errStore }, false)
}

// failNextWith makes the next write call f, after it is made with committed.
func (m *memStore) failNextWith(f func() error, committed bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.fail, m.failCommitted = f, committed
}

// failing calls the function of failNext once, after commit with
// failCommitted; failed reports whether it did. m.mu is held.
func (m *memStore) failing(commit func()) (failed bool, err error) {
	f := m.fail
	if f == nil {
		return false, nil
	}
	m.fail = nil
	if m.failCommitted {
		commit()
	}
	return true, f()
}

var errStore = errors.New("store: no")

func (m *memStore) set(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.err = err
}

func (m *memStore) LoadSecurityGroups(context.Context) ([]StoredGroup, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.groups, m.err
}

func (m *memStore) StoreSecurityGroups(_ context.Context, groups []StoredGroup) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	commit := func() {
		m.writes++
		m.groups = groups
	}
	if failed, err := m.failing(commit); failed {
		return err
	}
	if m.err != nil {
		return m.err
	}
	commit()
	return nil
}

func (m *memStore) LoadPushTargets(context.Context) ([]StoredTarget, [][]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.targets, m.folders, m.err
}

func (m *memStore) StorePushTargets(_ context.Context, targets []StoredTarget, folders [][]string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	commit := func() {
		m.writes++
		m.targets, m.folders = targets, slices.Clone(folders)
	}
	if failed, err := m.failing(commit); failed {
		return err
	}
	if m.err != nil {
		return m.err
	}
	commit()
	return nil
}

func (m *memStore) stored() ([]StoredGroup, []StoredTarget, [][]string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.groups, m.targets, m.folders
}

func storeGroup(id string, future uint32) SecurityGroupConfig {
	return SecurityGroupConfig{SecurityGroupID: id, SecurityPolicyURI: PolicyURIAes128CTR, KeyLifetime: 10 * time.Minute,
		MaxFutureKeyCount: future, MaxPastKeyCount: 1, SecurityGroupFolder: []string{"f"}}
}

// TestOpenKeyService: the SecurityGroups are those of the store after a
// restart, with new keys and SecurityTokenIds after every one the group had
// (OPC 10000-14 §8.3.2, §8.4.2), and a change the store refuses is not made.
func TestOpenKeyService(t *testing.T) {
	ctx := context.Background()
	clk := fakeclock.New(pushStart)
	st := &memStore{}
	_, err := OpenKeyService(ctx, nil)
	require.Error(t, err)
	open := func() *KeyService {
		t.Helper()
		ks, err := OpenKeyService(ctx, st, WithClock(clk.Now))
		require.NoError(t, err)
		return ks
	}
	keys := func(ks *KeyService, id string) *SecurityKeys {
		t.Helper()
		k, err := ks.GetSecurityKeys(id, 0, 100)
		require.NoError(t, err)
		return k
	}
	ks := open()
	require.Zero(t, st.writes, "an empty store is not written")
	require.NoError(t, ks.AddSecurityGroup(storeGroup("b", 0)))
	require.NoError(t, ks.AddSecurityGroup(storeGroup("a", 2)))
	require.ErrorIs(t, ks.AddSecurityGroup(storeGroup("a", 2)), ua.StatusBadNodeIDExists)
	before := keys(ks, "a")
	require.Equal(t, uint32(1), before.FirstTokenID)
	require.Len(t, before.Keys, 3)

	// Restarted at once: beyond the reservation (the last key 3 and 64), 64
	// more and 1.
	ks = open()
	require.Equal(t, []SecurityGroupConfig{storeGroup("a", 2), storeGroup("b", 0)}, ks.SecurityGroups())
	k := keys(ks, "a")
	require.Equal(t, uint32(3+64+64+1), k.FirstTokenID)
	require.Len(t, k.Keys, 3)
	for _, old := range before.Keys {
		for _, n := range k.Keys {
			require.NotEqual(t, old, n)
		}
	}
	require.Equal(t, uint32(1+64+64+1), keys(ks, "b").FirstTokenID)

	// 3 KeyLifetimes elapse: after the reservation of the keys 132 to 134,
	// 64 more and 3.
	clk.Advance(30*time.Minute + time.Second)
	ks = open()
	k = keys(ks, "a")
	require.Equal(t, uint32(134+64+64+3), k.FirstTokenID)
	require.Equal(t, 10*time.Minute, k.TimeToNextKey)
	// A clock that was set back repeats no SecurityTokenId.
	clk.Advance(-time.Hour)
	ks = open()
	require.Equal(t, uint32(267+64+64+1), keys(ks, "a").FirstTokenID)

	// Invalidated and rotated keys count.
	require.NoError(t, ks.InvalidateKeys("a")) // 399 to 401
	require.NoError(t, ks.ForceKeyRotation("a"))
	require.Equal(t, uint32(400), keys(ks, "a").FirstTokenID)
	ks = open()
	require.Equal(t, uint32(402+64+64+1), keys(ks, "a").FirstTokenID)

	// Refused by the store: nothing changes.
	groups, _, _ := st.stored()
	st.set(errStore)
	want := ks.SecurityGroups()
	events := 0
	defer ks.OnChange(func(GroupEvent) { events++ })()
	defer ks.onRekey(func(string) { events++ })()
	for name, change := range map[string]func() error{
		"add":        func() error { return ks.AddSecurityGroup(storeGroup("c", 1)) },
		"remove":     func() error { return ks.RemoveSecurityGroup("a") },
		"invalidate": func() error { return ks.InvalidateKeys("a") },
		"rotate":     func() error { return ks.ForceKeyRotation("a") },
	} {
		err := change()
		if name == "rotate" && errors.Is(err, ErrKeysWithdrawn) {
			continue // after the refused removal or invalidation
		}
		require.ErrorIs(t, err, errStore, name)
		require.Equal(t, ua.StatusBadInternalError, StatusCode(err), name)
	}
	require.Zero(t, events)
	require.Equal(t, want, ks.SecurityGroups())
	_, err = ks.GetSecurityKeys("a", 0, 0)
	require.ErrorIs(t, err, ErrKeysWithdrawn, "by the refused removal or invalidation")
	_, err = OpenKeyService(ctx, st)
	require.ErrorIs(t, err, errStore)

	// Removed for good.
	st.set(nil)
	require.NoError(t, ks.RemoveSecurityGroup("a"))
	ks = open()
	require.Equal(t, []SecurityGroupConfig{storeGroup("b", 0)}, ks.SecurityGroups())

	// What cannot be restored fails, and so does a store that cannot be
	// written.
	bad := groups[0]
	bad.Config.KeyLifetime = 0
	for name, gs := range map[string][]StoredGroup{"invalid": {bad}, "twice": {groups[0], groups[0]}} {
		_, err := OpenKeyService(ctx, &memStore{groups: gs})
		require.Error(t, err, name)
	}
	_, err = OpenKeyService(ctx, &readOnlyStore{memStore{groups: groups}})
	require.ErrorIs(t, err, errStore)

	// A SecurityGroup whose SecurityTokenIds would pass a full cycle is not
	// restored.
	fast := groups[0]
	fast.Config.KeyLifetime = time.Millisecond
	fast.Since = clk.Now()
	clk.Advance(time.Duration(1<<32-1-64-3) * time.Millisecond) // and its 3 keys
	_, err = OpenKeyService(ctx, &memStore{groups: []StoredGroup{fast}}, WithClock(clk.Now))
	require.ErrorIs(t, err, ua.StatusBadInvalidState)
	clk.Advance(-time.Millisecond)
	_, err = OpenKeyService(ctx, &memStore{groups: []StoredGroup{fast}}, WithClock(clk.Now))
	require.NoError(t, err, "one KeyLifetime less")
}

// readOnlyStore is a store that cannot be written.
type readOnlyStore struct{ memStore }

func (*readOnlyStore) StoreSecurityGroups(context.Context, []StoredGroup) error { return errStore }

// TestKeyPusher_Store: the push targets, their folders and the SecurityGroups
// connected to them survive a restart, with a push at once (OPC 10000-14
// §8.6.2: "The first push is started at the time a SecurityGroup is
// assigned"), and a change the store refuses is not made.
func TestKeyPusher_Store(t *testing.T) {
	clk := fakeclock.New(pushStart)
	net := &fakePushNet{clk: clk}
	st := &memStore{}
	ks := NewKeyService(WithClock(clk.Now))
	for _, g := range []string{"a", "b"} {
		require.NoError(t, ks.AddSecurityGroup(storeGroup(g, 2)))
	}
	var mu sync.Mutex
	var failed []error
	open := func() *KeyPusher {
		t.Helper()
		p, err := NewKeyPusher(ks, KeyPusherConfig{Dial: net.dial, Store: st, OnError: func(uri, g string, err error) {
			mu.Lock()
			defer mu.Unlock()
			require.Empty(t, uri)
			failed = append(failed, err)
		}})
		require.NoError(t, err)
		cleanup.Register(t, func() { _ = p.Close() })
		return p
	}
	p := open()
	t1 := pushTestTarget("urn:t1")
	t1.Folder = []string{"x", "y"}
	require.NoError(t, p.AddPushTarget(t1))
	require.NoError(t, p.AddPushTarget(pushTestTarget("urn:t2")))
	require.NoError(t, p.AddPushTarget(pushTestTarget("urn:t3")))
	require.NoError(t, p.AddFolder("z", "w"))
	for _, g := range []string{"a", "b"} {
		_, err := p.ConnectSecurityGroup("urn:t1", g)
		require.NoError(t, err)
		_, err = p.ConnectSecurityGroup("urn:t2", g)
		require.NoError(t, err)
	}
	require.NoError(t, p.DisconnectSecurityGroup("urn:t1", "a"))
	require.NoError(t, p.RemovePushTarget("urn:t3"))
	n := st.writes
	require.NoError(t, p.DisconnectSecurityGroup("urn:t1", "a"))
	_, err := p.ConnectSecurityGroup("urn:t1", "b")
	require.NoError(t, err)
	require.Equal(t, n, st.writes, "nothing changed")
	require.NoError(t, p.Close())
	want := map[string][]string{"urn:t1": {"b"}, "urn:t2": {"a", "b"}}
	groupsOf := func(p *KeyPusher) map[string][]string {
		m := map[string][]string{}
		for _, s := range p.PushTargets() {
			m[s.ApplicationURI] = s.SecurityGroups
		}
		return m
	}

	before := len(net.pushes())
	p = open()
	require.Equal(t, want, groupsOf(p))
	folders := [][]string{{"x"}, {"x", "y"}, {"z"}, {"z", "w"}}
	require.Equal(t, folders, p.Folders())
	s, ok := p.PushTarget("urn:t1")
	require.True(t, ok)
	require.Equal(t, t1.Folder, s.Folder)
	require.Equal(t, ua.UserTokenTypeAnonymous, s.UserTokenType.TokenType)
	for end := time.Now().Add(20 * time.Second); len(net.pushes()) < before+3; time.Sleep(time.Millisecond) {
		require.False(t, time.Now().After(end), "3 pushes")
	}

	// Refused by the store: nothing changes.
	st.set(errStore)
	for name, change := range map[string]func() error{
		"add":           func() error { return p.AddPushTarget(pushTestTarget("urn:t4")) },
		"remove":        func() error { return p.RemovePushTarget("urn:t1") },
		"add folder":    func() error { return p.AddFolder("v") },
		"remove folder": func() error { return p.RemoveFolder("x") },
		"connect":       func() error { _, err := p.ConnectSecurityGroup("urn:t1", "a"); return err },
		"disconnect":    func() error { return p.DisconnectSecurityGroup("urn:t1", "b") },
	} {
		err := change()
		require.ErrorIs(t, err, errStore, name)
		require.Equal(t, ua.StatusBadInternalError, StatusCode(err), name)
	}
	require.Equal(t, want, groupsOf(p))
	require.Equal(t, folders, p.Folders())
	// The store keeps a SecurityGroup that is removed, and the next change
	// forgets it.
	require.NoError(t, ks.RemoveSecurityGroup("a"))
	require.Eventually(t, func() bool { mu.Lock(); defer mu.Unlock(); return len(failed) == 1 }, 10*time.Second, time.Millisecond, "OnError, on the lane")
	mu.Lock()
	require.Len(t, failed, 1)
	require.ErrorIs(t, failed[0], errStore)
	mu.Unlock()
	require.Equal(t, []string{"b"}, groupsOf(p)["urn:t2"])
	_, targets, _ := st.stored()
	require.Equal(t, []string{"a", "b"}, targets[1].SecurityGroups)
	st.set(nil)
	require.NoError(t, p.Close())
	before = len(net.pushes())
	p = open() // "a" is not in the KeyService
	require.Equal(t, []string{"b"}, groupsOf(p)["urn:t2"])
	_, targets, _ = st.stored()
	require.Equal(t, []string{"b"}, targets[1].SecurityGroups, "forgotten at the start")
	// Before "b" is removed, or its push fails.
	for end := time.Now().Add(20 * time.Second); len(net.pushes()) < before+2; time.Sleep(time.Millisecond) {
		require.False(t, time.Now().After(end), "2 pushes")
	}

	// The removal of a folder removes what is in it.
	require.NoError(t, p.RemoveFolder("x"))
	_, targets, stored := st.stored()
	require.Len(t, targets, 1)
	require.Equal(t, [][]string{{"z"}, {"z", "w"}}, stored)
	require.Equal(t, []string{"b"}, targets[0].SecurityGroups, "forgotten with the change")
	// A removed group that the store forgets.
	require.NoError(t, ks.RemoveSecurityGroup("b"))
	_, targets, _ = st.stored()
	require.Empty(t, targets[0].SecurityGroups)
	require.NoError(t, p.Close())

	// What cannot be restored fails.
	invalid := pushTestTarget("urn:i")
	invalid.RequestedKeyCount = 1
	ok1 := StoredTarget{PushTarget: pushTestTarget("urn:i")}
	for name, st := range map[string]*memStore{
		"load":         {err: errStore},
		"target":       {targets: []StoredTarget{{PushTarget: invalid}}},
		"twice":        {targets: []StoredTarget{ok1, ok1}},
		"folder":       {folders: [][]string{{""}}},
		"empty folder": {folders: [][]string{{}}},
	} {
		_, err := NewKeyPusher(ks, KeyPusherConfig{Dial: net.dial, Store: st})
		require.Error(t, err, name)
	}
}

// readOnlyTargets is a PushTargetStore that cannot be written.
type readOnlyTargets struct{ memStore }

func (*readOnlyTargets) StorePushTargets(context.Context, []StoredTarget, [][]string) error {
	return errStore
}

// TestKeyPusher_StaleConnection: the store forgets a SecurityGroup that was
// removed at the next start, or when one with its id is added before that; the
// new one is not connected.
func TestKeyPusher_StaleConnection(t *testing.T) {
	for name, again := range map[string]func(t *testing.T, ks *KeyService, st *memStore, open func() *KeyPusher, p *KeyPusher){
		"added after a start": func(t *testing.T, ks *KeyService, st *memStore, open func() *KeyPusher, p *KeyPusher) {
			st.set(nil)
			require.NoError(t, p.Close())
			require.NoError(t, open().Close())
			require.NoError(t, ks.AddSecurityGroup(storeGroup("a", 2)))
		},
		"added before a start": func(t *testing.T, ks *KeyService, st *memStore, open func() *KeyPusher, p *KeyPusher) {
			require.NoError(t, ks.AddSecurityGroup(storeGroup("b", 2))) // refused once more
			st.set(nil)
			require.NoError(t, ks.AddSecurityGroup(storeGroup("a", 2)))
			require.NoError(t, p.Close())
		},
	} {
		t.Run(name, func(t *testing.T) {
			clk := fakeclock.New(pushStart)
			net := &fakePushNet{clk: clk}
			st := &memStore{}
			ks := NewKeyService(WithClock(clk.Now))
			require.NoError(t, ks.AddSecurityGroup(storeGroup("a", 2)))
			open := func() *KeyPusher {
				p, err := NewKeyPusher(ks, KeyPusherConfig{Dial: net.dial, Store: st})
				require.NoError(t, err)
				cleanup.Register(t, func() { _ = p.Close() })
				return p
			}
			p := open()
			require.NoError(t, p.AddPushTarget(pushTestTarget("urn:t")))
			_, err := p.ConnectSecurityGroup("urn:t", "a")
			require.NoError(t, err)
			st.set(errStore)
			require.NoError(t, ks.RemoveSecurityGroup("a"))
			again(t, ks, st, open, p)
			before := len(net.pushes())
			p = open()
			s, ok := p.PushTarget("urn:t")
			require.True(t, ok)
			require.Empty(t, s.SecurityGroups)
			_, targets, _ := st.stored()
			require.Empty(t, targets[0].SecurityGroups)
			require.Len(t, net.pushes(), before)
		})
	}
	// A store that cannot forget it fails the start.
	st := &readOnlyTargets{memStore{targets: []StoredTarget{{PushTarget: pushTestTarget("urn:t"), SecurityGroups: []string{"a"}}}}}
	_, err := NewKeyPusher(NewKeyService(), KeyPusherConfig{Dial: (&fakePushNet{}).dial, Store: st})
	require.ErrorIs(t, err, errStore)
	require.Equal(t, ua.StatusBadInternalError, StatusCode(err))
}

// TestKeyPusher_OtherInstance: a SecurityGroup that was removed and added again
// while there was no KeyPusher is another one: no push target is connected to it.
// One that was modified, or restored with the SKS, is the same.
func TestKeyPusher_OtherInstance(t *testing.T) {
	ctx := context.Background()
	clk := fakeclock.New(pushStart)
	net := &fakePushNet{clk: clk}
	groups, targets := &memStore{}, &memStore{}
	var ks *KeyService
	openService := func() {
		var err error
		ks, err = OpenKeyService(ctx, groups, WithClock(clk.Now))
		require.NoError(t, err)
	}
	var p *KeyPusher
	connected := func() []string {
		var err error
		p, err = NewKeyPusher(ks, KeyPusherConfig{Dial: net.dial, Store: targets})
		require.NoError(t, err)
		cleanup.Register(t, func() { _ = p.Close() })
		s, ok := p.PushTarget("urn:t")
		require.True(t, ok)
		return s.SecurityGroups
	}
	openService()
	for _, id := range []string{"a", "b", "c"} {
		require.NoError(t, ks.AddSecurityGroup(storeGroup(id, 2)))
	}
	var err error
	p, err = NewKeyPusher(ks, KeyPusherConfig{Dial: net.dial, Store: targets})
	require.NoError(t, err)
	require.NoError(t, p.AddPushTarget(pushTestTarget("urn:t")))
	for _, id := range []string{"a", "b", "c"} {
		_, err = p.ConnectSecurityGroup("urn:t", id)
		require.NoError(t, err)
	}
	require.NoError(t, p.Close())

	openService()
	modified := storeGroup("b", 2)
	modified.KeyLifetime *= 2
	_, err = ks.UpdateConfiguration(nil, ConfigurationUpdate{ModifyGroups: []SecurityGroupConfig{modified}})
	require.NoError(t, err)
	require.Equal(t, []string{"a", "b", "c"}, connected())
	require.NoError(t, p.Close())

	require.NoError(t, ks.RemoveSecurityGroup("a"))
	require.NoError(t, ks.AddSecurityGroup(storeGroup("a", 2)))
	_, err = ks.UpdateConfiguration(nil, ConfigurationUpdate{RemoveGroups: []string{"c"}, AddGroups: []SecurityGroupConfig{storeGroup("c", 2)}})
	require.NoError(t, err)
	require.NoError(t, ks.InvalidateKeys("b"))
	openService()
	require.Equal(t, []string{"b"}, connected())
	_, stored, _ := targets.stored()
	require.Equal(t, []string{"b"}, stored[0].SecurityGroups)
	require.Len(t, stored[0].Instances, 1)
	require.NoError(t, p.Close())

	// A removal that is undone brings back the same one.
	undo, err := ks.UpdateConfiguration(nil, ConfigurationUpdate{RemoveGroups: []string{"b"}})
	require.NoError(t, err)
	require.NoError(t, undo())
	require.Equal(t, []string{"b"}, connected())
	require.NoError(t, p.Close())

	// A store that does not keep the instances.
	targets.targets[0].Instances = nil
	targets.targets[0].SecurityGroups = []string{"a", "b", "d"}
	require.Equal(t, []string{"a", "b"}, connected())
	_, ok := ks.instanceOf("d")
	require.False(t, ok)
	require.NoError(t, p.Close())

	// SecurityGroups without instances are the same until one is added again.
	for i := range groups.groups {
		groups.groups[i].Instance = ""
	}
	targets.targets[0].Instances = map[string]string{"a": "", "b": ""}
	openService()
	require.Equal(t, []string{"a", "b"}, connected())
	require.NoError(t, p.Close())
	require.NoError(t, ks.RemoveSecurityGroup("a"))
	require.NoError(t, ks.AddSecurityGroup(storeGroup("a", 2)))
	require.Equal(t, []string{"b"}, connected())
}
