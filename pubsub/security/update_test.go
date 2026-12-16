// SPDX-License-Identifier: MIT

package security

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/fakeclock"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
)

// updateRig is a KeyService with the SecurityGroups a and b, and a KeyPusher
// with the target urn:t of both, in stores.
type updateRig struct {
	*testing.T
	clk    *fakeclock.Clock
	groups *memStore
	pushed *memStore
	ks     *KeyService
	p      *KeyPusher
	net    *fakePushNet

	mu     sync.Mutex
	events []string
}

func newUpdateRig(t *testing.T, future uint32, opts ...Option) *updateRig {
	t.Helper()
	r := &updateRig{T: t, clk: fakeclock.New(pushStart), groups: &memStore{}, pushed: &memStore{}}
	r.net = &fakePushNet{clk: r.clk}
	var err error
	r.ks, err = OpenKeyService(context.Background(), r.groups, append(opts, WithClock(r.clk.Now))...)
	require.NoError(t, err)
	require.NoError(t, r.ks.AddSecurityGroup(storeGroup("a", future)))
	require.NoError(t, r.ks.AddSecurityGroup(storeGroup("b", future)))
	r.p, err = NewKeyPusher(r.ks, KeyPusherConfig{Dial: r.net.dial, Store: r.pushed})
	require.NoError(t, err)
	cleanup.Register(t, func() { require.NoError(t, r.p.Close()) })
	r.p.after = r.clk.AfterFunc
	require.NoError(t, r.p.AddPushTarget(pushTestTarget("urn:t")))
	for _, g := range []string{"a", "b"} {
		_, err := r.p.ConnectSecurityGroup("urn:t", g)
		require.NoError(t, err)
	}
	r.awaitPushed("urn:t/a/1", "urn:t/b/1")
	r.ks.OnChange(func(ev GroupEvent) {
		what := "-"
		if ev.Modified {
			what = "~"
		} else if ev.Added {
			what = "+"
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		r.events = append(r.events, what+ev.Config.SecurityGroupID)
	})
	return r
}

// awaitPushed waits until every target/group/token was pushed.
func (r *updateRig) awaitPushed(want ...string) {
	r.Helper()
	require.Eventually(r, func() bool {
		got := map[string]bool{}
		for _, p := range r.net.pushes() {
			got[p.target+"/"+p.group+"/"+strconv.Itoa(int(p.keys.FirstTokenID))] = true
		}
		return !slices.ContainsFunc(want, func(w string) bool { return !got[w] })
	}, 10*time.Second, time.Millisecond, "%v", want)
}

func (r *updateRig) takeEvents() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := r.events
	r.events = nil
	return out
}

func (r *updateRig) token(id string) uint32 {
	r.Helper()
	k, err := r.ks.GetSecurityKeys(id, 0, 0)
	require.NoError(r, err)
	return k.FirstTokenID
}

func (r *updateRig) connected(uri string) []string {
	s, _ := r.p.PushTarget(uri)
	return s.SecurityGroups
}

// same requires that the stores hold what the KeyService and the pusher have.
func (r *updateRig) same() {
	r.Helper()
	groups, targets, folders := r.state()
	sg, _, _ := r.groups.stored()
	_, st, sf := r.pushed.stored()
	var ids []SecurityGroupConfig
	for _, g := range sg {
		if g.RemovedUntil.IsZero() {
			ids = append(ids, g.Config)
		}
	}
	require.Equal(r, groups, ids)
	require.Equal(r, targets, st)
	require.Equal(r, folders, append([][]string(nil), sf...))
}

func (r *updateRig) state() ([]SecurityGroupConfig, []StoredTarget, [][]string) {
	var targets []StoredTarget
	for _, s := range r.p.PushTargets() {
		x := StoredTarget{PushTarget: s.PushTarget, SecurityGroups: s.SecurityGroups, Instances: map[string]string{}}
		for _, id := range s.SecurityGroups {
			instance, ok := r.ks.instanceOf(id)
			require.True(r, ok)
			require.NotEmpty(r, instance)
			x.Instances[id] = instance
		}
		targets = append(targets, x)
	}
	return r.ks.SecurityGroups(), targets, append([][]string(nil), r.p.Folders()...)
}

func updateTarget(uri string, groups ...string) StoredTarget {
	return StoredTarget{PushTarget: pushTestTarget(uri), SecurityGroups: groups}
}

// TestUpdateConfiguration: additions, modifications and removals are made as
// one (OPC 10000-14 §9.1.2), the removals first, with one write of each store,
// and are undone as one.
func TestUpdateConfiguration(t *testing.T) {
	r := newUpdateRig(t, 2)
	g0, t0, f0 := r.state()
	gw, tw := r.groups.writes, r.pushed.writes
	c := storeGroup("c", 0)
	modified := storeGroup("b", 2)
	modified.SecurityPolicyURI = PolicyURIAes256CTR
	other := updateTarget("urn:t2", "c", "b", "c")
	other.Folder = []string{"x", "y"}
	undo, err := r.ks.UpdateConfiguration(r.p, ConfigurationUpdate{
		RemoveGroups: []string{"a"},
		AddGroups:    []SecurityGroupConfig{c},
		ModifyGroups: []SecurityGroupConfig{modified},
		AddTargets:   []StoredTarget{other},
	})
	require.NoError(t, err)
	require.Equal(t, gw+1, r.groups.writes)
	require.Equal(t, tw+1, r.pushed.writes)
	require.Equal(t, []string{"-a", "~b", "+c"}, r.takeEvents())
	require.Equal(t, []SecurityGroupConfig{modified, c}, r.ks.SecurityGroups())
	require.Equal(t, []string{"b"}, r.connected("urn:t"))
	require.Equal(t, []string{"b", "c"}, r.connected("urn:t2"))
	require.Equal(t, [][]string{{"x"}, {"x", "y"}}, r.p.Folders())
	// §6.2.12.2, §8.4.2: another SecurityPolicyUri invalidates the keys 1 to
	// 3; §8.6.2: the first push is at the assignment.
	r.awaitPushed("urn:t/b/4", "urn:t2/b/4", "urn:t2/c/1")
	r.same()

	require.NoError(t, undo())
	g1, t1, _ := r.state()
	require.Equal(t, g0, g1)
	require.Equal(t, t0, t1)
	require.Equal(t, [][]string{{"x"}, {"x", "y"}}, r.p.Folders(), "the folders stay")
	require.Empty(t, f0)
	require.Equal(t, []string{"+a", "~b", "-c"}, r.takeEvents())
	// The new keys of a follow its tombstone: the keys 1 to 3 and the
	// reservation.
	r.awaitPushed(fmt.Sprintf("urn:t/a/%d", 3+DefaultReservedTokenIDs+1), "urn:t/b/7")
	r.same()
	require.ErrorIs(t, undo(), ErrConfigurationChanged)
	require.ErrorIs(t, undo(), ua.StatusBadInvalidState)
	r.same()
}

// TestUpdateConfiguration_Replace: what is removed may be added again, as a
// new element with nothing of the old one but SecurityTokenIds after its
// reservation (its keys may still be held).
func TestUpdateConfiguration_Replace(t *testing.T) {
	r := newUpdateRig(t, 2)
	g0, t0, _ := r.state()
	r.clk.Advance(10 * time.Minute)
	require.Equal(t, uint32(2), r.token("a"))
	newA := storeGroup("a", 1)
	nt := updateTarget("urn:t", "b")
	nt.EndpointURL = "opc.tcp://other:4840"
	undo, err := r.ks.UpdateConfiguration(r.p, ConfigurationUpdate{
		RemoveGroups: []string{"a"}, AddGroups: []SecurityGroupConfig{newA},
		RemoveTargets: []string{"urn:t"}, AddTargets: []StoredTarget{nt},
	})
	require.NoError(t, err)
	require.Equal(t, []string{"-a", "+a"}, r.takeEvents())
	require.Equal(t, uint32(4+DefaultReservedTokenIDs+1), r.token("a"), "after the keys 1 to 4 and the reservation")
	require.Equal(t, []string{"b"}, r.connected("urn:t"))
	s, _ := r.p.PushTarget("urn:t")
	require.Equal(t, "opc.tcp://other:4840", s.EndpointURL)
	r.same()
	// What was connected after the update is part of the change of nothing.
	require.NoError(t, r.p.AddPushTarget(pushTestTarget("urn:late")))
	_, err = r.p.ConnectSecurityGroup("urn:late", "a")
	require.NoError(t, err)
	require.NoError(t, undo())
	require.Equal(t, []string{"-a", "+a"}, r.takeEvents())
	g1, t1, _ := r.state()
	require.Equal(t, g0, g1)
	require.Equal(t, t0[0], t1[1])
	// After the reservation of the group that replaced it, whose keys were
	// 69 and 70.
	first := fmt.Sprintf("/a/%d", 70+DefaultReservedTokenIDs+1)
	r.awaitPushed("urn:t"+first, "urn:late"+first)
	r.same()
}

// TestUpdateConfiguration_UndoOfGroups: the undo disconnects a SecurityGroup
// from the targets it was connected to after the update, and does not connect
// one that was removed meanwhile.
func TestUpdateConfiguration_UndoOfGroups(t *testing.T) {
	r := newUpdateRig(t, 0)
	undo, err := r.ks.UpdateConfiguration(r.p, ConfigurationUpdate{
		AddGroups: []SecurityGroupConfig{storeGroup("c", 0)}, RemoveTargets: []string{"urn:t"},
	})
	require.NoError(t, err)
	require.NoError(t, r.p.AddPushTarget(pushTestTarget("urn:late")))
	for _, g := range []string{"a", "c"} {
		_, err = r.p.ConnectSecurityGroup("urn:late", g)
		require.NoError(t, err)
	}
	require.NoError(t, r.ks.RemoveSecurityGroup("b"))
	require.NoError(t, undo())
	require.Equal(t, []string{"a"}, r.connected("urn:late"))
	require.Equal(t, []string{"a"}, r.connected("urn:t"))
	r.same()
}

// TestUpdateConfiguration_Modify: the keys stay unless the SecurityPolicyUri
// or the KeyLifetime changes (OPC 10000-14 §6.2.12.2).
func TestUpdateConfiguration_Modify(t *testing.T) {
	clk := fakeclock.New(pushStart)
	ks := NewKeyService(WithClock(clk.Now))
	require.NoError(t, ks.AddSecurityGroup(group("g", 3, 2)))
	src, err := ks.KeySource("g")
	require.NoError(t, err)
	life := group("g", 3, 2).KeyLifetime
	clk.Advance(2 * life)
	all := func() *SecurityKeys {
		t.Helper()
		k, err := ks.GetSecurityKeys("g", 0xffff, 100)
		require.NoError(t, err)
		return k
	}
	modify := func(cfg SecurityGroupConfig) func() error {
		t.Helper()
		undo, err := ks.UpdateConfiguration(nil, ConfigurationUpdate{ModifyGroups: []SecurityGroupConfig{cfg}})
		require.NoError(t, err)
		return undo
	}
	k := all()
	require.Equal(t, uint32(1), k.FirstTokenID)
	require.Len(t, k.Keys, 6) // 1 and 2, 3, 4 to 6

	// Fewer future keys: 5 and 6 are not handed out until they are in the
	// window, and no key is made until then.
	modify(group("g", 1, 2))
	require.Equal(t, k.Keys[:4], all().Keys)
	got, err := ks.GetSecurityKeys("g", 6, 100)
	require.NoError(t, err)
	require.Equal(t, uint32(1), got.FirstTokenID, "6 is unknown yet")
	clk.Advance(life)
	require.Equal(t, k.Keys[1:5], all().Keys)
	require.NoError(t, ks.ForceKeyRotation("g"))
	require.Equal(t, k.Keys[2:6], all().Keys)
	clk.Advance(life)
	rest := all()
	require.Equal(t, uint32(4), rest.FirstTokenID)
	require.Equal(t, k.Keys[3:], rest.Keys[:3])
	require.Len(t, rest.Keys, 4)

	// More future keys, fewer past ones, another folder.
	cfg := group("g", 2, 0)
	cfg.SecurityGroupFolder = []string{"elsewhere"}
	undo := modify(cfg)
	k = all()
	require.Equal(t, uint32(6), k.FirstTokenID)
	require.Equal(t, rest.Keys[2:], k.Keys[:2])
	require.Len(t, k.Keys, 3)
	require.Equal(t, []SecurityGroupConfig{cfg}, ks.SecurityGroups())
	require.NoError(t, undo())
	require.Equal(t, k.Keys[:2], all().Keys)
	require.Equal(t, []SecurityGroupConfig{group("g", 1, 2)}, ks.SecurityGroups())
	require.ErrorIs(t, undo(), ErrConfigurationChanged)
	// A group that was rotated far has no keys above the limit any more.
	modify(group("g", 0, 0))
	clk.Advance(20 * life)
	require.Len(t, all().Keys, 1)
	require.Equal(t, uint32(26), all().FirstTokenID)

	// Another KeyLifetime.
	before := all()
	cfg = group("g", 0, 0)
	cfg.KeyLifetime = 2 * life
	undo = modify(cfg)
	require.Equal(t, uint32(27), all().FirstTokenID)
	require.NotEqual(t, before.Keys, all().Keys)
	require.Equal(t, 2*life, all().TimeToNextKey)
	require.NoError(t, undo())
	require.Equal(t, uint32(28), all().FirstTokenID)

	// Another policy, which an in-process KeySource follows.
	require.Equal(t, PolicyURIAes128CTR, src.Policy().URI())
	cfg = group("g", 0, 0)
	cfg.SecurityPolicyURI = PolicyURIAes256CTR
	modify(cfg)
	require.Equal(t, PolicyURIAes256CTR, src.Policy().URI())
	cur, err := src.CurrentKeys()
	require.NoError(t, err)
	require.Equal(t, uint32(29), cur.TokenID)
	require.Len(t, cur.EncryptingKey, 32)
	cur, err = src.KeysForToken(29)
	require.NoError(t, err)
	require.Len(t, cur.EncryptingKey, 32)
	require.NoError(t, ks.RemoveSecurityGroup("g"))
	require.Equal(t, PolicyURIAes256CTR, src.Policy().URI())
	_, err = src.KeysForToken(29)
	require.ErrorIs(t, err, ErrNoKeys)
}

// TestUpdateConfiguration_ModifyTarget: with the same configuration only the
// SecurityGroups change; with another one a new target replaces it (OPC
// 10000-14 §8.6.1). All of its SecurityGroups are pushed (§8.6.2).
func TestUpdateConfiguration_ModifyTarget(t *testing.T) {
	r := newUpdateRig(t, 0)
	require.NoError(t, r.ks.AddSecurityGroup(storeGroup("c", 0)))
	r.p.mu.Lock()
	old := r.p.targets["urn:t"]
	r.p.mu.Unlock()
	n := len(r.net.pushes())
	undo, err := r.ks.UpdateConfiguration(r.p, ConfigurationUpdate{ModifyTargets: []StoredTarget{updateTarget("urn:t", "c", "b")}})
	require.NoError(t, err)
	require.Equal(t, []string{"b", "c"}, r.connected("urn:t"))
	r.awaitPushed("urn:t/c/1")
	require.Eventually(t, func() bool { return len(r.net.pushes()) == n+2 }, 10*time.Second, time.Millisecond)
	r.p.mu.Lock()
	require.Same(t, old, r.p.targets["urn:t"])
	r.p.mu.Unlock()
	require.NoError(t, undo())
	require.Equal(t, []string{"a", "b"}, r.connected("urn:t"))

	mod := updateTarget("urn:t")
	mod.RequestedKeyCount++
	undo, err = r.ks.UpdateConfiguration(r.p, ConfigurationUpdate{ModifyTargets: []StoredTarget{mod}})
	require.NoError(t, err)
	require.Empty(t, r.connected("urn:t"))
	r.p.mu.Lock()
	require.NotSame(t, old, r.p.targets["urn:t"])
	r.p.mu.Unlock()
	r.same()
	require.NoError(t, r.p.DisconnectSecurityGroup("urn:t", "a"))
	require.NoError(t, undo())
	_, err = r.p.ConnectSecurityGroup("urn:t", "a")
	require.NoError(t, err)

	// The undo of a target that was changed meanwhile.
	undo, err = r.ks.UpdateConfiguration(r.p, ConfigurationUpdate{AddTargets: []StoredTarget{updateTarget("urn:u", "a")}})
	require.NoError(t, err)
	require.NoError(t, r.p.DisconnectSecurityGroup("urn:u", "a"))
	require.ErrorIs(t, undo(), ErrConfigurationChanged)
	require.NoError(t, r.p.RemovePushTarget("urn:u"))
	require.ErrorIs(t, undo(), ErrConfigurationChanged)
	r.same()
}

// switchReader is rand.Reader that fails on demand, whatever reads it.
type switchReader struct{ fail atomic.Bool }

func (r *switchReader) Read(b []byte) (int, error) {
	if r.fail.Load() {
		return 0, errors.New("no random numbers")
	}
	return rand.Read(b)
}

// TestUpdateConfiguration_Refused: nothing of an update is made when a part of
// it is refused.
func TestUpdateConfiguration_Refused(t *testing.T) {
	rnd := &switchReader{}
	r := newUpdateRig(t, 1, WithRandom(rnd))
	g0, t0, f0 := r.state()
	add := func(cfgs ...SecurityGroupConfig) ConfigurationUpdate { return ConfigurationUpdate{AddGroups: cfgs} }
	invalid := storeGroup("n", 0)
	invalid.KeyLifetime = 0
	require.ErrorIs(t, CheckSecurityGroup(invalid), ua.StatusBadInvalidArgument)
	require.NoError(t, CheckSecurityGroup(storeGroup("n", 0)))
	badA := storeGroup("a", 0)
	badA.SecurityPolicyURI = "nope"
	badTarget := updateTarget("urn:n")
	badTarget.RetryInterval = 0
	require.ErrorIs(t, r.p.CheckPushTarget(badTarget.PushTarget), ua.StatusBadInvalidArgument)
	require.NoError(t, r.p.CheckPushTarget(pushTestTarget("urn:n")))
	badKnown := updateTarget("urn:t")
	badKnown.RetryInterval = 0
	for name, tc := range map[string]struct {
		u    ConfigurationUpdate
		want error
	}{
		"group exists":            {add(storeGroup("n", 0), storeGroup("a", 0)), ua.StatusBadNodeIDExists},
		"group twice":             {add(storeGroup("n", 0), storeGroup("n", 0)), ua.StatusBadNodeIDExists},
		"invalid group":           {add(invalid), ua.StatusBadInvalidArgument},
		"unknown group removed":   {ConfigurationUpdate{RemoveGroups: []string{"a", "a"}}, ua.StatusBadNotFound},
		"unknown group modified":  {ConfigurationUpdate{RemoveGroups: []string{"a"}, ModifyGroups: []SecurityGroupConfig{storeGroup("a", 0)}}, ua.StatusBadNotFound},
		"invalid modification":    {ConfigurationUpdate{ModifyGroups: []SecurityGroupConfig{badA}}, ua.StatusBadSecurityPolicyRejected},
		"target exists":           {ConfigurationUpdate{AddTargets: []StoredTarget{updateTarget("urn:t")}}, ua.StatusBadNodeIDExists},
		"invalid target":          {ConfigurationUpdate{AddTargets: []StoredTarget{badTarget}}, ua.StatusBadInvalidArgument},
		"unknown target removed":  {ConfigurationUpdate{RemoveTargets: []string{"urn:n"}}, ua.StatusBadNotFound},
		"unknown target modified": {ConfigurationUpdate{RemoveTargets: []string{"urn:t"}, ModifyTargets: []StoredTarget{updateTarget("urn:t")}}, ua.StatusBadNotFound},
		"invalid target modified": {ConfigurationUpdate{ModifyTargets: []StoredTarget{badKnown}}, ua.StatusBadInvalidArgument},
		"target of no group":      {ConfigurationUpdate{RemoveGroups: []string{"a"}, AddTargets: []StoredTarget{updateTarget("urn:n", "a")}}, ua.StatusBadNotFound},
	} {
		t.Run(name, func(t *testing.T) {
			undo, err := r.ks.UpdateConfiguration(r.p, tc.u)
			require.ErrorIs(t, err, tc.want)
			require.Nil(t, undo)
		})
	}
	longer := storeGroup("a", 5)
	undoA, err := r.ks.UpdateConfiguration(nil, ConfigurationUpdate{ModifyGroups: []SecurityGroupConfig{longer}})
	require.NoError(t, err)
	undoB, err := r.ks.UpdateConfiguration(r.p, ConfigurationUpdate{RemoveGroups: []string{"b"}})
	require.NoError(t, err)

	// Without random numbers.
	rnd.fail.Store(true)
	r.ks.rand.used.Store(true) // the next lock reads a seed from rnd
	policy := longer
	policy.SecurityPolicyURI = PolicyURIAes256CTR
	for _, cfg := range []SecurityGroupConfig{policy, storeGroup("a", 9)} {
		_, err = r.ks.UpdateConfiguration(nil, ConfigurationUpdate{ModifyGroups: []SecurityGroupConfig{cfg}})
		require.Error(t, err)
	}
	_, err = r.ks.UpdateConfiguration(r.p, add(storeGroup("n", 0)))
	require.Error(t, err)
	require.Error(t, undoB())
	r.clk.Advance(10 * time.Minute)
	_, err = r.ks.UpdateConfiguration(nil, ConfigurationUpdate{ModifyGroups: []SecurityGroupConfig{policy}})
	require.Error(t, err)
	require.Error(t, undoB())
	require.Error(t, undoA())
	rnd.fail.Store(false)
	require.NoError(t, undoB())
	require.NoError(t, undoA())
	r.takeEvents()

	g1, t1, f1 := r.state()
	require.Equal(t, g0, g1)
	require.Equal(t, t0, t1)
	require.Equal(t, f0, f1)
	r.same()

	_, err = NewKeyService().UpdateConfiguration(r.p, ConfigurationUpdate{})
	require.ErrorIs(t, err, ua.StatusBadInvalidArgument)
	_, err = r.ks.UpdateConfiguration(nil, ConfigurationUpdate{RemoveTargets: []string{"urn:t"}})
	require.ErrorIs(t, err, ua.StatusBadNotSupported)
	require.Empty(t, r.takeEvents())
}

// TestUpdateConfiguration_Store: an update a store refuses is not made, and
// the SecurityGroups are written back when the push targets are refused.
func TestUpdateConfiguration_Store(t *testing.T) {
	r := newUpdateRig(t, 1)
	g0, t0, _ := r.state()
	u := ConfigurationUpdate{RemoveGroups: []string{"a"}, AddTargets: []StoredTarget{updateTarget("urn:n", "b")}}
	check := func() {
		t.Helper()
		_, err := r.ks.UpdateConfiguration(r.p, u)
		require.ErrorIs(t, err, errStore)
		require.ErrorIs(t, err, ua.StatusBadInternalError)
		g1, t1, _ := r.state()
		require.Equal(t, g0, g1)
		require.Equal(t, t0, t1)
		require.Empty(t, r.takeEvents())
	}
	r.groups.set(errStore)
	check()
	r.groups.set(nil)
	r.pushed.set(errStore)
	check()
	r.pushed.set(nil)
	r.same()

	// The stores refuse both: the error has both.
	both := errors.New("store: not again")
	r.p.mu.Lock()
	r.p.cfg.Store = &failBoth{memStore: r.pushed, groups: r.groups, err: both}
	r.p.mu.Unlock()
	_, err := r.ks.UpdateConfiguration(r.p, u)
	require.ErrorIs(t, err, errStore)
	require.ErrorIs(t, err, both)
	r.groups.set(nil)
	r.p.mu.Lock()
	r.p.cfg.Store = r.pushed
	r.p.mu.Unlock()
	g1, _, _ := r.state()
	require.Equal(t, g0, g1)
	require.NoError(t, r.ks.InvalidateKeys("a")) // the next change stores them all
	require.NoError(t, r.ks.SettleUpdate(r.p))
	r.same()

	// Only push targets: the store of the SecurityGroups has no part in it.
	r.groups.set(errStore)
	undo, err := r.ks.UpdateConfiguration(r.p, ConfigurationUpdate{AddTargets: []StoredTarget{updateTarget("urn:n", "b")}})
	require.NoError(t, err)
	r.pushed.set(errStore)
	require.ErrorIs(t, undo(), errStore)
	require.Equal(t, []string{"b"}, r.connected("urn:n"))
	r.pushed.set(nil)
	require.NoError(t, undo())
	_, ok := r.p.PushTarget("urn:n")
	require.False(t, ok)
	r.same()
}

// TestSettleUpdate: what a refused update may have left in the stores is
// written again.
func TestSettleUpdate(t *testing.T) {
	r := newUpdateRig(t, 1)
	u := ConfigurationUpdate{RemoveGroups: []string{"a"}, AddTargets: []StoredTarget{updateTarget("urn:n", "b")}}
	writes := func() [2]int { return [2]int{r.groups.writes, r.pushed.writes} }
	require.NoError(t, r.ks.SettleUpdate(r.p))
	before := writes()
	require.NoError(t, r.ks.SettleUpdate(nil))
	require.Equal(t, before, writes(), "nothing to settle")

	r.groups.set(errStore)
	_, err := r.ks.UpdateConfiguration(r.p, u)
	require.ErrorIs(t, err, errStore)
	err = r.ks.SettleUpdate(r.p)
	require.ErrorIs(t, err, errStore)
	require.ErrorIs(t, err, ua.StatusBadInternalError)
	r.groups.set(nil)
	require.NoError(t, r.ks.SettleUpdate(r.p))
	require.Equal(t, [2]int{before[0] + 1, before[1]}, writes())

	r.pushed.set(errStore)
	_, err = r.ks.UpdateConfiguration(r.p, u)
	require.ErrorIs(t, err, errStore)
	require.ErrorIs(t, r.ks.SettleUpdate(r.p), errStore)
	r.pushed.set(nil)
	before = writes()
	require.NoError(t, r.ks.SettleUpdate(r.p))
	require.Equal(t, [2]int{before[0], before[1] + 1}, writes(), "the SecurityGroups were written back")
	require.NoError(t, r.ks.SettleUpdate(r.p))
	require.Equal(t, [2]int{before[0], before[1] + 1}, writes())
	r.same()
}

// TestCheckUpdate: what an update is refused for is known before it is made.
func TestCheckUpdate(t *testing.T) {
	r := newUpdateRig(t, 1)
	g0, t0, _ := r.state()
	before := [2]int{r.groups.writes, r.pushed.writes}
	require.NoError(t, r.ks.CheckUpdate(r.p, ConfigurationUpdate{RemoveGroups: []string{"a"}, AddTargets: []StoredTarget{updateTarget("urn:n", "b")}}))
	require.ErrorIs(t, r.ks.CheckUpdate(r.p, ConfigurationUpdate{RemoveGroups: []string{"c"}}), ua.StatusBadNotFound)
	require.ErrorIs(t, r.ks.CheckUpdate(nil, ConfigurationUpdate{RemoveTargets: []string{"urn:t"}}), ua.StatusBadNotSupported)
	require.ErrorIs(t, NewKeyService().CheckUpdate(r.p, ConfigurationUpdate{}), ua.StatusBadInvalidArgument)
	g1, t1, _ := r.state()
	require.Equal(t, g0, g1)
	require.Equal(t, t0, t1)
	require.Equal(t, before, [2]int{r.groups.writes, r.pushed.writes})
	require.Empty(t, r.takeEvents())
	require.NoError(t, r.p.Close())
	require.ErrorIs(t, r.ks.CheckUpdate(r.p, ConfigurationUpdate{RemoveTargets: []string{"urn:t"}}), ErrPusherClosed)
}

// failBoth is a PushTargetStore that fails, and makes the store of the
// SecurityGroups fail from then on.
type failBoth struct {
	*memStore
	groups *memStore
	err    error
}

func (f *failBoth) StorePushTargets(context.Context, []StoredTarget, [][]string) error {
	f.groups.set(errStore)
	return f.err
}

// TestUpdateConfiguration_Closed: a KeyPusher that was closed refuses changes
// of its targets, and has no part in those of SecurityGroups.
func TestUpdateConfiguration_Closed(t *testing.T) {
	r := newUpdateRig(t, 0)
	undo, err := r.ks.UpdateConfiguration(r.p, ConfigurationUpdate{RemoveGroups: []string{"a"}})
	require.NoError(t, err)
	undoAdd, err := r.ks.UpdateConfiguration(r.p, ConfigurationUpdate{AddGroups: []SecurityGroupConfig{storeGroup("c", 0)}})
	require.NoError(t, err)
	require.NoError(t, r.p.Close())
	_, err = r.ks.UpdateConfiguration(r.p, ConfigurationUpdate{RemoveTargets: []string{"urn:t"}})
	require.ErrorIs(t, err, ErrPusherClosed)
	require.ErrorIs(t, undo(), ErrPusherClosed)
	require.NoError(t, undoAdd())
	_, err = r.ks.UpdateConfiguration(r.p, ConfigurationUpdate{RemoveGroups: []string{"b"}})
	require.NoError(t, err)
	require.Empty(t, r.ks.SecurityGroups())
	require.Equal(t, []string{"b"}, r.connected("urn:t"), "as it was when it was closed")
}

// TestUpdateConfiguration_OtherPusher: a KeyPusher that is not that of the
// update follows it.
func TestUpdateConfiguration_OtherPusher(t *testing.T) {
	r := newUpdateRig(t, 0)
	undo, err := r.ks.UpdateConfiguration(nil, ConfigurationUpdate{RemoveGroups: []string{"a"}, ModifyGroups: []SecurityGroupConfig{func() SecurityGroupConfig {
		cfg := storeGroup("b", 0)
		cfg.KeyLifetime *= 2
		return cfg
	}()}})
	require.NoError(t, err)
	require.Equal(t, []string{"b"}, r.connected("urn:t"))
	r.awaitPushed("urn:t/b/2")
	require.NoError(t, undo())
	require.Equal(t, []string{"b"}, r.connected("urn:t"))
	r.awaitPushed("urn:t/b/3")
	r.same()
}

// TestUpdateConfiguration_Concurrent: readers see the configuration before or
// after an update.
func TestUpdateConfiguration_Concurrent(t *testing.T) {
	r := newUpdateRig(t, 1)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			ids := map[string]bool{}
			for _, g := range r.ks.SecurityGroups() {
				ids[g.SecurityGroupID] = true
			}
			if !maps.Equal(ids, map[string]bool{"a": true, "b": true}) && !maps.Equal(ids, map[string]bool{"b": true, "c": true}) {
				t.Errorf("SecurityGroups %v", ids)
				return
			}
		}
	})
	for range 50 {
		undo, err := r.ks.UpdateConfiguration(r.p, ConfigurationUpdate{RemoveGroups: []string{"a"}, AddGroups: []SecurityGroupConfig{storeGroup("c", 0)}})
		require.NoError(t, err)
		require.NoError(t, undo())
	}
	close(stop)
	wg.Wait()
	require.Equal(t, []string{"a", "b"}, r.connected("urn:t"))
	r.same()
}
