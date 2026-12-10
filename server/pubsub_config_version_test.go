// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"errors"
	"fmt"
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/pubsub/remote"
	pubsubsec "github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx/fxstore"
	"github.com/otfabric/go-opcua/uafx/fxstore/storetest"
)

// configVersion returns the ConfigurationVersion of the configuration: the
// Property of PublishSubscribe, which is the field of the file too.
func configVersion(t *testing.T, c *opcua.Client) uint32 {
	t.Helper()
	v := shownVersion(t, c)
	file, err := remote.New(c).ReadConfiguration(context.Background())
	require.NoError(t, err)
	require.Equal(t, v, file.ConfigurationVersion)
	return v
}

// shownVersion is that of the Property, which may change meanwhile.
func shownVersion(t *testing.T, c *opcua.Client) uint32 {
	t.Helper()
	v, err := c.Node(nid(id.PublishSubscribeConfigurationVersion)).Value(context.Background())
	require.NoError(t, err)
	return v.Value().(uint32)
}

// TestPubSubConfigurationVersion: each change of the configuration has a new,
// greater ConfigurationVersion (OPC 10000-14 §9.1.3.2, §9.1.3.7.6, OPC 10000-4
// §7.43), what changes nothing has not, and the version of a file that is
// written is ignored. Without a hook and without a store.
func TestPubSubConfigurationVersion(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	srv, url := testutil.NewTestServer(t, testutil.AdminRoles(), testutil.Encrypted(), server.WithPubSub(nil))
	c := testutil.NewEncryptedClient(t, url)
	r := remote.New(c)

	version := configVersion(t, c)
	epoch := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	require.WithinDuration(t, time.Now(), epoch.Add(time.Duration(version)*time.Second), time.Minute)
	changed := func(what string) {
		t.Helper()
		v := configVersion(t, c)
		require.Greater(t, v, version, what)
		version = v
	}
	same := func(what string) {
		t.Helper()
		require.Equal(t, version, configVersion(t, c), what)
	}

	// Monitored.
	ch := make(chan *opcua.PublishNotificationData, 64)
	sub, err := c.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: 20 * time.Millisecond}, ch)
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = sub.Cancel(ctx) })
	_, err = sub.Monitor(ctx, ua.TimestampsToReturnBoth, opcua.NewMonitoredItemCreateRequestWithDefaults(nid(id.PublishSubscribeConfigurationVersion), ua.AttributeIDValue, 1))
	require.NoError(t, err)
	notified := func(want uint32) {
		t.Helper()
		deadline := time.After(20 * time.Second)
		for {
			select {
			case m := <-ch:
				dc, ok := m.Value.(*ua.DataChangeNotification)
				for i := 0; ok && i < len(dc.MonitoredItems); i++ {
					if dc.MonitoredItems[i].Value.Value.Value() == want {
						return
					}
				}
			case <-deadline:
				t.Fatalf("no notification of %d", want)
			}
		}
	}

	conn, err := r.AddConnection(ctx, psConn("M", 1))
	require.NoError(t, err)
	changed("a Method")
	notified(version)
	require.NoError(t, r.Disable(ctx, conn))
	changed("a second one")
	require.NoError(t, srv.ChangePubSubConfiguration(func(rt *pubsub.PubSub) error {
		_, err := rt.AddConnection(psConn("A", 2))
		return err
	}))
	changed("ChangePubSubConfiguration")
	require.NoError(t, srv.ChangePubSubConfiguration(func(*pubsub.PubSub) error { return nil }))
	same("no change")
	_, err = r.AddConnection(ctx, psConn("M", 1))
	require.Error(t, err)
	same("a refused Method")

	file := &ua.PubSubConfiguration2DataType{Connections: []*ua.PubSubConnectionDataType{psConn("F", 3)}, ConfigurationVersion: 7}
	add := remote.Ref(refAdd, refConn, 0, 0, 0)
	require.True(t, updateResult(t, r, file, true, add).ChangesApplied)
	changed("CloseAndUpdate")
	require.False(t, updateResult(t, r, file, true, remote.Ref(refMatch, refConn, 0, 0, 0)).ChangesApplied)
	same("a match")
	require.False(t, updateResult(t, r, file, true, add).ChangesApplied)
	same("a refused update")
	// The configuration is as it was, but the update is applied.
	require.True(t, updateResult(t, r, file, true, remote.Ref(refModify, refConn, 0, 0, 0)).ChangesApplied)
	changed("an ElementModify")

	// A hook that refuses.
	hook := &revertHook{refuse: errors.New("no")}
	srv.SetPubSubConfigurationHook(hook)
	_, err = r.AddConnection(ctx, psConn("H", 4))
	require.Error(t, err)
	same("a change the hook refused")
	srv.SetPubSubConfigurationHook(nil)

	// What the application changes directly (§6.2.12.4).
	rt := srv.PubSub()
	later := func(what string, err error) {
		t.Helper()
		require.NoError(t, err, what)
		require.Eventually(t, func() bool { return shownVersion(t, c) > version }, 20*time.Second, 5*time.Millisecond, what)
		changed(what)
	}
	_, err = rt.AddConnection(psConn("D", 5))
	later("added", err)
	cid, _ := rt.Lookup(pubsub.KindConnection, pubsub.Root, "D")
	later("disabled", rt.Disable(cid))
	later("enabled", rt.Enable(cid))
	later("removed", rt.RemoveConnection(cid))
	later("the runtime disabled", rt.Disable(pubsub.Root))
	notified(version)
	file, err = r.ReadConfiguration(ctx)
	require.NoError(t, err)
	require.False(t, file.Enabled)
	// What was undone before it was noticed, or is the same, may have none.
	time.Sleep(50 * time.Millisecond)
	same("in the end")
}

// TestPubSubConfigurationVersionDirect: the ConfigurationVersion of a change that
// the application makes directly is stored before it is shown; what cannot be
// stored is stored later (Part 14 §9.1.2, Part 4 §7.43).
func TestPubSubConfigurationVersionDirect(t *testing.T) {
	t.Parallel()
	unknown := fmt.Errorf("disk: %w", server.ErrPubSubOutcomeUnknown)
	st, clk := &gvStore{keeps: true}, newSettleClock()
	srv := startGVServer(t, st, clk.option())
	c := testutil.NewEncryptedClient(t, fmt.Sprintf("opc.tcp://localhost:%d", srv.Port()))
	version := configVersion(t, c)
	settled := func() {
		t.Helper()
		clk.eventually(t, func() bool { return shownVersion(t, c) > version })
		version = configVersion(t, c)
		cfg, v := st.stored()
		require.Equal(t, version, v)
		requireConfig(t, srv.PubSub().Configuration(), cfg)
	}
	for i, fail := range [][]error{nil, {errors.New("boom")}, {unknown}, {unknown, unknown, errors.New("still")}} {
		st.failWith(fail...)
		_, err := srv.PubSub().AddConnection(psConn(fmt.Sprint("C", i), uint16(i+1)))
		require.NoError(t, err)
		for tries := 1; tries <= len(fail); tries++ {
			clk.eventually(t, func() bool { return st.tries.Load() >= int32(tries) })
			if v := shownVersion(t, c); st.tries.Load() == int32(tries) {
				require.Equal(t, version, v)
			}
		}
		settled()
	}
	// With the next change of the transaction, and with PersistPubSubConfiguration.
	for i, then := range []func() error{
		func() error { return srv.ChangePubSubConfiguration(addConn("T", 7)) },
		func() error { return srv.PersistPubSubConfiguration(context.Background()) },
	} {
		st.failWith(errors.New("boom"))
		_, err := srv.PubSub().AddConnection(psConn(fmt.Sprint("N", i), uint16(10+i)))
		require.NoError(t, err)
		require.Eventually(t, func() bool { return st.tries.Load() >= 1 }, 20*time.Second, time.Millisecond)
		require.NoError(t, then())
		require.Greater(t, configVersion(t, c), version)
		settled()
	}
	// What was undone before it could be stored.
	boom := errors.New("boom")
	st.failWith(boom, boom, boom, boom, boom, boom)
	cid, err := srv.PubSub().AddConnection(psConn("U", 9))
	require.NoError(t, err)
	require.Eventually(t, func() bool { return st.tries.Load() >= 1 }, 20*time.Second, time.Millisecond)
	require.NoError(t, srv.PubSub().RemoveConnection(cid))
	require.NoError(t, srv.ChangePubSubConfiguration(func(*pubsub.PubSub) error { return nil })) // after what is in progress
	st.failWith()
	require.NoError(t, srv.PersistPubSubConfiguration(context.Background()))
	require.Equal(t, version, configVersion(t, c))
	// A restart has the same version, and a closed server writes nothing.
	require.NoError(t, srv.Close())
	tries := st.tries.Load()
	_, _ = srv.PubSub().AddConnection(psConn("closed", 8))
	time.Sleep(50 * time.Millisecond)
	clk.Advance(time.Minute) // and no attempt to settle falls due
	require.Equal(t, tries, st.tries.Load())
	srv = startGVServer(t, st)
	require.Equal(t, version, configVersion(t, testutil.NewEncryptedClient(t, fmt.Sprintf("opc.tcp://localhost:%d", srv.Port()))))
}

func addConn(name string, pub uint16) func(*pubsub.PubSub) error {
	return func(rt *pubsub.PubSub) error {
		_, err := rt.AddConnection(psConn(name, pub))
		return err
	}
}

// TestPubSubConfigurationVersionDirectExhausted: without a greater
// ConfigurationVersion a direct change, which is made already, keeps the last one,
// is stored, and has one of the rest after a restart (Part 4 §7.43).
func TestPubSubConfigurationVersionDirectExhausted(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	backend := &fxstore.MemoryStore{}
	p := startPSStore(t, backend, nil)
	require.NoError(t, p.srv.ChangePubSubConfiguration(addConn("C", 1)))
	p.setConfigVersion(t, lastVersion)
	p = p.restart(t, backend, nil)
	_, err := p.rt.AddConnection(psConn("D", 2))
	require.NoError(t, err)
	require.Eventually(t, func() bool { _, ok := connNamed(p.stored(t), "D"); return ok }, 20*time.Second, 5*time.Millisecond)
	require.NoError(t, p.srv.PersistPubSubConfiguration(ctx))
	require.Equal(t, uint32(lastVersion), configVersion(t, testutil.NewEncryptedClient(t, p.url)))
	require.Equal(t, uint32(lastVersion), p.storedConfigVersion(t))
	p = p.restart(t, backend, nil)
	require.Equal(t, uint32(lastVersion+1), configVersion(t, testutil.NewEncryptedClient(t, p.url)))
	p = p.restart(t, backend, nil)
	require.Equal(t, uint32(lastVersion+1), configVersion(t, testutil.NewEncryptedClient(t, p.url)))
}

// TestPubSubConfigurationVersionMethods: the Methods of the Security Key Service
// that change the SecurityGroups or push targets of the PubSubConfiguration file
// have a new ConfigurationVersion (Part 14 §6.2.12.1, §6.2.12.4), stored before it
// is shown, and none is begun without one; the others have not.
func TestPubSubConfigurationVersionMethods(t *testing.T) {
	t.Parallel()
	st := &gvStore{keeps: true}
	ks := newKeyService(t)
	var targets memTargets
	start := func() (*cfgSKS, *opcua.Client) {
		s := startCfgSKS(t, ks, pubsubsec.KeyPusherConfig{Store: targets}, server.WithPubSubStore(st))
		return s, connect(t, s.url, basic256Sha256, signAndEncrypt, "alice")
	}
	s, c := start()
	version := configVersion(t, c)
	node := func(res *ua.CallMethodResult, i int) *ua.NodeID { return res.OutputArguments[i].Value().(*ua.NodeID) }
	ok := func(changes bool, want ua.StatusCode, obj, method *ua.NodeID, args ...any) *ua.CallMethodResult {
		t.Helper()
		res := call(t, c, obj, method, args...)
		require.Equal(t, want, res.StatusCode)
		if changes {
			v := configVersion(t, c)
			require.Greater(t, v, version)
			version = v
		}
		time.Sleep(20 * time.Millisecond) // what is noticed in the background
		require.Equal(t, version, configVersion(t, c))
		_, stored := st.stored()
		require.Equal(t, version, stored)
		return res
	}
	group := func(name string) []any {
		return []any{name, 1000.0, pubsubsec.PolicyURIAes128CTR, uint32(0), uint32(0)}
	}
	refused := func(obj, method *ua.NodeID, args ...any) {
		t.Helper()
		require.Equal(t, ua.StatusBadConfigurationError, call(t, c, obj, method, args...).StatusCode)
	}
	plant := node(ok(false, ua.StatusOK, groupsID, addFolderID, "plant"), 0)
	g := node(ok(true, ua.StatusOK, plant, folderAddID, group("g")...), 1)
	ok(false, ua.StatusGoodDataIgnored, plant, folderAddID, group("g")...)
	ok(false, ua.StatusOK, g, invalidateID)
	ok(false, ua.StatusOK, g, rotateID)
	folder := node(ok(false, ua.StatusOK, pushRootID, addPushFolderID, "f"), 0)
	target := node(ok(true, ua.StatusOK, folder, addTargetID, targetArgs("urn:a")...), 0)
	ok(true, ua.StatusOK, target, connectID, []*ua.NodeID{g})
	ok(false, ua.StatusOK, target, triggerID)

	// A restart with the same SecurityGroups and push targets has the same version.
	require.NoError(t, s.srv.Close())
	for _, x := range s.p.PushTargets() {
		targets = append(targets, pubsubsec.StoredTarget{PushTarget: x.PushTarget, SecurityGroups: x.SecurityGroups})
	}
	s, c = start()
	require.Equal(t, version, configVersion(t, c))

	// Exhausted.
	require.NoError(t, s.srv.Close())
	st.mu.Lock()
	saved := *st.cfg
	st.cfg = &saved
	st.cfg.ConfigurationVersion = lastVersion
	st.mu.Unlock()
	s, c = start()
	before := ks.SecurityGroups()
	refused(groupsID, folderAddID, group("x")...)
	refused(groupsID, folderRemoveID, g)
	refused(groupsID, removeFolderID, plant)
	refused(pushRootID, rootAddTarget, targetArgs("urn:x")...)
	refused(folder, removeTargetID, target)
	refused(pushRootID, rmPushFolderID, folder)
	refused(target, connectID, []*ua.NodeID{g})
	refused(target, disconnectID, []*ua.NodeID{g})
	require.Equal(t, before, ks.SecurityGroups())
	require.Len(t, s.p.PushTargets(), 1)
	require.Equal(t, []string{"g"}, s.p.PushTargets()[0].SecurityGroups)
	require.Equal(t, uint32(lastVersion), configVersion(t, c))
	ok = func(_ bool, want ua.StatusCode, obj, method *ua.NodeID, args ...any) *ua.CallMethodResult {
		res := call(t, c, obj, method, args...)
		require.Equal(t, want, res.StatusCode)
		return res
	}
	ok(false, ua.StatusOK, g, invalidateID)
	require.NoError(t, s.srv.Close())
	st.mu.Lock()
	saved.ConfigurationVersion = version
	st.mu.Unlock()

	// The rest of the Methods, with a store that fails: the change stands, and has
	// a version when that can be stored.
	s, c = start()
	require.Equal(t, version, configVersion(t, c))
	fails := func(obj, method *ua.NodeID, args ...any) {
		t.Helper()
		st.failWith(errors.New("boom"))
		ok(false, ua.StatusOK, obj, method, args...)
		require.Eventually(t, func() bool { return shownVersion(t, c) > version }, 20*time.Second, 5*time.Millisecond)
		require.GreaterOrEqual(t, st.tries.Load(), int32(2))
		version = configVersion(t, c)
		_, stored := st.stored()
		require.Equal(t, version, stored)
	}
	fails(target, disconnectID, []*ua.NodeID{g})
	fails(folder, removeTargetID, target)
	fails(plant, folderRemoveID, g)

	// The KeyService and the KeyPusher of the application.
	for _, err := range []error{
		ks.AddSecurityGroup(pubsubsec.SecurityGroupConfig{SecurityGroupID: "direct", SecurityPolicyURI: pubsubsec.PolicyURIAes128CTR, KeyLifetime: time.Hour}),
		s.p.AddPushTarget(targets[0].PushTarget),
	} {
		require.NoError(t, err)
	}
	require.Eventually(t, func() bool { return shownVersion(t, c) > version }, 20*time.Second, 5*time.Millisecond)
}

// memTargets is a store of push targets that keeps those.
type memTargets []pubsubsec.StoredTarget

func (m memTargets) LoadPushTargets(context.Context) ([]pubsubsec.StoredTarget, [][]string, error) {
	return m, nil, nil
}

func (memTargets) StorePushTargets(context.Context, []pubsubsec.StoredTarget, [][]string) error {
	return nil
}

// TestPubSubConfigurationVersionSKS: a CloseAndUpdate of SecurityGroups only and
// its Revert have a new ConfigurationVersion, which a restart keeps.
func TestPubSubConfigurationVersionSKS(t *testing.T) {
	t.Parallel()
	st, ks := &gvStore{keeps: true}, newKeyService(t)
	var targets memTargets
	var s *cfgSKS
	var c *opcua.Client
	start := func() {
		s = startCfgSKS(t, ks, pubsubsec.KeyPusherConfig{Store: targets}, server.WithPubSubStore(st))
		c = connect(t, s.url, basic256Sha256, signAndEncrypt, "alice")
	}
	start()
	version := configVersion(t, c)
	// kept: the version is the one, also in the background and after a restart.
	kept := func(restart bool) {
		t.Helper()
		version = configVersion(t, c)
		time.Sleep(50 * time.Millisecond)
		require.Equal(t, version, configVersion(t, c))
		if !restart {
			return
		}
		targets = nil
		for _, x := range s.p.PushTargets() {
			targets = append(targets, pubsubsec.StoredTarget{PushTarget: x.PushTarget, SecurityGroups: x.SecurityGroups})
		}
		require.NoError(t, s.srv.Close())
		start()
		require.Equal(t, version, configVersion(t, c))
	}
	var u *server.PubSubConfigurationUpdate
	update := func(file *ua.PubSubConfiguration2DataType, refs ...*ua.PubSubConfigurationRefDataType) {
		t.Helper()
		require.Equal(t, ua.StatusOK, s.bridge(t, func(ctx context.Context) (sc ua.StatusCode) {
			u, sc = s.srv.UpdatePubSubConfiguration(ctx, file, true, refs)
			return sc
		}))
		require.True(t, u.ChangesApplied, "%v", u.ReferenceResults)
		require.Greater(t, configVersion(t, c), version)
	}
	file := sgFile(fileGroup("g"), fileGroup("h"))
	file.SecurityGroups[1].SecurityGroupFolder = []string{"plant"}
	file.PubSubKeyPushTargets = []*ua.PubSubKeyPushTargetDataType{fileTarget("urn:a", "h", "g", "sg1")}
	update(file, remote.Ref(refAdd, refSG, 0, 0, 0), remote.Ref(refAdd, refSG, 0, 0, 1), remote.Ref(refAdd, refTarget, 0, 0, 0))
	kept(true)
	file.SecurityGroups[0].KeyLifetime = 0
	file.PubSubKeyPushTargets[0].SecurityGroups = []string{"g"}
	update(file, remote.Ref(refModify, refSG, 0, 0, 0), remote.Ref(refModify, refTarget, 0, 0, 0), remote.Ref(refRemove, refSG, 0, 0, 1))
	kept(false)
	require.NoError(t, u.Revert())
	require.Greater(t, configVersion(t, c), version)
	kept(false)
	require.NoError(t, u.Revert())
	require.Equal(t, version, configVersion(t, c), "reverted already")
	kept(true)
}

// TestPubSubConfigurationVersionSKSClosed: the file keeps the SecurityGroups and
// push targets of a closed SecurityKeyService, and the ConfigurationVersion is the
// same one, "the time of the last configuration change" (OPC 10000-14 §9.1.3.2),
// also after a restart.
func TestPubSubConfigurationVersionSKSClosed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st, ks := &gvStore{keeps: true}, newKeyService(t)
	var targets memTargets
	var s *cfgSKS
	var c *opcua.Client
	start := func() {
		s = startCfgSKS(t, ks, pubsubsec.KeyPusherConfig{Store: targets}, server.WithPubSubStore(st))
		c = connect(t, s.url, basic256Sha256, signAndEncrypt, "alice")
	}
	read := func() *ua.PubSubConfiguration2DataType {
		cfg, err := remote.New(c).ReadConfiguration(ctx)
		require.NoError(t, err)
		return cfg
	}
	update := func(file *ua.PubSubConfiguration2DataType, refs ...*ua.PubSubConfigurationRefDataType) (u *server.PubSubConfigurationUpdate) {
		t.Helper()
		require.Equal(t, ua.StatusOK, s.bridge(t, func(ctx context.Context) (sc ua.StatusCode) {
			u, sc = s.srv.UpdatePubSubConfiguration(ctx, file, true, refs)
			return sc
		}))
		require.True(t, u.ChangesApplied, "%v", u.ReferenceResults)
		return u
	}
	add := []*ua.PubSubConfigurationRefDataType{remote.Ref(refAdd, refSG, 0, 0, 0), remote.Ref(refAdd, refTarget, 0, 0, 0)}
	file := sgFile(fileGroup("g"))
	file.PubSubKeyPushTargets = []*ua.PubSubKeyPushTargetDataType{fileTarget("urn:a", "g")}
	start()
	update(file, add...)
	want := read()
	require.Len(t, want.SecurityGroups, 2)
	require.Len(t, want.PubSubKeyPushTargets, 1)
	// same: a Method of the service notes what changed before it returns.
	same := func() {
		t.Helper()
		call(t, c, groupsID, nid(id.PublishSubscribeSecurityGroupsAddSecurityGroupFolder), "f")
		require.Equal(t, want, read())
	}
	same()
	s.sks.Close()
	same()
	targets = memTargets{{PushTarget: s.p.PushTargets()[0].PushTarget, SecurityGroups: []string{"g"}}}
	require.NoError(t, s.srv.Close())
	start()
	same()

	// What the application does after Close is not in the file.
	s.sks.Close()
	require.NoError(t, s.p.RemovePushTarget("urn:a"))
	s.sks.Close()
	same()
	require.NoError(t, s.srv.Close())

	// Close during a CloseAndUpdate that changes the service.
	start()
	cancel := ks.OnChange(func(pubsubsec.GroupEvent) { s.sks.Close() })
	u := update(sgFile(fileGroup("h")), add[0])
	cancel()
	before := want
	want = read()
	require.Greater(t, want.ConfigurationVersion, before.ConfigurationVersion)
	require.Len(t, want.SecurityGroups, 3)
	same()
	// Its Revert brings back what the file had.
	require.NoError(t, u.Revert())
	got := read()
	require.Greater(t, got.ConfigurationVersion, want.ConfigurationVersion)
	require.Equal(t, before.SecurityGroups, got.SecurityGroups)
	want = got
	same()
}

// TestPubSubConfigurationVersionSKSCloses: a SecurityKeyService that is closed
// while CloseAndUpdate changes it keeps what the ConfigurationVersion is of.
func TestPubSubConfigurationVersionSKSCloses(t *testing.T) {
	t.Parallel()
	for i := range 10 {
		s := startCfgSKS(t, newKeyService(t), pubsubsec.KeyPusherConfig{})
		c := connect(t, s.url, basic256Sha256, signAndEncrypt, "alice")
		done := make(chan struct{})
		var u *server.PubSubConfigurationUpdate
		require.Equal(t, ua.StatusOK, s.bridge(t, func(ctx context.Context) (sc ua.StatusCode) {
			go func() {
				defer close(done)
				time.Sleep(time.Duration(i) * 50 * time.Microsecond)
				s.sks.Close()
			}()
			u, sc = s.srv.UpdatePubSubConfiguration(ctx, sgFile(fileGroup("g")), false, []*ua.PubSubConfigurationRefDataType{remote.Ref(refAdd, refSG, 0, 0, 0)})
			return sc
		}))
		<-done
		cfg, err := remote.New(c).ReadConfiguration(context.Background())
		require.NoError(t, err)
		require.Equal(t, u.ChangesApplied, len(cfg.SecurityGroups) == 2)
		call(t, c, groupsID, nid(id.PublishSubscribeSecurityGroupsAddSecurityGroupFolder), "f")
		require.Equal(t, cfg.ConfigurationVersion, configVersion(t, c))
		require.NoError(t, s.srv.Close())
	}
}

// TestPubSubConfigurationVersionStore: the ConfigurationVersion survives a
// restart; a change the store refused has none.
func TestPubSubConfigurationVersionStore(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	backend := storetest.NewFaulty(&fxstore.MemoryStore{})
	p := startPSStore(t, backend, nil)
	c := testutil.NewEncryptedClient(t, p.url)
	_, err := remote.New(c).AddConnection(ctx, psConn("M", 1))
	require.NoError(t, err)
	version := configVersion(t, c)
	stored := func() uint32 {
		cfg, err := p.st.LoadPubSubConfiguration(ctx, p.uris())
		require.NoError(t, err)
		return cfg.ConfigurationVersion
	}
	require.Equal(t, version, stored())

	backend.FailApply(storetest.FailNotCommitted)
	_, err = remote.New(c).AddConnection(ctx, psConn("N", 2))
	require.ErrorIs(t, err, ua.StatusBadInternalError)
	require.Equal(t, version, configVersion(t, c))
	require.Equal(t, version, stored())

	require.NoError(t, p.srv.PersistPubSubConfiguration(ctx))
	require.Equal(t, version, stored())

	// A component that is not persisted: the configuration of a restart, which
	// has it no more, is another one, with a greater version (Part 4 §7.43).
	gone := psConn("Gone", 3)
	gone.ConnectionProperties = []*ua.KeyValuePair{{Key: &ua.QualifiedName{Name: "NotPersisted"}, Value: ua.MustVariant(true)}}
	_, err = remote.New(c).AddConnection(ctx, gone)
	require.NoError(t, err)
	require.Greater(t, configVersion(t, c), version)
	version = configVersion(t, c)
	require.Equal(t, version, stored())
	require.NoError(t, p.srv.PersistPubSubConfiguration(ctx))
	require.Equal(t, version, stored())
	p = p.restart(t, backend, nil)
	c = testutil.NewEncryptedClient(t, p.url)
	require.Greater(t, configVersion(t, c), version)
	version = configVersion(t, c)
	require.Equal(t, version, stored())
	// Without it a restart changes nothing.
	p = p.restart(t, backend, nil)
	c = testutil.NewEncryptedClient(t, p.url)
	require.Equal(t, version, configVersion(t, c))
	require.Equal(t, version, stored())
	// The application has it again before Start: a restart changes nothing.
	_, err = remote.New(c).AddConnection(ctx, gone)
	require.NoError(t, err)
	version = configVersion(t, c)
	require.NoError(t, p.srv.Close())
	require.NoError(t, p.st.Close())
	p = newPSStore(t, backend, nil)
	require.NoError(t, p.srv.ChangePubSubConfiguration(func(rt *pubsub.PubSub) error {
		_, err := rt.AddConnection(gone)
		return err
	}))
	p.start(t)
	c = testutil.NewEncryptedClient(t, p.url)
	require.Equal(t, version, configVersion(t, c))
	require.Equal(t, version, stored())
	// Gone again: the stored version is that of the whole configuration.
	id, _ := p.rt.Lookup(pubsub.KindConnection, pubsub.Root, "Gone")
	node, ok := p.srv.PubSubNodeID(id)
	require.True(t, ok)
	require.NoError(t, remote.New(c).RemoveConnection(ctx, node))
	require.Greater(t, configVersion(t, c), version)
	version = configVersion(t, c)
	require.Equal(t, version, stored())

	// The clock was set back since the last change.
	future := version + 1_000_000
	p.setConfigVersion(t, future)
	p = p.restart(t, backend, nil)
	c = testutil.NewEncryptedClient(t, p.url)
	require.Equal(t, future, configVersion(t, c))
	_, err = remote.New(c).AddConnection(ctx, psConn("N", 2))
	require.NoError(t, err)
	require.Equal(t, future+1, configVersion(t, c))
	require.Equal(t, future+1, stored())
}

// TestPubSubConfigurationVersionOwner: the components of an owner are not written,
// but the version is: a restart whose owner restored them has it, one without
// them a greater one, also when it is in the future.
func TestPubSubConfigurationVersionOwner(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	backend := &fxstore.MemoryStore{}
	p := startPSStore(t, backend, nil)
	p.srv.SetPubSubComponentOwner(&owner{names: []string{"Owned"}})
	c := testutil.NewEncryptedClient(t, p.url)
	_, err := remote.New(c).AddConnection(ctx, psConn("M", 1))
	require.NoError(t, err)
	_, err = remote.New(c).AddConnection(ctx, psConn("Owned", 2))
	require.NoError(t, err)
	_, err = remote.New(c).AddConnection(ctx, psConn("N", 3))
	require.NoError(t, err)
	require.Len(t, p.stored(t).Connections, 2)
	future := configVersion(t, c) + 1_000_000
	p.setConfigVersion(t, future)

	restart := func(owned bool) {
		t.Helper()
		require.NoError(t, p.srv.Close())
		require.NoError(t, p.st.Close())
		p = newPSStore(t, backend, nil)
		p.srv.SetPubSubComponentOwner(&owner{names: []string{"Owned"}})
		if owned {
			require.NoError(t, p.srv.ChangePubSubConfiguration(func(rt *pubsub.PubSub) error {
				_, err := rt.AddConnection(psConn("Owned", 2))
				return err
			}))
			require.Equal(t, future, p.storedConfigVersion(t), "not before Start")
		}
		p.start(t)
		c = testutil.NewEncryptedClient(t, p.url)
	}
	restart(true)
	require.Equal(t, future, configVersion(t, c), "nothing changed")
	require.Equal(t, future, p.storedConfigVersion(t))
	restart(false)
	require.Equal(t, future+1, configVersion(t, c))
	require.Equal(t, future+1, p.storedConfigVersion(t))
	restart(false)
	require.Equal(t, future+1, configVersion(t, c))
	p.srv.SetPubSubComponentOwner(nil)
	require.Equal(t, future+1, configVersion(t, c))
}

// The last ConfigurationVersion of other changes than those that undo one, and
// how many there are for them.
const (
	versionReserve = 1 << 16
	lastVersion    = math.MaxUint32 - versionReserve
)

// TestPubSubConfigurationVersionExhausted: without a greater ConfigurationVersion
// (Part 4 §7.43) no change of the configuration is begun, whatever makes it, and
// its version stays; what brings back the configuration before has one.
func TestPubSubConfigurationVersionExhausted(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	backend := &fxstore.MemoryStore{}
	p := startPSStore(t, backend, nil)
	require.NoError(t, p.srv.CheckPubSubConfigurationChange())
	_, err := p.rt.AddConnection(psConn("C", 1))
	require.NoError(t, err)
	require.NoError(t, p.srv.PersistPubSubConfiguration(ctx))
	p.setConfigVersion(t, lastVersion-1)
	p = p.restart(t, backend, nil)
	c := testutil.NewEncryptedClient(t, p.url)
	r := remote.New(c)
	before := p.rt.Configuration()

	// The last one.
	var u *server.PubSubConfigurationUpdate
	require.Equal(t, ua.StatusOK, p.call(t, func(ctx context.Context) (sc ua.StatusCode) {
		u, sc = p.srv.UpdatePubSubConfiguration(ctx, configuration2(pubsub.NewConfiguration(nil, psConn("U", 2))), true, []*ua.PubSubConfigurationRefDataType{remote.Ref(refAdd, refConn, 0, 0, 0)})
		return sc
	}))
	require.True(t, u.ChangesApplied, "%v", u.ReferenceResults)
	require.Equal(t, uint32(lastVersion), configVersion(t, c))
	require.ErrorIs(t, p.srv.CheckPubSubConfigurationChange(), server.ErrPubSubVersionExhausted)

	h := &restoringHook{srv: p.srv}
	p.srv.SetPubSubConfigurationHook(h)
	after, stored, version := p.rt.Configuration(), p.stored(t), uint32(lastVersion)
	refused := func(what string, err error) {
		t.Helper()
		require.ErrorIs(t, err, ua.StatusBadConfigurationError, what)
		requireConfig(t, after, p.rt.Configuration())
		requireConfig(t, stored, p.stored(t))
		require.Equal(t, version, configVersion(t, c), what)
		require.Equal(t, version, p.storedConfigVersion(t), what)
		require.Empty(t, h.take())
		require.Empty(t, h.moves)
	}
	all := func() {
		t.Helper()
		_, err := r.AddConnection(ctx, psConn("M", 3))
		refused("a Method", err)
		called := false
		err = p.srv.ChangePubSubConfiguration(func(*pubsub.PubSub) error {
			called = true
			return nil
		})
		refused("ChangePubSubConfiguration", err)
		require.ErrorIs(t, err, server.ErrPubSubVersionExhausted)
		require.False(t, called)
		_, err = r.UpdateConfiguration(ctx, configuration2(pubsub.NewConfiguration(nil, psConn("F", 4))), []*ua.PubSubConfigurationRefDataType{remote.Ref(refAdd, refConn, 0, 0, 0)}, true)
		refused("CloseAndUpdate", err)
	}
	all()
	p = p.restart(t, backend, nil)
	c = testutil.NewEncryptedClient(t, p.url)
	r = remote.New(c)
	requireConfig(t, after, p.rt.Configuration())
	require.Equal(t, uint32(lastVersion), configVersion(t, c))
	h = &restoringHook{srv: p.srv}
	p.srv.SetPubSubConfigurationHook(h)
	all()

	// An undo has another version.
	require.NoError(t, p.srv.UndoPubSubConfiguration(func(rt *pubsub.PubSub) error {
		cid, _ := rt.Lookup(pubsub.KindConnection, pubsub.Root, "U")
		return rt.RemoveConnection(cid)
	}, nil))
	require.Len(t, h.take(), 1)
	requireConfig(t, before, p.rt.Configuration())
	after, stored, version = p.rt.Configuration(), p.stored(t), lastVersion+1
	all()
	// The last one of all.
	p.srv.SetPubSubConfigurationHook(nil)
	p.setConfigVersion(t, math.MaxUint32)
	p = p.restart(t, backend, nil)
	c = testutil.NewEncryptedClient(t, p.url)
	r = remote.New(c)
	version = math.MaxUint32
	all()
	err = p.srv.UndoPubSubConfiguration(func(*pubsub.PubSub) error { panic("called") }, nil)
	refused("UndoPubSubConfiguration", err)
	require.NoError(t, p.srv.PersistPubSubConfiguration(ctx))
	requireConfig(t, stored, p.stored(t))

	// A server that starts with another configuration needs one.
	require.NoError(t, p.srv.Close())
	require.NoError(t, p.st.Close())
	p = newPSStore(t, backend, nil)
	require.NoError(t, p.srv.ChangePubSubConfiguration(func(rt *pubsub.PubSub) error {
		_, err := rt.AddConnection(psConn("M", 3))
		return err
	}))
	require.ErrorIs(t, p.srv.Start(ctx), server.ErrPubSubVersionExhausted)
}

// TestPubSubConfigurationVersionRevert: the Revert of the last update has a
// version, and none without one.
func TestPubSubConfigurationVersionRevert(t *testing.T) {
	t.Parallel()
	backend := &fxstore.MemoryStore{}
	p := startPSStore(t, backend, nil)
	for _, last := range []uint32{lastVersion - 1, math.MaxUint32 - 2} {
		p.setConfigVersion(t, last)
		p = p.restart(t, backend, nil)
		c := testutil.NewEncryptedClient(t, p.url)
		before := p.rt.Configuration()
		var u *server.PubSubConfigurationUpdate
		sc := p.call(t, func(ctx context.Context) (sc ua.StatusCode) {
			u, sc = p.srv.UpdatePubSubConfiguration(ctx, configuration2(pubsub.NewConfiguration(nil, psConn("U", 2))), true, []*ua.PubSubConfigurationRefDataType{remote.Ref(refAdd, refConn, 0, 0, 0)})
			return sc
		})
		if last >= lastVersion {
			require.Equal(t, ua.StatusBadConfigurationError, sc)
			require.Nil(t, u)
			continue
		}
		require.Equal(t, ua.StatusOK, sc)
		require.NoError(t, u.Revert())
		requireConfig(t, before, p.rt.Configuration())
		require.Equal(t, last+2, configVersion(t, c))
		require.Equal(t, last+2, p.storedConfigVersion(t))
	}
	// Without PubSub.
	srv, err := server.New()
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = srv.Close() })
	require.ErrorIs(t, srv.CheckPubSubConfigurationChange(), ua.StatusBadNotSupported)
	require.ErrorIs(t, srv.UndoPubSubConfiguration(nil, nil), ua.StatusBadNotSupported)
}
