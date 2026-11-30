// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"errors"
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
	ctx := context.Background()
	v, err := c.Node(nid(id.PublishSubscribeConfigurationVersion)).Value(ctx)
	require.NoError(t, err)
	file, err := remote.New(c).ReadConfiguration(ctx)
	require.NoError(t, err)
	require.Equal(t, v.Value(), file.ConfigurationVersion)
	return file.ConfigurationVersion
}

// TestPubSubConfigurationVersion: each change of the configuration has a new,
// greater ConfigurationVersion (OPC 10000-14 §9.1.3.2, §9.1.3.7.6, OPC 10000-4
// §7.43), what changes nothing has not, and the version of a file that is
// written is ignored. Without a hook and without a store.
func TestPubSubConfigurationVersion(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	srv, url := testutil.NewTestServer(t, testutil.AdminRoles(), server.WithPubSub(nil))
	c := testutil.NewTestClient(t, url)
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
}

// TestPubSubConfigurationVersionSKS: a CloseAndUpdate of SecurityGroups only and
// its Revert have a new ConfigurationVersion.
func TestPubSubConfigurationVersionSKS(t *testing.T) {
	s := startCfgSKS(t, newKeyService(t), pubsubsec.KeyPusherConfig{})
	c := connect(t, s.url, basic256Sha256, signAndEncrypt, "alice")
	version := configVersion(t, c)
	var u *server.PubSubConfigurationUpdate
	update := func(name string) ua.StatusCode {
		return s.bridge(t, func(ctx context.Context) (sc ua.StatusCode) {
			u, sc = s.srv.UpdatePubSubConfiguration(ctx, sgFile(fileGroup(name)), true, []*ua.PubSubConfigurationRefDataType{remote.Ref(refAdd, refSG, 0, 0, 0)})
			return sc
		})
	}
	require.Equal(t, ua.StatusOK, update("g"))
	v := configVersion(t, c)
	require.Greater(t, v, version)
	require.NoError(t, u.Revert())
	version = configVersion(t, c)
	require.Greater(t, version, v)
	require.NoError(t, u.Revert())
	require.Equal(t, version, configVersion(t, c), "reverted already")
}

// TestPubSubConfigurationVersionStore: the ConfigurationVersion survives a
// restart; a change the store refused has none.
func TestPubSubConfigurationVersionStore(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	backend := storetest.NewFaulty(&fxstore.MemoryStore{})
	p := startPSStore(t, backend, nil)
	c := testutil.NewTestClient(t, p.url)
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
	c = testutil.NewTestClient(t, p.url)
	require.Greater(t, configVersion(t, c), version)
	version = configVersion(t, c)
	require.Equal(t, version, stored())
	// Without it a restart changes nothing.
	p = p.restart(t, backend, nil)
	c = testutil.NewTestClient(t, p.url)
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
	c = testutil.NewTestClient(t, p.url)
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
	c = testutil.NewTestClient(t, p.url)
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
	c := testutil.NewTestClient(t, p.url)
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
		c = testutil.NewTestClient(t, p.url)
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
	c := testutil.NewTestClient(t, p.url)
	r := remote.New(c)
	before := p.rt.Configuration()

	// The last one.
	var u *server.PubSubConfigurationUpdate
	require.Equal(t, ua.StatusOK, p.call(t, func(ctx context.Context) (sc ua.StatusCode) {
		u, sc = p.srv.UpdatePubSubConfiguration(ctx, configuration2(pubsub.NewConfiguration(nil, psConn("U", 2))), true, []*ua.PubSubConfigurationRefDataType{remote.Ref(refAdd, refConn, 0, 0, 0)})
		return sc
	}))
	require.True(t, u.ChangesApplied)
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
	c = testutil.NewTestClient(t, p.url)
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
	c = testutil.NewTestClient(t, p.url)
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
		c := testutil.NewTestClient(t, p.url)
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
