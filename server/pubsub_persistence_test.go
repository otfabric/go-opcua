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

func gvServer(t *testing.T, st server.PubSubConfigurationStore, cfg *ua.PubSubConfigurationDataType) *server.Server {
	t.Helper()
	srv, err := server.New(server.EndPoint("localhost", 0), server.InsecureNoSecurity(),
		server.EnableAuthMode(ua.UserTokenTypeAnonymous), server.WithPubSub(cfg), server.WithPubSubStore(st))
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = srv.Close() })
	return srv
}

// TestPubSubInitialPersistence: the configuration of WithPubSub is in an empty
// store, with its versions, before it is published (OPC 10000-14 §9.1.2); if it
// cannot be stored the server does not start, and the next one does.
func TestPubSubInitialPersistence(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, fault := range []storetest.Fault{0, storetest.FailNotCommitted, storetest.FailLost, storetest.FailApplied} {
		t.Run(fmt.Sprint(fault), func(t *testing.T) {
			t.Parallel()
			mem := &fxstore.MemoryStore{}
			f := storetest.NewFaulty(mem)
			w := newWire(t)
			initial := server.WithPubSub(pubsub.NewConfiguration([]*ua.PublishedDataSetDataType{gvDataSet()}, gvConn(w.url, gvGroup(0, 1))))
			p := newPSStore(t, f, nil, initial)
			if fault != 0 {
				f.FailApply(fault)
				require.ErrorIs(t, p.srv.Start(ctx), ua.StatusBadInternalError)
				require.Empty(t, w.all())
				require.NoError(t, p.srv.Close())
				require.NoError(t, p.st.Close())
				w.quiet(t)
				require.Empty(t, w.all(), "nothing was published")
				p = newPSStore(t, f, nil, initial)
			}
			p.start(t)
			v := gvOf(t, p.rt)
			require.Equal(t, v, versionIn(p.stored(t)))
			requireConfig(t, p.rt.Configuration(), p.stored(t))
			version := configVersion(t, testutil.NewEncryptedClient(t, p.url))
			require.Equal(t, version, p.storedConfigVersion(t))
			w.wait(t, v, 1)

			// A restart that changes nothing writes nothing, and what was
			// published has its versions.
			require.NoError(t, p.srv.Close())
			require.NoError(t, p.st.Close())
			n := f.Applies()
			p = newPSStore(t, f, nil, server.WithPubSub(pubsub.NewConfiguration(nil, psConn("other", 9))))
			opened := f.Applies() - n
			p.start(t)
			require.Equal(t, n+opened, f.Applies())
			require.Equal(t, v, gvOf(t, p.rt))
			require.Equal(t, version, configVersion(t, testutil.NewEncryptedClient(t, p.url)))
			w.resumes(t)
			w.oneLayout(t)
		})
	}
}

// TestPubSubInitialPersistenceEmpty: a store that holds an empty configuration is
// not one that holds none.
func TestPubSubInitialPersistenceEmpty(t *testing.T) {
	t.Parallel()
	initial := pubsub.NewConfiguration(nil, psConn("Initial", 1))
	st := &gvStore{keeps: true, cfg: &ua.PubSubConfiguration2DataType{Enabled: true}}
	srv := gvServer(t, st, initial)
	require.NoError(t, srv.Start(context.Background()))
	require.Empty(t, srv.PubSub().Configuration().Connections)
	cfg, version := st.stored()
	require.Empty(t, cfg.Connections)
	require.NotZero(t, version)
	require.Equal(t, int32(1), st.tries.Load(), "it had no ConfigurationVersion")
	require.NoError(t, srv.Close())
	srv = gvServer(t, st, initial)
	require.NoError(t, srv.Start(context.Background()))
	require.Empty(t, srv.PubSub().Configuration().Connections)
	require.Equal(t, int32(1), st.tries.Load())

	// An empty configuration is stored as well.
	st = &gvStore{keeps: true}
	srv = gvServer(t, st, nil)
	require.NoError(t, srv.Start(context.Background()))
	cfg, version = st.stored()
	require.NotNil(t, cfg)
	require.NotZero(t, version)
	require.NoError(t, srv.Close())
	srv = gvServer(t, st, initial)
	require.NoError(t, srv.Start(context.Background()))
	require.Empty(t, srv.PubSub().Configuration().Connections)

	// One that was changed before Start: the change is stored, and has a version
	// when the server starts.
	st = &gvStore{keeps: true}
	srv = gvServer(t, st, initial)
	require.NoError(t, srv.ChangePubSubConfiguration(func(rt *pubsub.PubSub) error {
		_, err := rt.AddConnection(psConn("Second", 2))
		return err
	}))
	cfg, version = st.stored()
	require.Len(t, cfg.Connections, 2)
	require.Zero(t, version)
	require.NoError(t, srv.Start(context.Background()))
	cfg, version = st.stored()
	require.Len(t, cfg.Connections, 2)
	require.NotZero(t, version)
}

// TestPubSubStoreCorrupted: a store that cannot be read, or that holds what is not
// valid, is not written.
func TestPubSubStoreCorrupted(t *testing.T) {
	t.Parallel()
	invalid := &ua.PubSubConfiguration2DataType{Connections: []*ua.PubSubConnectionDataType{{}}}
	state := &ua.PubSubConfiguration2DataType{ConfigurationProperties: []*ua.KeyValuePair{
		{Key: &ua.QualifiedName{Name: "go-opcua.PubSubState"}, Value: ua.MustVariant([]byte("x"))}}}
	for name, st := range map[string]*gvStore{
		"load": {noLoad: true}, "invalid": {keeps: true, cfg: invalid}, "state": {keeps: true, cfg: state},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			before := st.cfg
			srv := gvServer(t, st, pubsub.NewConfiguration(nil, psConn("Initial", 1)))
			ctx := context.Background()
			require.Error(t, srv.ChangePubSubConfiguration(func(*pubsub.PubSub) error { panic("called") }))
			require.Error(t, srv.UndoPubSubConfiguration(func(*pubsub.PubSub) error { panic("called") }, nil))
			require.Error(t, srv.PersistPubSubConfiguration(ctx))
			require.Error(t, srv.Start(ctx))
			require.Zero(t, st.tries.Load())
			require.Same(t, before, st.cfg)
		})
	}
}

// TestPubSubStoreRemovedGroup: a WriterGroup that was removed before a restart and
// is added after it has a greater GroupVersion than it had, also if its versions
// are in the future (OPC 10000-4 §7.43).
func TestPubSubStoreRemovedGroup(t *testing.T) {
	t.Parallel()
	backend := &fxstore.MemoryStore{}
	p := startPSStore(t, backend, nil)
	w := newWire(t)
	const future = 4_000_000_000
	gvSetUp(t, p.srv, w.url, gvGroup(future, 1))
	w.wait(t, future, 1)
	require.NoError(t, p.srv.ChangePubSubConfiguration(func(rt *pubsub.PubSub) error {
		c, _ := gvIDs(rt)
		return rt.RemoveConnection(c)
	}))
	p = p.restart(t, backend, nil)
	p = p.restart(t, backend, nil)
	require.NoError(t, p.srv.ChangePubSubConfiguration(func(rt *pubsub.PubSub) error {
		_, err := rt.AddConnection(gvConn(w.url, gvGroup(0, 1, 2)))
		return err
	}))
	require.Equal(t, uint32(future+1), gvOf(t, p.rt))
	w.wait(t, future+1, 1, 2)
	w.oneLayout(t)
	// One that is not persisted.
	require.NoError(t, p.srv.ChangePubSubConfiguration(func(rt *pubsub.PubSub) error {
		c, _ := gvIDs(rt)
		return rt.RemoveConnection(c)
	}))
	np := gvConn(w.url, gvGroup(future+10, 1))
	np.ConnectionProperties = []*ua.KeyValuePair{{Key: &ua.QualifiedName{Name: "NotPersisted"}, Value: ua.MustVariant(true)}}
	require.NoError(t, p.srv.ChangePubSubConfiguration(func(rt *pubsub.PubSub) error {
		_, err := rt.AddConnection(np)
		return err
	}))
	w.wait(t, future+10, 1)
	p = p.restart(t, backend, nil)
	require.NoError(t, p.srv.ChangePubSubConfiguration(func(rt *pubsub.PubSub) error {
		_, err := rt.AddConnection(gvConn(w.url, gvGroup(0, 1, 2, 3)))
		return err
	}))
	require.Equal(t, uint32(future+11), gvOf(t, p.rt))
	w.oneLayout(t)
}

// TestGroupVersionReserve: a CloseAndUpdate whose WriterGroup has no GroupVersion
// is refused before anything changes; the Revert of the last update has one.
func TestGroupVersionReserve(t *testing.T) {
	t.Parallel()
	backend := &fxstore.MemoryStore{}
	p := startPSStore(t, backend, nil)
	w := newWire(t)
	const last = pubsub.LastGroupVersion
	gvSetUp(t, p.srv, w.url, gvGroup(last-1, 1))
	w.wait(t, last-1, 1)
	np := gvWriter(3)
	np.DataSetWriterProperties = []*ua.KeyValuePair{{Key: &ua.QualifiedName{Name: "NotPersisted"}, Value: ua.MustVariant(true)}}
	addNP := func(rt *pubsub.PubSub) error {
		_, g := gvIDs(rt)
		_, err := rt.AddDataSetWriter(g, np)
		return err
	}
	// Its GroupVersion would leave none for a restart.
	require.ErrorIs(t, p.srv.ChangePubSubConfiguration(addNP), pubsub.ErrGroupVersionExhausted)
	require.Equal(t, uint32(last-1), gvOf(t, p.rt))

	var u *server.PubSubConfigurationUpdate
	update := func(op ua.PubSubConfigurationRefMask, n uint16) ua.StatusCode {
		return p.call(t, func(ctx context.Context) (sc ua.StatusCode) {
			u, sc = p.srv.UpdatePubSubConfiguration(ctx, configuration2(pubsub.NewConfiguration(nil, gvConn(w.url, gvGroup(0, 1, 2)))), true,
				[]*ua.PubSubConfigurationRefDataType{remote.Ref(op, refWriter, 0, 0, n)})
			return sc
		})
	}
	require.Equal(t, ua.StatusOK, update(refAdd, 1))
	w.wait(t, last, 1, 2)
	revert := u
	require.NoError(t, revert.Revert())
	w.wait(t, last+1, 1)
	require.Equal(t, uint32(last+1), versionIn(p.stored(t)))
	ids := p.rt.Components()
	require.Equal(t, ua.StatusBadConfigurationError, update(refAdd, 1))
	require.Equal(t, ids, p.rt.Components(), "nothing was removed and added again")
	// The last change that undoes one keeps a DataSetWriter that is not persisted.
	require.NoError(t, p.srv.UndoPubSubConfiguration(addNP, nil))
	require.Equal(t, uint32(last+2), gvOf(t, p.rt))
	require.Equal(t, uint32(last+2), versionIn(p.stored(t)))
	p = p.restart(t, backend, nil)
	require.Equal(t, uint32(last+3), gvOf(t, p.rt))
	p = p.restart(t, backend, nil)
	require.Equal(t, uint32(last+3), gvOf(t, p.rt))
	w.resumes(t)
	w.oneLayout(t)
}

// sksPersistence is a server with a Security Key Service and a WriterGroup on the
// wire, in stores that fail on demand.
type sksPersistence struct {
	*cfgSKS
	groups *memGroups
	st     *gvStore
	w      *wire
	hook   *revertHook
	url    string
}

func newSKSPersistence(t *testing.T, opts ...server.Option) *sksPersistence {
	t.Helper()
	x := &sksPersistence{groups: &memGroups{}, st: &gvStore{}, w: newWire(t), hook: &revertHook{}}
	ks, err := pubsubsec.OpenKeyService(context.Background(), x.groups)
	require.NoError(t, err)
	x.cfgSKS = startCfgSKS(t, ks, pubsubsec.KeyPusherConfig{}, append([]server.Option{server.WithPubSubStore(x.st)}, opts...)...)
	gvSetUp(t, x.srv, x.w.url, gvGroup(10, 1))
	x.w.wait(t, 10, 1)
	x.srv.SetPubSubConfigurationHook(x.hook)
	return x
}

// update adds a DataSetWriter, a SecurityGroup and a DefaultSecurityKeyService.
func (x *sksPersistence) update(t *testing.T) (u *server.PubSubConfigurationUpdate, sc ua.StatusCode) {
	t.Helper()
	file := topFile("urn:sks", gvConn(x.w.url, gvGroup(0, 1, 2)))
	file.SecurityGroups = []*ua.SecurityGroupDataType{fileGroup("g")}
	sc = x.bridge(t, func(ctx context.Context) (sc ua.StatusCode) {
		u, sc = x.srv.UpdatePubSubConfiguration(ctx, file, true, []*ua.PubSubConfigurationRefDataType{
			remote.Ref(refAdd, refWriter, 0, 0, 1), remote.Ref(refAdd, refSG, 0, 0, 0)})
		return sc
	})
	return u, sc
}

// state is what a configuration client and the store see.
func (x *sksPersistence) state(t *testing.T) func() {
	t.Helper()
	cfg, v := x.srv.PubSub().Configuration(), gvOf(t, x.srv.PubSub())
	stored, version := x.st.stored()
	services, groups := x.srv.PubSubDefaultSecurityKeyServices(), x.ks.SecurityGroups()
	c := connect(t, x.cfgSKS.url, basic256Sha256, signAndEncrypt, "alice")
	shown := configVersion(t, c)
	require.Equal(t, shown, version)
	return func() {
		t.Helper()
		requireConfig(t, cfg, x.srv.PubSub().Configuration())
		require.Equal(t, v, gvOf(t, x.srv.PubSub()))
		require.Equal(t, v, readVersion(t, gvProperty(t, c, x.srv)))
		got, gotVersion := x.st.stored()
		requireConfig(t, stored, got)
		require.Equal(t, version, gotVersion)
		require.Equal(t, shown, configVersion(t, c))
		require.Equal(t, services, x.srv.PubSubDefaultSecurityKeyServices())
		require.Equal(t, groups, x.ks.SecurityGroups())
	}
}

var errDisk = errors.New("disk full")

// TestPubSubConfigurationSKS_Commit: an update that the Security Key Service
// refuses leaves everything as it was, its ConfigurationVersion included, also
// if it refuses it after the rest was stored (OPC 10000-14 §9.1.2, §9.1.3.7.6).
func TestPubSubConfigurationSKS_Commit(t *testing.T) {
	t.Parallel()
	clk := newSettleClock()
	x := newSKSPersistence(t, clk.option())
	// Refused before anything changes.
	ids, before := x.srv.PubSub().Components(), x.srv.PubSub().Configuration()
	server.SetPubSubBeforeReconcile(x.srv, func() {
		_ = x.ks.AddSecurityGroup(pubsubsec.SecurityGroupConfig{SecurityGroupID: "g", SecurityPolicyURI: pubsubsec.PolicyURIAes256CTR, KeyLifetime: time.Hour})
	})
	_, sc := x.update(t)
	require.NotEqual(t, ua.StatusOK, sc)
	server.SetPubSubBeforeReconcile(x.srv, nil)
	require.Equal(t, ids, x.srv.PubSub().Components())
	require.Zero(t, x.hook.counts())
	// The SecurityGroup of the application is a change, and that it goes another one.
	require.NoError(t, x.ks.RemoveSecurityGroup("g"))
	require.NoError(t, x.srv.PersistPubSubConfiguration(context.Background()))
	requireConfig(t, before, x.srv.PubSub().Configuration())
	require.Equal(t, uint32(10), gvOf(t, x.srv.PubSub()))
	same, tries := x.state(t), x.st.tries.Load()

	// Refused when it is committed: the store has the configuration before again.
	x.groups.set(errDisk)
	_, sc = x.update(t)
	require.Equal(t, ua.StatusBadInternalError, sc)
	same()
	require.Equal(t, tries+2, x.st.tries.Load())
	require.Equal(t, [2]int{1, 1}, x.hook.counts())
	x.w.resumes(t)

	// Which does not succeed: the WriterGroup does not publish until it does.
	x.st.failWith(nil, errDisk, errDisk)
	_, sc = x.update(t)
	require.Equal(t, ua.StatusBadInternalError, sc)
	require.Equal(t, uint32(10), gvOf(t, x.srv.PubSub()))
	x.w.quiet(t)
	clk.eventually(t, func() bool { return x.st.tries.Load() == 4 })
	x.w.resumes(t)
	same()

	// The store of the SecurityGroups is written again as well.
	n := x.groups.writes()
	x.groups.set(nil)
	clk.eventually(t, func() bool { return x.groups.writes() > n })
	n = x.groups.writes()
	_, sc = x.update(t)
	require.Equal(t, ua.StatusOK, sc)
	require.Equal(t, n+1, x.groups.writes())
	v := gvOf(t, x.srv.PubSub())
	require.Greater(t, v, uint32(10))
	x.w.wait(t, v, 1, 2)
	x.w.oneLayout(t)
}

// TestPubSubConfigurationSKS_RevertFails: a Revert that the store or the Security
// Key Service refuses leaves the update as it is, and can be tried again.
func TestPubSubConfigurationSKS_RevertFails(t *testing.T) {
	t.Parallel()
	x := newSKSPersistence(t)
	before := x.srv.PubSub().Configuration()
	u, sc := x.update(t)
	require.Equal(t, ua.StatusOK, sc)
	v := gvOf(t, x.srv.PubSub())
	x.w.wait(t, v, 1, 2)
	same := x.state(t)

	x.st.failWith(errDisk)
	require.ErrorIs(t, u.Revert(), ua.StatusBadInternalError)
	same()
	x.groups.set(errDisk)
	require.ErrorIs(t, u.Revert(), ua.StatusBadInternalError)
	same()
	x.groups.set(nil)
	last := configVersion(t, connect(t, x.cfgSKS.url, basic256Sha256, signAndEncrypt, "alice"))
	server.SetPubSubVersion(x.srv, math.MaxUint32)
	require.ErrorIs(t, u.Revert(), server.ErrPubSubVersionExhausted)
	server.SetPubSubVersion(x.srv, last)
	same()

	require.NoError(t, u.Revert())
	require.Empty(t, x.ks.SecurityGroups())
	require.Empty(t, x.srv.PubSubDefaultSecurityKeyServices())
	require.Len(t, x.srv.PubSub().Configuration().Connections[0].WriterGroups[0].DataSetWriters, len(before.Connections[0].WriterGroups[0].DataSetWriters))
	require.Greater(t, gvOf(t, x.srv.PubSub()), v)
	x.w.wait(t, gvOf(t, x.srv.PubSub()), 1)
	x.w.oneLayout(t)
}
