// SPDX-License-Identifier: MIT

package fxserver_test

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/fxtest"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/server/pubsubstore"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
	"github.com/otfabric/go-opcua/uafx/fxacid"
	"github.com/otfabric/go-opcua/uafx/fxserver"
	"github.com/otfabric/go-opcua/uafx/fxstore"
	"github.com/otfabric/go-opcua/uafx/fxstore/storetest"
)

// newFXStored is newFX on a server whose PubSub configuration is in a
// pubsubstore on backend.
func newFXStored(t *testing.T, opts fxserver.ConnectionOptions, backend fxstore.Store) (*fx, *pubsubstore.Store) {
	t.Helper()
	st, err := pubsubstore.Open(context.Background(), backend, pubsubstore.Options{Owner: appURI})
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = st.Close() })
	return newFX(t, opts, server.WithPubSubStore(st)), st
}

func storedNames(t *testing.T, f *fx, st *pubsubstore.Store) (conns, pds []string) {
	t.Helper()
	var uris []string
	for _, n := range f.srv.Namespaces() {
		uris = append(uris, n.Name())
	}
	cfg, err := st.LoadPubSubConfiguration(context.Background(), uris)
	require.NoError(t, err)
	if cfg == nil {
		return nil, nil
	}
	for _, c := range cfg.Connections {
		conns = append(conns, c.Name)
	}
	for _, d := range cfg.PublishedDataSets {
		pds = append(pds, d.Name)
	}
	return conns, pds
}

// TestPubSubStoreCoexistence: the PubSub configuration store of the
// server (server.WithPubSubStore) leaves the components EstablishConnections
// created to the connections, which restore them with a persistent
// endpoint and drop them with a non-persistent one (Part 81 §5.5.5,
// §6.6.2), and keeps the rest: a component another mechanism added, and
// one the CommunicationConfiguration of a call added that no endpoint
// uses. After a restart each comes back once, from its own store.
func TestPubSubStoreCoexistence(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	acMem, psMem := &fxstore.MemoryStore{}, &fxstore.MemoryStore{}
	opts := fxserver.ConnectionOptions{Store: acMem}
	f, st := newFXStored(t, opts, psMem)
	require.NoError(t, f.srv.ChangePubSubConfiguration(func(rt *pubsub.PubSub) error {
		_, err := rt.AddConnection(pubsub.UDPConnection("Own", f.udp, uint16(5)))
		return err
	}))
	r := f.persistentRequest("P")
	cc := r.CommunicationConfigurations[0]
	cc.PubSubConfiguration.Connections = append(cc.PubSubConfiguration.Connections, pubsub.UDPConnection("Extra", f.udp, uint16(6)))
	cc.ConfigurationReferences = append(slices.Clone(cc.ConfigurationReferences), ref(refAdd|refConn, 2, 0, 0))
	res := f.establish(t, r)
	require.Equal(t, ua.StatusOK, res.Status, "%+v", res.ConnectionEndpointConfigurationResults[0])
	ep := res.ConnectionEndpointConfigurationResults[0].ConnectionEndpointID
	f.waitStatus(t, ep, uafx.ConnectionEndpointOperational)

	conns, pds := storedNames(t, f, st)
	require.Equal(t, []string{"Own", "Extra"}, conns, "the components the call created are the connections'")
	require.Empty(t, pds)

	f.stop(t)
	require.NoError(t, st.Close())
	f, st = newFXStored(t, opts, psMem)
	f.waitStatus(t, ep, uafx.ConnectionEndpointOperational)
	require.Empty(t, f.conns.Quarantined())
	rt := f.srv.PubSub()
	for _, name := range []string{"Own", "Extra", pubConn, subConn} {
		_, ok := rt.Lookup(pubsub.KindConnection, pubsub.Root, name)
		require.True(t, ok, name)
	}
	require.Len(t, rt.Configuration().Connections, 4)
	conns, _ = storedNames(t, f, st)
	require.Equal(t, []string{"Own", "Extra"}, conns)

	// Removed with its endpoint, the connections' components are gone from
	// both stores; a non-persistent endpoint's never reach either.
	sc, _, err := uafx.CloseConnections(ctx, f.c, f.id(ctlID), []*ua.NodeID{ep}, true)
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, sc)
	np := f.operational(t, "N", -1)
	conns, _ = storedNames(t, f, st)
	require.Equal(t, []string{"Own", "Extra"}, conns)
	f.stop(t)
	require.NoError(t, st.Close())
	f, _ = newFXStored(t, opts, psMem)
	require.Nil(t, f.srv.Node(np))
	var names []string
	for _, c := range f.srv.PubSub().Configuration().Connections {
		names = append(names, c.Name)
	}
	require.Equal(t, []string{"Own", "Extra"}, names)
}

// TestPubSubStoreCoexistenceWithoutStore: without ConnectionOptions.Store
// the components of the calls are not persisted either: they go with
// their endpoint at a restart.
func TestPubSubStoreCoexistenceWithoutStore(t *testing.T) {
	t.Parallel()
	psMem := &fxstore.MemoryStore{}
	f, st := newFXStored(t, fxserver.ConnectionOptions{}, psMem)
	f.operational(t, "N", -1)
	conns, pds := storedNames(t, f, st)
	require.Empty(t, conns)
	require.Empty(t, pds)
	f.stop(t)
	require.NoError(t, st.Close())
	f, _ = newFXStored(t, fxserver.ConnectionOptions{}, psMem)
	require.Empty(t, f.srv.PubSub().Configuration().Connections)
}

// TestPubSubStoreCoexistenceErrors: EnableConnections fails when the
// PubSub configuration store of the server does not restore, and leaves no
// owner behind; a failed write after a call is logged, and the next one
// writes.
func TestPubSubStoreCoexistenceErrors(t *testing.T) {
	t.Parallel()
	faulty := storetest.NewFaulty(&fxstore.MemoryStore{})
	st, err := pubsubstore.Open(context.Background(), faulty, pubsubstore.Options{Owner: appURI})
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = st.Close() })
	f := newFX(t, fxserver.ConnectionOptions{}, server.WithPubSubStore(st))
	request := func() *uafx.EstablishConnectionsRequest {
		// Not enabled: EnableCommunicationCmd would change the
		// configuration outside the call's own changes, and write Extra.
		r := f.fullRequest("N")
		r.CommandMask &^= uafx.EnableCommunicationCmd
		cc := r.CommunicationConfigurations[0]
		cc.PubSubConfiguration.Connections = append(cc.PubSubConfiguration.Connections, pubsub.UDPConnection("Extra", f.udp, uint16(6)))
		cc.ConfigurationReferences = append(slices.Clone(cc.ConfigurationReferences), ref(refAdd|refConn, 2, 0, 0))
		return r
	}
	// The call's own changes are not the store's, their ConfigurationVersion
	// is: without it they are not made.
	before := f.srv.PubSub().Configuration()
	faulty.FailApply(storetest.FailNotCommitted)
	res := f.establish(t, request())
	require.Equal(t, ua.StatusUncertain, res.Status)
	require.Equal(t, ua.StatusBadInternalError, res.CommunicationConfigurationResults[0].Result)
	require.Equal(t, before, f.srv.PubSub().Configuration())
	faulty.FailApply(0, storetest.FailNotCommitted)
	res = f.establish(t, request())
	require.Equal(t, ua.StatusOK, res.Status)
	conns, _ := storedNames(t, f, st)
	require.Empty(t, conns, "the hand-over failed")
	require.NoError(t, f.srv.PersistPubSubConfiguration(context.Background()))
	conns, _ = storedNames(t, f, st)
	require.Equal(t, []string{"Extra"}, conns)

	// A store that does not load fails EnableConnections.
	srv := newServer(t, testutil.AdminRoles(), server.WithPubSub(nil), server.WithPubSubStore(failingStore{}))
	ns, _, err := fxtest.PrepareConnections(srv)
	require.NoError(t, err)
	_, err = fxserver.EnableConnections(srv, ns, fxserver.ConnectionOptions{Interval: time.Millisecond})
	require.ErrorIs(t, err, fxserver.ErrConnections)
	require.ErrorIs(t, err, errLoad)
}

var errLoad = errors.New("the store does not load")

// failingStore is a server.PubSubConfigurationStore that does not load.
type failingStore struct{}

func (failingStore) LoadPubSubConfiguration(context.Context, []string) (*ua.PubSubConfiguration2DataType, error) {
	return nil, errLoad
}

func (failingStore) StorePubSubConfiguration(context.Context, *ua.PubSubConfiguration2DataType, []string) error {
	return nil
}

// TestPubSubStoreCoexistenceReader: a DataSetReader an endpoint owns in a
// ReaderGroup of the server is the connections'; the group and its
// PubSubConnection stay in the server's store.
func TestPubSubStoreCoexistenceReader(t *testing.T) {
	t.Parallel()
	f, st := newFXStored(t, fxserver.ConnectionOptions{}, &fxstore.MemoryStore{})
	require.NoError(t, f.srv.ChangePubSubConfiguration(func(rt *pubsub.PubSub) error {
		_, err := rt.AddConnection(pubsub.AttachReaderGroups(pubsub.UDPConnection(subConn, f.udp, nil), pubsub.ReaderGroup(rgName)))
		return err
	}))
	r := f.fullRequest("N")
	r.CommunicationConfigurations[0].ConfigurationReferences = []*ua.PubSubConfigurationRefDataType{
		ref(refAdd|refPDS, 0, 0, 0), ref(refAdd|refConn, 0, 0, 0), ref(refAdd|refWG, 0, 0, 0),
		ref(refAdd|refWriter, 0, 0, 0), ref(refAdd|refReader, 1, 0, 0),
	}
	res := f.establish(t, r)
	require.Equal(t, ua.StatusOK, res.Status, "%+v", res.ConnectionEndpointConfigurationResults[0])
	conns, _ := storedNames(t, f, st)
	require.Equal(t, []string{subConn}, conns)
	var uris []string
	for _, n := range f.srv.Namespaces() {
		uris = append(uris, n.Name())
	}
	cfg, err := st.LoadPubSubConfiguration(context.Background(), uris)
	require.NoError(t, err)
	require.Len(t, cfg.Connections[0].ReaderGroups, 1)
	require.Empty(t, cfg.Connections[0].ReaderGroups[0].DataSetReaders, "the reader is the endpoint's")
	rt := f.srv.PubSub()
	cid, ok := rt.Lookup(pubsub.KindConnection, pubsub.Root, subConn)
	require.True(t, ok)
	gid, ok := rt.Lookup(pubsub.KindReaderGroup, cid, rgName)
	require.True(t, ok)
	_, ok = rt.Lookup(pubsub.KindDataSetReader, gid, readerName)
	require.True(t, ok)
}

// versions are the ConfigurationVersion that is shown and the one of st.
func (f *fx) versions(t *testing.T, st *pubsubstore.Store) (shown, stored uint32) {
	t.Helper()
	v, err := f.c.Node(ua.NewNumericNodeID(0, id.PublishSubscribeConfigurationVersion)).Value(context.Background())
	require.NoError(t, err)
	cfg, err := st.LoadPubSubConfiguration(context.Background(), f.uris())
	require.NoError(t, err)
	return v.Value().(uint32), cfg.ConfigurationVersion
}

func (f *fx) uris() (out []string) {
	for _, n := range f.srv.Namespaces() {
		out = append(out, n.Name())
	}
	return out
}

// setVersion sets the ConfigurationVersion of st.
func (f *fx) setVersion(t *testing.T, st *pubsubstore.Store, v uint32) {
	t.Helper()
	cfg, err := st.LoadPubSubConfiguration(context.Background(), f.uris())
	require.NoError(t, err)
	cfg.ConfigurationVersion = v
	require.NoError(t, st.StorePubSubConfiguration(context.Background(), cfg, f.uris()))
}

// TestPubSubVersionRestart: a restart that restores the ConnectionEndpoints has
// the ConfigurationVersion and the GroupVersion before it, one that does not a
// greater ConfigurationVersion (OPC 10000-14 §9.1.3.2, OPC 10000-4 §7.43).
func TestPubSubVersionRestart(t *testing.T) {
	t.Parallel()
	acMem, psMem := &fxstore.MemoryStore{}, &fxstore.MemoryStore{}
	opts := fxserver.ConnectionOptions{Store: acMem}
	f, st := newFXStored(t, opts, psMem)
	ep := f.persistent(t, "P")
	group := f.version(t)
	shown, stored := f.versions(t, st)
	require.Equal(t, shown, stored)
	f.setVersion(t, st, shown+1_000_000)
	for range 2 {
		f.stop(t)
		require.NoError(t, st.Close())
		f, st = newFXStored(t, opts, psMem)
		f.waitStatus(t, ep, uafx.ConnectionEndpointOperational)
		require.Equal(t, group, f.version(t))
		got, stored := f.versions(t, st)
		require.Equal(t, shown+1_000_000, got)
		require.Equal(t, shown+1_000_000, stored)
	}
	f.stop(t)
	require.NoError(t, st.Close())
	f, st = newFXStored(t, fxserver.ConnectionOptions{}, psMem)
	got, stored := f.versions(t, st)
	require.Equal(t, shown+1_000_001, got)
	require.Equal(t, shown+1_000_001, stored)
}

// TestPubSubVersionExhausted: calls that change the PubSub configuration, which
// has no ConfigurationVersion for them and their rollback, change nothing; the
// Connections that are there go on.
func TestPubSubVersionExhausted(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	opts, psMem := fxserver.ConnectionOptions{Store: &fxstore.MemoryStore{}}, &fxstore.MemoryStore{}
	f, st := newFXStored(t, opts, psMem)
	ep := f.persistent(t, "P")
	const last = math.MaxUint32 - 2*(1<<16)
	f.setVersion(t, st, last)
	f.stop(t)
	require.NoError(t, st.Close())
	f, st = newFXStored(t, opts, psMem)
	f.waitStatus(t, ep, uafx.ConnectionEndpointOperational)
	before := f.srv.PubSub().Configuration()
	same := func() {
		t.Helper()
		require.Equal(t, before, f.srv.PubSub().Configuration())
		shown, stored := f.versions(t, st)
		require.Equal(t, uint32(last), shown)
		require.Equal(t, uint32(last), stored)
		f.waitStatus(t, ep, uafx.ConnectionEndpointOperational)
	}
	res := f.establish(t, f.fullRequest("N"))
	require.Equal(t, ua.StatusUncertain, res.Status)
	require.Equal(t, ua.StatusBadConfigurationError, res.CommunicationConfigurationResults[0].Result)
	require.Equal(t, ua.NewTwoByteNodeID(0), res.ConnectionEndpointConfigurationResults[0].ConnectionEndpointID)
	same()
	res = f.establish(t, &uafx.EstablishConnectionsRequest{CommandMask: uafx.EnableCommunicationCmd,
		ConnectionEndpointConfigurations: []*uafx.ConnectionEndpointConfiguration{{FunctionalEntityNode: f.id(motionID),
			ConnectionEndpoint: &uafx.ConnectionEndpointDefinition{Node: ep}}}})
	require.Equal(t, ua.StatusUncertain, res.Status)
	require.Equal(t, ua.StatusBadConfigurationError, res.ConnectionEndpointConfigurationResults[0].EnableCommunicationResult)
	same()
	for _, remove := range []bool{false, true} {
		sc, results, err := uafx.CloseConnections(ctx, f.c, f.id(ctlID), []*ua.NodeID{ep}, remove)
		require.NoError(t, err)
		require.Equal(t, ua.StatusUncertain, sc)
		require.Equal(t, []ua.StatusCode{ua.StatusBadConfigurationError}, results)
		same()
	}
	// What changes none of it goes on.
	res = f.establish(t, &uafx.EstablishConnectionsRequest{CommandMask: uafx.CreateConnectionEndpointCmd,
		ConnectionEndpointConfigurations: []*uafx.ConnectionEndpointConfiguration{{FunctionalEntityNode: f.id(motionID),
			ConnectionEndpoint: &uafx.ConnectionEndpointDefinition{Parameter: f.endpointParam("N")}}}})
	require.Equal(t, ua.StatusOK, res.Status)
	sc, results := f.close(t, true, res.ConnectionEndpointConfigurationResults[0].ConnectionEndpointID)
	require.Equal(t, ua.StatusOK, sc, results)
	same()
}

// windowStore is a server.PubSubConfigurationStore that fails n writes after the
// first skip ones.
type windowStore struct {
	*pubsubstore.Store
	mu      sync.Mutex
	skip, n int
	writes  int
}

func (w *windowStore) fail(skip, n int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.skip, w.n, w.writes = skip, n, 0
}

func (w *windowStore) StorePubSubConfiguration(ctx context.Context, cfg *ua.PubSubConfiguration2DataType, ns []string) error {
	w.mu.Lock()
	w.writes++
	fail := w.writes > w.skip && w.writes <= w.skip+w.n
	w.mu.Unlock()
	if fail {
		return errLoad
	}
	return w.Store.StorePubSubConfiguration(ctx, cfg, ns)
}

func (w *windowStore) count() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.writes
}

func newWindowStore(t *testing.T) *windowStore {
	t.Helper()
	st, err := pubsubstore.Open(context.Background(), &fxstore.MemoryStore{}, pubsubstore.Options{Owner: appURI})
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = st.Close() })
	return &windowStore{Store: st}
}

// TestPubSubStoreRestoreFails: a restore whose changes the PubSub configuration
// store of the server refuses, at any of them, leaves nothing that it added; it is
// restored, with its versions, when it is tried again. Where what it added cannot
// be removed either, it stays, and the record stays quarantined.
func TestPubSubStoreRestoreFails(t *testing.T) {
	t.Parallel()
	opts := fxserver.ConnectionOptions{Store: &fxstore.MemoryStore{}}
	w := newWindowStore(t)
	f := newFX(t, opts, server.WithPubSubStore(w))
	ep := f.persistent(t, "P")
	group := f.version(t)
	f.stop(t)
	empty := func(n int) {
		t.Helper()
		require.Empty(t, f.srv.PubSub().Configuration().Connections, n)
		require.Empty(t, f.srv.PubSub().Configuration().PublishedDataSets, n)
	}
	w.fail(1, 1) // the first write is of what the server has before
	f = newFX(t, opts, server.WithPubSubStore(w))
	q := f.conns.Quarantined()
	require.Len(t, q, 1)
	empty(0)
	writes := 0
	for ; ; writes++ {
		w.fail(writes, 1)
		if f.conns.RetryRestore(context.Background(), q[0].ID) == nil {
			break
		}
		empty(writes)
	}
	require.Greater(t, writes, 5, "the components and what is enabled")
	f.waitStatus(t, ep, uafx.ConnectionEndpointOperational)
	require.Equal(t, group, f.version(t))

	// Refused from what it enables on, its removals too.
	f.stop(t)
	w.fail(1, 1)
	f = newFX(t, opts, server.WithPubSubStore(w))
	w.fail(writes-1, math.MaxInt32)
	require.Error(t, f.conns.RetryRestore(context.Background(), q[0].ID))
	require.Len(t, f.conns.Quarantined(), 1)
	require.NotEmpty(t, f.srv.PubSub().Configuration().Connections)
	w.fail(0, 0)
	f.stop(t) // a restart has nothing of it
	f = newFX(t, opts, server.WithPubSubStore(w))
	require.Len(t, f.conns.Quarantined(), 1)
	empty(0)
	require.NoError(t, f.conns.RetryRestore(context.Background(), q[0].ID))
	f.waitStatus(t, ep, uafx.ConnectionEndpointOperational)
	require.Equal(t, group, f.version(t))
}

// TestPubSubStoreRollbackFails: a call that the store refuses at any of its
// changes is rolled back; where the store refuses that too, what it enabled stays
// enabled, until another call.
func TestPubSubStoreRollbackFails(t *testing.T) {
	t.Parallel()
	w := newWindowStore(t)
	f := newFX(t, fxserver.ConnectionOptions{}, server.WithPubSubStore(w))
	for n := 0; ; n++ {
		w.fail(n, 1)
		res := f.establish(t, f.fullRequest("N"))
		if res.Status == ua.StatusOK {
			require.Greater(t, n, 2, "the update and what is enabled")
			break
		}
		require.Empty(t, f.srv.PubSub().Configuration().Connections, n)
	}

	// What an earlier call configured is enabled by a later one.
	w = newWindowStore(t)
	f = newFX(t, fxserver.ConnectionOptions{}, server.WithPubSubStore(w))
	r := f.fullRequest("N")
	r.CommandMask &^= uafx.EnableCommunicationCmd
	res := f.establish(t, r)
	require.Equal(t, ua.StatusOK, res.Status)
	enable := &uafx.EstablishConnectionsRequest{CommandMask: uafx.EnableCommunicationCmd,
		ConnectionEndpointConfigurations: []*uafx.ConnectionEndpointConfiguration{{FunctionalEntityNode: f.id(motionID),
			ConnectionEndpoint: &uafx.ConnectionEndpointDefinition{Node: res.ConnectionEndpointConfigurationResults[0].ConnectionEndpointID}}}}
	before := f.srv.PubSub().Configuration()
	for n := 0; ; n++ {
		w.fail(n, 1)
		res := f.establish(t, enable)
		if res.Status == ua.StatusOK {
			require.Equal(t, 2, n, "the reader and the writer")
			break
		}
		require.Equal(t, before, f.srv.PubSub().Configuration(), n)
		w.fail(0, 0)
	}
	require.NotEqual(t, before, f.srv.PubSub().Configuration())

	w = newWindowStore(t)
	f = newFX(t, fxserver.ConnectionOptions{}, server.WithPubSubStore(w))
	res = f.establish(t, r)
	require.Equal(t, ua.StatusOK, res.Status)
	enable.ConnectionEndpointConfigurations[0].ConnectionEndpoint.Node = res.ConnectionEndpointConfigurationResults[0].ConnectionEndpointID
	before = f.srv.PubSub().Configuration()
	w.fail(1, 3) // the second thing to enable, its settling, and the rollback of the first
	require.Equal(t, ua.StatusUncertain, f.establish(t, enable).Status)
	require.Equal(t, 4, w.count())
	require.NotEqual(t, before, f.srv.PubSub().Configuration())
	// Nothing is undone of what is gone.
	w.fail(0, 0)
	require.NoError(t, fxserver.UndoAt(f.conns, "nothing", func(*pubsub.PubSub, pubsub.ComponentID) error { return errLoad }))
	require.Equal(t, ua.StatusOK, f.establish(t, enable).Status)
}

// TestPubSubStoreReenableFails: an endpoint demands the reader and the writer of a
// connection that the update of another call replaces. What the store refuses to
// enable again does not keep the rest from it, also under the ComponentIDs that the
// refused change gave it, and a call that is rolled back leaves the endpoint with
// what it had.
func TestPubSubStoreReenableFails(t *testing.T) {
	t.Parallel()
	w := newWindowStore(t)
	f := newFX(t, fxserver.ConnectionOptions{}, server.WithPubSubStore(w))
	config := func() *ua.PubSubConfiguration2DataType {
		cfg := f.pubsubConfig(0)
		cfg.Connections[0].ReaderGroups, cfg.Connections = cfg.Connections[1].ReaderGroups, cfg.Connections[:1]
		return cfg
	}
	r := f.fullRequest("P")
	r.ConnectionEndpointConfigurations[0].CommunicationLinks.DataSetReaderRef = ref(refReader, 0, 0, 0)
	r.CommunicationConfigurations[0] = &uafx.PubSubCommunicationConfiguration{PubSubConfiguration: config(), ConfigurationReferences: []*ua.PubSubConfigurationRefDataType{
		ref(refAdd|refPDS, 0, 0, 0), ref(refAdd|refConn, 0, 0, 0), ref(refAdd|refWG, 0, 0, 0), ref(refAdd|refRG, 0, 0, 0),
		ref(refAdd|refWriter, 0, 0, 0), ref(refAdd|refReader, 0, 0, 0)}}
	res := f.establish(t, r)
	require.Equal(t, ua.StatusOK, res.Status)
	ep := res.ConnectionEndpointConfigurationResults[0].ConnectionEndpointID
	// enabled counts what is of the reader and the writer, which the endpoint
	// references, and tells whether the connection is.
	enabled := func() (n int, conn bool) {
		t.Helper()
		for _, ci := range f.srv.PubSub().Components() {
			var to uint32
			switch ci.Kind {
			case pubsub.KindConnection:
				conn = ci.Enabled
				continue
			case pubsub.KindDataSetReader:
				to = fxacid.ToDataSetReader
			case pubsub.KindDataSetWriter:
				to = fxacid.ToDataSetWriter
			default:
				continue
			}
			if ci.Enabled {
				n++
			}
			node, ok := f.srv.PubSubNodeID(ci.ID)
			require.True(t, ok)
			require.Equal(t, []*ua.NodeID{node}, f.targets(t, ep, to))
		}
		return n, conn
	}
	for n, want := range []struct {
		status ua.StatusCode
		n      int
		conn   bool
	}{
		{ua.StatusUncertain, 2, true}, // the update
		{ua.StatusOK, 1, true},        // the reader or the writer
		{ua.StatusOK, 2, true},        // the connection, for the first of them
		{ua.StatusOK, 1, true},        // the other one
		{ua.StatusOK, 2, true},
	} {
		w.fail(n, 1)
		r := f.joinRequest(false, false)
		r.ConnectionEndpointConfigurations[0].ConnectionEndpoint.Parameter.Name = fmt.Sprint("Q", n)
		cfg := config()
		cfg.Connections[0].Enabled = false
		r.CommunicationConfigurations[0] = &uafx.PubSubCommunicationConfiguration{PubSubConfiguration: cfg, ConfigurationReferences: []*ua.PubSubConfigurationRefDataType{
			ref(ua.PubSubConfigurationRefMaskElementModify|refConn, 0, 0, 0), ref(ua.PubSubConfigurationRefMaskElementModify|refWriter, 0, 0, 0),
			ref(ua.PubSubConfigurationRefMaskElementModify|refReader, 0, 0, 0)}}
		require.Equal(t, want.status, f.establish(t, r).Status, n)
		on, conn := enabled()
		require.Equal(t, want.n, on, n)
		require.Equal(t, want.conn, conn, n)
	}
	// The store refuses to enable what the call enables, and then its roll back.
	interval := func() float64 {
		return f.srv.PubSub().Configuration().Connections[0].WriterGroups[0].PublishingInterval
	}
	before := interval()
	for n := 1; interval() == before; n++ {
		require.Less(t, n, 10)
		w.fail(n, 3)
		r := f.fullRequest(fmt.Sprint("R", n))
		r.ConnectionEndpointConfigurations[0].CommunicationLinks.DataSetReaderRef = ref(refReader, 0, 0, 0)
		cfg := config()
		cfg.Connections[0].Enabled = false
		cfg.Connections[0].WriterGroups[0].PublishingInterval += float64(n)
		r.CommunicationConfigurations[0] = &uafx.PubSubCommunicationConfiguration{PubSubConfiguration: cfg, ConfigurationReferences: []*ua.PubSubConfigurationRefDataType{
			ref(ua.PubSubConfigurationRefMaskElementModify|refConn, 0, 0, 0), ref(ua.PubSubConfigurationRefMaskElementModify|refWG, 0, 0, 0),
			ref(ua.PubSubConfigurationRefMaskElementModify|refWriter, 0, 0, 0), ref(ua.PubSubConfigurationRefMaskElementModify|refReader, 0, 0, 0)}}
		require.Equal(t, ua.StatusUncertain, f.establish(t, r).Status)
		w.fail(0, 0)
		enabled()
	}
}
