// SPDX-License-Identifier: MIT

package fxserver_test

import (
	"context"
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/fxtest"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/server/pubsubstore"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
	"github.com/otfabric/go-opcua/uafx/fxserver"
	"github.com/otfabric/go-opcua/uafx/fxstore"
	"github.com/otfabric/go-opcua/uafx/fxstore/storetest"
)

// version is the GroupVersion of the WriterGroup of pubsubConfig.
func (f *fx) version(t *testing.T) uint32 {
	t.Helper()
	v, err := f.srv.PubSub().GroupVersion(f.lookupGroup(t, pubConn, wgName))
	require.NoError(t, err)
	return v
}

// writers are the DataSetWriters of the WriterGroup of pubsubConfig.
func (f *fx) writers(t *testing.T) (out []string) {
	t.Helper()
	g, err := f.srv.PubSub().WriterGroupConfig(f.lookupGroup(t, pubConn, wgName))
	require.NoError(t, err)
	for _, w := range g.DataSetWriters {
		out = append(out, w.Name)
	}
	return out
}

// secondWriter establishes the persistent endpoint name with a DataSetWriter of
// its own in the WriterGroup of pubsubConfig.
func (f *fx) secondWriter(t *testing.T, name string) *ua.NodeID {
	t.Helper()
	res := f.establish(t, f.secondRequest(name))
	require.Equal(t, ua.StatusOK, res.Status, "%+v", res.ConnectionEndpointConfigurationResults[0])
	return res.ConnectionEndpointConfigurationResults[0].ConnectionEndpointID
}

func (f *fx) secondRequest(name string) *uafx.EstablishConnectionsRequest {
	r := f.publisherRequest(name, 10, 12)
	cfg := r.CommunicationConfigurations[0].PubSubConfiguration
	cfg.Connections[0].Name, cfg.Connections[0].WriterGroups[0].Name = pubConn, wgName
	r.CommunicationConfigurations[0].ConfigurationReferences = []*ua.PubSubConfigurationRefDataType{ref(refAdd|refPDS, 0, 0, 0), ref(refAdd|refWriter, 0, 0, 0)}
	return r
}

// foreignWriter adds a DataSetWriter that is no endpoint's to the WriterGroup
// of pubsubConfig, as a client.
func (f *fx) foreignWriter(t *testing.T, id uint16) ua.StatusCode {
	t.Helper()
	cfg := f.pubsubConfig(0)
	w := cfg.Connections[0].WriterGroups[0].DataSetWriters[0]
	w.Name, w.DataSetWriterID = "foreign", id
	return f.update(t, cfg, ref(refAdd|refWriter, 0, 0, 0))
}

// TestGroupVersionRestart: the GroupVersion of the WriterGroup of persistent
// endpoints is the same after a restart that restores its layout, and greater
// with another one (Part 14 §6.3.1.1.2, Part 81 §6.6.2).
func TestGroupVersionRestart(t *testing.T) {
	t.Parallel()
	const late = "urn:go-opcua:uafx:test:late"
	mem := &fxstore.MemoryStore{}
	opts := fxserver.ConnectionOptions{Store: mem}
	f := newFX(t, opts)
	f.persistent(t, "P")
	v1 := f.version(t)
	require.NotZero(t, v1)
	f = f.restart(t, opts)
	require.Equal(t, v1, f.version(t))

	ep2 := f.secondWriter(t, "S")
	v2 := f.version(t)
	require.Greater(t, v2, v1)
	f = f.restart(t, opts)
	require.Empty(t, f.conns.Quarantined())
	require.Equal(t, v2, f.version(t))
	require.Equal(t, []string{writerName, "SW"}, f.writers(t))

	// Without the second endpoint: another layout.
	f.stop(t)
	require.Equal(t, 1, rewrite(t, mem, "ep/", func(v []byte) ([]byte, bool) {
		if _, ok, err := fxserver.NotOwner(v, "S"); err != nil || !ok {
			return v, false
		}
		out, err := fxserver.WithLateNode(v, late, "late-1")
		require.NoError(t, err)
		return out, true
	}))
	f = newFX(t, opts)
	require.Len(t, f.conns.Quarantined(), 1)
	require.Equal(t, []string{writerName}, f.writers(t))
	require.Greater(t, f.version(t), v2)
	require.NotNil(t, ep2)
}

// TestGroupVersionClose: an endpoint that is removed takes its DataSetWriter
// from the WriterGroup of another, also in a removal the restart completes.
func TestGroupVersionClose(t *testing.T) {
	t.Parallel()
	mem := &fxstore.MemoryStore{}
	opts := fxserver.ConnectionOptions{Store: mem}
	f := newFX(t, opts)
	ep := f.persistent(t, "P")
	ep2 := f.secondWriter(t, "S")
	v2 := f.version(t)
	sc, res := f.close(t, true, ep2)
	require.Equal(t, ua.StatusOK, sc, "%v", res)
	v3 := f.version(t)
	require.Greater(t, v3, v2)
	f = f.restart(t, opts)
	require.Equal(t, v3, f.version(t))
	require.Equal(t, []string{writerName}, f.writers(t))
	f.waitStatus(t, ep, uafx.ConnectionEndpointOperational)

	f.secondWriter(t, "T")
	v4 := f.version(t)
	f.stop(t)
	require.Equal(t, 1, rewrite(t, mem, "ep/", func(v []byte) ([]byte, bool) {
		if _, ok, err := fxserver.NotOwner(v, "T"); err != nil || !ok {
			return v, false
		}
		out, err := fxserver.RemovePending(v)
		require.NoError(t, err)
		return out, true
	}))
	f = newFX(t, opts)
	require.Equal(t, []string{writerName}, f.writers(t))
	require.Greater(t, f.version(t), v4)
}

// TestGroupVersionForeignWriter: a DataSetWriter that no record restores is not
// in the layout of a restart, which has a GroupVersion of its own; without one
// the change is refused.
func TestGroupVersionForeignWriter(t *testing.T) {
	t.Parallel()
	opts := fxserver.ConnectionOptions{Store: &fxstore.MemoryStore{}}
	f := newFX(t, opts)
	f.persistent(t, "P")
	require.Equal(t, ua.StatusOK, f.foreignWriter(t, 13))
	v := f.version(t)
	f = f.restart(t, opts)
	require.Equal(t, []string{writerName}, f.writers(t))
	require.Greater(t, f.version(t), v)
	v = f.version(t)
	f = f.restart(t, opts)
	require.Equal(t, v, f.version(t))

	require.Equal(t, ua.StatusOK, f.foreignWriter(t, 14))
	v = f.version(t)
	cfg := f.pubsubConfig(0)
	cfg.Connections[0].WriterGroups[0].MessageSettings.Value.(*ua.UADPWriterGroupMessageDataType).GroupVersion = math.MaxUint32
	require.Equal(t, ua.StatusBadConfigurationError, f.update(t, cfg, ref(ua.PubSubConfigurationRefMaskElementModify|refWG, 0, 0, 0)))
	require.Equal(t, v, f.version(t))
}

// TestGroupVersionUnsettledStore: a change that stands while its record is not
// known to be durable is published when it is.
func TestGroupVersionUnsettledStore(t *testing.T) {
	t.Parallel()
	store := storetest.NewFaulty(&fxstore.MemoryStore{})
	opts := fxserver.ConnectionOptions{Store: store}
	f := newFX(t, opts)
	f.persistent(t, "P")
	v := f.version(t)
	store.FailLoadsWith(storetest.ErrInjected)
	store.FailApply(storetest.FailLost)
	require.Equal(t, ua.StatusOK, f.foreignWriter(t, 13))
	require.True(t, f.conns.Persistence().Store.Fenced)
	require.Equal(t, v, f.version(t), "the last one that was published")
	require.Equal(t, []string{writerName, "foreign"}, f.writers(t))
	store.FailLoadsWith(nil)
	require.Eventually(t, func() bool { return f.version(t) > v }, 20*time.Second, 10*time.Millisecond)
	require.False(t, f.conns.Persistence().Store.Fenced)
	v = f.version(t)
	f = f.restart(t, opts)
	require.Greater(t, f.version(t), v)
}

// cloneStore returns a store with what mem has now.
func cloneStore(t *testing.T, mem *fxstore.MemoryStore) *fxstore.MemoryStore {
	t.Helper()
	ctx := context.Background()
	st, err := mem.Load(ctx)
	require.NoError(t, err)
	out := &fxstore.MemoryStore{}
	require.NoError(t, out.Apply(ctx, fxstore.Batch{Puts: st}))
	return out
}

// TestGroupVersionCallCrash: the GroupVersion an EstablishConnections gives an
// existing WriterGroup is not published before the commit point of the call (Part
// 81 §6.2.4), so that a crash does not lose one that was: a restart from either
// side of the commit point has that of its layout, and gives another layout one
// that was not published with it.
func TestGroupVersionCallCrash(t *testing.T) {
	t.Parallel()
	mem := &fxstore.MemoryStore{}
	opts := fxserver.ConnectionOptions{Store: mem}
	f := newFX(t, opts)
	f.persistent(t, "P")
	v := f.version(t)
	crashes := map[string]*fxstore.MemoryStore{}
	fxserver.SetCrashPoint(f.conns, func(p string) {
		time.Sleep(50 * time.Millisecond) // it would publish
		assert.Equal(t, v, f.version(t), p)
		assert.Equal(t, []string{writerName, "SW"}, f.writers(t), p)
		crashes[p] = cloneStore(t, mem)
	})
	f.secondWriter(t, "S")
	fxserver.SetCrashPoint(f.conns, nil)
	require.Len(t, crashes, 2)
	v2 := f.version(t)
	require.Greater(t, v2, v)
	f.stop(t)

	b := newFX(t, fxserver.ConnectionOptions{Store: crashes["establish.before-commit"]})
	require.Equal(t, v, b.version(t))
	require.Equal(t, []string{writerName}, b.writers(t))
	b.secondWriter(t, "T")
	require.Greater(t, b.version(t), v)
	b.stop(t)
	a := newFX(t, fxserver.ConnectionOptions{Store: crashes["establish.after-commit"]})
	require.Equal(t, v2, a.version(t))
	require.Equal(t, []string{writerName, "SW"}, a.writers(t))
	a.stop(t)
}

// TestGroupVersionCallFails: an EstablishConnections that is rolled back before
// its commit point leaves the GroupVersion; after it the GroupVersion may have
// been published, and the one of the layout that comes back is greater and in
// the record.
func TestGroupVersionCallFails(t *testing.T) {
	t.Parallel()
	for name, fail := range map[string]func(*storetest.Faulty){
		"not committed": func(s *storetest.Faulty) { s.FailApply(storetest.FailNotCommitted) },
		"unknown, lost": func(s *storetest.Faulty) {
			s.FailLoadsWith(storetest.ErrInjected)
			s.FailApply(storetest.FailLost)
		},
		"unknown, applied": func(s *storetest.Faulty) {
			s.FailLoadsWith(storetest.ErrInjected)
			s.FailApply(storetest.FailApplied)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			mem := &fxstore.MemoryStore{}
			store := storetest.NewFaulty(mem)
			opts := fxserver.ConnectionOptions{Store: store}
			f := newFX(t, opts)
			f.persistent(t, "P")
			v := f.version(t)
			fail(store)
			require.NotEqual(t, ua.StatusOK, f.establish(t, f.secondRequest("S")).Status)
			require.Equal(t, v, f.version(t))
			require.Equal(t, []string{writerName}, f.writers(t))
			crashed := cloneStore(t, mem)
			store.FailLoadsWith(nil)
			require.Eventually(t, func() bool { return !f.conns.Persistence().Store.Fenced }, 20*time.Second, 10*time.Millisecond)
			require.Equal(t, v, f.version(t))
			f = f.restart(t, opts)
			require.Equal(t, v, f.version(t))
			require.Equal(t, []string{writerName}, f.writers(t))
			f.stop(t)

			// A crash before the store was settled.
			f = newFX(t, fxserver.ConnectionOptions{Store: crashed})
			if name == "unknown, applied" {
				require.Greater(t, f.version(t), v)
				require.Equal(t, []string{writerName, "SW"}, f.writers(t))
			} else {
				require.Equal(t, v, f.version(t))
				require.Equal(t, []string{writerName}, f.writers(t))
			}
		})
	}
	t.Run("after the commit point", func(t *testing.T) {
		t.Parallel()
		opts := fxserver.ConnectionOptions{Store: &fxstore.MemoryStore{}}
		f := newFX(t, opts)
		f.persistent(t, "P")
		v := f.version(t)
		r := f.secondRequest("S")
		// The second endpoint has no DataSetWriter: it cannot be enabled.
		two := *r.ConnectionEndpointConfigurations[0]
		p := *two.ConnectionEndpoint.Parameter
		p.Name = "Two"
		two.ConnectionEndpoint = &uafx.ConnectionEndpointDefinition{Parameter: &p}
		two.CommunicationLinks = nil
		r.ConnectionEndpointConfigurations = append(r.ConnectionEndpointConfigurations, &two)
		committed := false
		fxserver.SetCrashPoint(f.conns, func(p string) { committed = committed || p == "establish.after-commit" })
		require.NotEqual(t, ua.StatusOK, f.establish(t, r).Status)
		require.Equal(t, []string{writerName}, f.writers(t))
		require.True(t, committed)
		after := f.version(t)
		require.Greater(t, after, v+1, "above that of both DataSetWriters")
		f = f.restart(t, opts)
		require.Equal(t, after, f.version(t))
		require.Equal(t, []string{writerName}, f.writers(t))
	})
}

// TestGroupVersionServerOwned: a WriterGroup of the server (WithPubSubStore) with
// a DataSetWriter of a persistent endpoint has the same GroupVersion after a
// restart that restores both, and a greater one with another layout (Part 14
// §6.3.1.1.2).
func TestGroupVersionServerOwned(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	acMem, psMem := &fxstore.MemoryStore{}, &fxstore.MemoryStore{}
	opts := fxserver.ConnectionOptions{Store: acMem}
	f, st := newFXStored(t, opts, psMem)
	cfg := f.pubsubConfig(0)
	conn := cfg.Connections[0]
	conn.WriterGroups[0].DataSetWriters = nil
	require.NoError(t, f.srv.ChangePubSubConfiguration(func(rt *pubsub.PubSub) error {
		_, err := rt.AddConnection(conn)
		return err
	}))
	own := f.version(t)
	require.NotZero(t, own)
	f.secondWriter(t, "S")
	v := f.version(t)
	require.Greater(t, v, own)
	// The server restores the group and the connections its DataSetWriter: the
	// configuration is the one before.
	again := func() {
		t.Helper()
		f.stop(t)
		require.NoError(t, st.Close())
		f, st = newFXStored(t, opts, psMem)
	}
	for range 2 {
		again()
		require.Empty(t, f.conns.Quarantined())
		require.Equal(t, []string{"SW"}, f.writers(t))
		require.Equal(t, v, f.version(t))
	}

	// The server alone publishes another layout.
	f.stop(t)
	require.NoError(t, st.Close())
	var err error
	st, err = pubsubstore.Open(ctx, psMem, pubsubstore.Options{Owner: appURI})
	require.NoError(t, err)
	srv := newServer(t, server.WithPubSub(nil), server.WithPubSubStore(st))
	_, _, err = fxtest.PrepareConnections(srv)
	require.NoError(t, err)
	require.NoError(t, srv.Start(ctx))
	alone := &fx{srv: srv}
	require.Empty(t, alone.writers(t))
	v2 := alone.version(t)
	require.Greater(t, v2, v)
	require.NoError(t, srv.Close())
	require.NoError(t, st.Close())
	f, st = newFXStored(t, opts, psMem)
	require.Equal(t, []string{"SW"}, f.writers(t))
	require.Greater(t, f.version(t), v2)
}

// TestGroupVersionRetryRestore: a WriterGroup that RetryRestore brings back in a
// run that did not publish it has the GroupVersion of its record; nothing of it
// is published before the restore is complete.
func TestGroupVersionRetryRestore(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	mem := &fxstore.MemoryStore{}
	opts := fxserver.ConnectionOptions{Store: mem}
	f := newFX(t, opts)
	ep := f.persistent(t, "P")
	v := f.version(t)
	udp := f.udp
	f.stop(t)
	f = newFXWith(t, func(srv *server.Server) (fxserver.Namespaces, uint16, error) {
		ns, idx, err := fxtest.PrepareConnections(srv)
		if err == nil {
			_, err = srv.PubSub().AddConnection(pubsub.UDPConnection(pubConn, udp, uint16(99)))
		}
		return ns, idx, err
	}, opts)
	require.Len(t, f.conns.Quarantined(), 1)
	require.Error(t, f.conns.RetryRestore(ctx, f.conns.Quarantined()[0].ID))
	conn, _ := f.srv.PubSub().Lookup(pubsub.KindConnection, pubsub.Root, pubConn)
	require.NoError(t, f.srv.PubSub().RemoveConnection(conn))
	require.NoError(t, f.conns.RetryRestore(ctx, f.conns.Quarantined()[0].ID))
	f.waitStatus(t, ep, uafx.ConnectionEndpointOperational)
	require.Equal(t, v, f.version(t))
	f = f.restart(t, opts)
	require.Equal(t, v, f.version(t))
}

// TestGroupVersionQuarantinedAgain: the GroupVersion of a layout with an endpoint
// that is quarantined is not used for another one, in whatever restart.
func TestGroupVersionQuarantinedAgain(t *testing.T) {
	t.Parallel()
	const late = "urn:go-opcua:uafx:test:late"
	mem := &fxstore.MemoryStore{}
	opts := fxserver.ConnectionOptions{Store: mem}
	f := newFX(t, opts)
	f.persistent(t, "P")
	f.secondWriter(t, "S")
	last := f.version(t)
	f.stop(t)
	require.Equal(t, 1, rewrite(t, mem, "ep/", func(v []byte) ([]byte, bool) {
		if _, ok, err := fxserver.NotOwner(v, "S"); err != nil || !ok {
			return v, false
		}
		out, err := fxserver.WithLateNode(v, late, "late-1")
		require.NoError(t, err)
		return out, true
	}))
	f = newFX(t, opts)
	require.Len(t, f.conns.Quarantined(), 1)
	one := f.version(t)
	require.Greater(t, one, last)
	f = f.restart(t, opts)
	require.Len(t, f.conns.Quarantined(), 1)
	require.Equal(t, one, f.version(t), "the layout that was published last")
	require.NoError(t, f.conns.Discard(context.Background(), f.conns.Quarantined()[0].ID))
	f.secondWriter(t, "S")
	require.Greater(t, f.version(t), one)
}
