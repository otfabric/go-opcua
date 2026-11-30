package fxserver_test

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/fxtest"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
	"github.com/otfabric/go-opcua/uafx/fxserver"
	"github.com/otfabric/go-opcua/uafx/fxstore"
	"github.com/otfabric/go-opcua/uafx/fxstore/storetest"
)

// sharedFX is a server whose store has the persistent endpoints A (Pub: the shared
// DataSetWriter and a DataSetReader of its own) and B (Pub2: the DataSetWriter),
// both quarantined: the application configured the PubSubConnections of other
// content that conflict names.
type sharedFX struct {
	*fx
	mem    *fxstore.MemoryStore
	faulty *storetest.Faulty
	opts   fxserver.ConnectionOptions
	nodes  map[string]*ua.NodeID // the endpoints by name
	recs   map[string]string     // the quarantined records by name
	groups []uint16              // the shared WriterGroupId
}

const endpointA, endpointB = "Pub", "Pub2"

func newSharedFX(t *testing.T, conflict ...string) *sharedFX {
	t.Helper()
	s := &sharedFX{mem: &fxstore.MemoryStore{}, recs: map[string]string{}}
	s.faulty = storetest.NewFaulty(s.mem)
	s.opts = fxserver.ConnectionOptions{Store: s.faulty}
	f := newFX(t, s.opts)
	a, b := f.sharedPair(t, [2]bool{true, true})
	s.nodes = map[string]*ua.NodeID{endpointA: a, endpointB: b}
	udp := f.udp
	f.stop(t)
	s.fx = newFXWith(t, func(srv *server.Server) (fxserver.Namespaces, uint16, error) {
		ns, idx, err := fxtest.PrepareConnections(srv)
		for _, c := range conflict {
			if err == nil {
				_, err = srv.PubSub().AddConnection(pubsub.UDPConnection(c, udp, uint16(99)))
			}
		}
		return ns, idx, err
	}, s.opts)
	for _, q := range s.conns.Quarantined() {
		s.recs[q.Name] = q.ID
		s.groups = q.WriterGroupIDs
	}
	return s
}

// resolve removes the conflicting PubSubConnection name.
func (s *sharedFX) resolve(t *testing.T, name string) {
	t.Helper()
	c, ok := s.srv.PubSub().Lookup(pubsub.KindConnection, pubsub.Root, name)
	require.True(t, ok)
	require.NoError(t, s.srv.PubSub().RemoveConnection(c))
}

func (s *sharedFX) retry(name string) error {
	return s.conns.RetryRestore(context.Background(), s.recs[name])
}

func (s *sharedFX) quarantined() []string {
	var out []string
	for _, q := range s.conns.Quarantined() {
		out = append(out, q.Name)
	}
	return out
}

// components returns the PubSub components with whether they are enabled, each
// "kind path".
func (s *sharedFX) components() map[string]bool {
	out := map[string]bool{}
	cfg := s.srv.PubSub().Configuration()
	for _, c := range cfg.Connections {
		add := func(k string, enabled bool) {
			for i := 0; ; i++ { // one more of the same path is another entry
				name := fmt.Sprint(k, "#", i)
				if _, ok := out[name]; !ok {
					out[name] = enabled
					return
				}
			}
		}
		add("connection "+c.Name, c.Enabled)
		for _, g := range c.WriterGroups {
			add("group "+c.Name+"/"+g.Name, g.Enabled)
			for _, w := range g.DataSetWriters {
				add("writer "+c.Name+"/"+g.Name+"/"+w.Name, w.Enabled)
			}
		}
		for _, g := range c.ReaderGroups {
			add("group "+c.Name+"/"+g.Name, g.Enabled)
			for _, r := range g.DataSetReaders {
				add("reader "+c.Name+"/"+g.Name+"/"+r.Name, r.Enabled)
			}
		}
	}
	return out
}

// requireReserved requires that the application cannot take the shared WriterGroupId
// nor add the PubSubConnections paths.
func (s *sharedFX) requireReserved(t *testing.T, paths ...string) {
	t.Helper()
	add := func(c *ua.PubSubConnectionDataType) error {
		return s.srv.ChangePubSubConfiguration(func(rt *pubsub.PubSub) error {
			_, err := rt.AddConnection(c)
			return err
		})
	}
	wg := pubsub.WriterGroup("Other", s.groups[0], time.Second)
	require.ErrorIs(t, add(pubsub.AttachWriterGroups(pubsub.UDPConnection("X", s.udp, uint16(5)), wg)), ua.StatusBadResourceUnavailable)
	for _, p := range paths {
		require.ErrorIs(t, add(pubsub.UDPConnection(p, s.udp, uint16(5))), ua.StatusBadResourceUnavailable)
	}
}

var (
	sharedParts = []string{"connection Pub#0", "group Pub/WG#0", "writer Pub/WG/W#0"}
	ownParts    = []string{"connection Sub#0", "group Sub/RG#0", "reader Sub/RG/R#0"}
)

func allEnabled(parts ...[]string) map[string]bool {
	out := map[string]bool{}
	for _, p := range parts {
		for _, n := range p {
			out[n] = true
		}
	}
	return out
}

// requireBoth requires that both endpoints are restored, with one component each, and
// that another RetryRestore changes nothing.
func (s *sharedFX) requireBoth(t *testing.T) {
	t.Helper()
	require.Empty(t, s.quarantined())
	for _, n := range s.nodes {
		s.waitStatus(t, n, uafx.ConnectionEndpointOperational)
	}
	require.Equal(t, allEnabled(sharedParts, ownParts), s.components())
	for _, name := range []string{endpointA, endpointB} {
		require.ErrorIs(t, s.retry(name), fxserver.ErrQuarantine)
	}
	require.Equal(t, allEnabled(sharedParts, ownParts), s.components())
}

// TestRetryRestoreShared: two quarantined endpoints that share a DataSetWriter are
// restored one after the other, in both orders, without a second component; a
// RetryRestore of a restored one is an error that changes nothing.
func TestRetryRestoreShared(t *testing.T) {
	t.Parallel()
	for _, order := range [][2]string{{endpointA, endpointB}, {endpointB, endpointA}} {
		t.Run(order[0]+" first", func(t *testing.T) {
			t.Parallel()
			s := newSharedFX(t, pubConn)
			require.Len(t, s.quarantined(), 2)
			s.resolve(t, pubConn)
			s.requireReserved(t, pubConn)
			require.NoError(t, s.retry(order[0]))
			require.Equal(t, []string{order[1]}, s.quarantined())
			want := allEnabled(sharedParts)
			if order[0] == endpointA {
				want = allEnabled(sharedParts, ownParts)
			}
			require.Equal(t, want, s.components())
			s.requireReserved(t)
			require.ErrorIs(t, s.retry(order[0]), fxserver.ErrQuarantine)
			require.Equal(t, want, s.components())
			require.NoError(t, s.retry(order[1]))
			s.requireBoth(t)
			s.fx = s.restart(t, s.opts)
			s.requireBoth(t)
		})
	}
}

// TestRetryRestoreSharedOtherProcess: the one that is still quarantined is so in the
// next process, with what it reserves, and is restored there beside the other one.
func TestRetryRestoreSharedOtherProcess(t *testing.T) {
	t.Parallel()
	for _, order := range [][2]string{{endpointA, endpointB}, {endpointB, endpointA}} {
		t.Run(order[0]+" first", func(t *testing.T) {
			t.Parallel()
			s := newSharedFX(t, pubConn)
			s.resolve(t, pubConn)
			require.NoError(t, s.retry(order[0]))
			s.fx = s.restart(t, s.opts)
			s.waitStatus(t, s.nodes[order[0]], uafx.ConnectionEndpointOperational)
			require.Equal(t, []string{order[1]}, s.quarantined())
			s.requireReserved(t)
			require.NoError(t, s.retry(order[1]))
			s.requireBoth(t)
		})
	}
}

// TestRetryRestoreSharedFails: a RetryRestore that fails changes nothing that the
// other endpoint has or needs, restored or quarantined, and both stay reserved.
func TestRetryRestoreSharedFails(t *testing.T) {
	t.Parallel()
	t.Run("the other one is quarantined", func(t *testing.T) {
		t.Parallel()
		s := newSharedFX(t, pubConn, subConn)
		require.Len(t, s.quarantined(), 2)
		for range 2 {
			before := s.components()
			require.ErrorIs(t, s.retry(endpointA), fxserver.ErrQuarantine)
			require.ErrorIs(t, s.retry(endpointB), fxserver.ErrQuarantine)
			require.Equal(t, before, s.components())
			require.Len(t, s.quarantined(), 2)
			s.requireReserved(t)
		}
		// The shared connection is free: A still fails, by its own.
		s.resolve(t, pubConn)
		before := s.components()
		require.ErrorIs(t, s.retry(endpointA), fxserver.ErrQuarantine)
		require.Equal(t, before, s.components())
		s.requireReserved(t, pubConn)
		require.NoError(t, s.retry(endpointB))
		s.waitStatus(t, s.nodes[endpointB], uafx.ConnectionEndpointOperational)
		before = s.components()
		for range 2 {
			require.ErrorIs(t, s.retry(endpointA), fxserver.ErrQuarantine)
			require.Equal(t, before, s.components())
		}
		s.waitStatus(t, s.nodes[endpointB], uafx.ConnectionEndpointOperational)
		s.resolve(t, subConn)
		s.requireReserved(t, subConn)
		require.NoError(t, s.retry(endpointA))
		s.requireBoth(t)
	})
	for _, order := range [][2]string{{endpointA, endpointB}, {endpointB, endpointA}} {
		for _, restored := range []bool{false, true} {
			if order[0] == endpointB && restored {
				continue // as for A
			}
			t.Run(fmt.Sprintf("the store fails for %s, the other is restored: %v", order[0], restored), func(t *testing.T) {
				t.Parallel()
				s := newSharedFX(t, pubConn)
				// The connection of the reader is free, the shared one is not: the
				// reader that A restores first is removed again.
				conflict := s.components()
				require.ErrorIs(t, s.retry(endpointA), fxserver.ErrQuarantine)
				require.Equal(t, conflict, s.components())
				s.requireReserved(t, subConn)
				s.resolve(t, pubConn)
				s.requireReserved(t, pubConn, subConn)
				// The write of the restored record fails.
				if restored {
					require.NoError(t, s.retry(order[1]))
				}
				before := s.components()
				for _, fault := range []storetest.Fault{storetest.FailNotCommitted, storetest.FailLost, storetest.FailApplied} {
					s.faulty.FailApply(fault)
					require.ErrorIs(t, s.retry(order[0]), fxserver.ErrQuarantine)
					require.Equal(t, before, s.components())
					if restored {
						s.waitStatus(t, s.nodes[order[1]], uafx.ConnectionEndpointOperational)
					}
					s.requireReserved(t)
					require.Eventually(t, func() bool { return !s.conns.Persistence().Store.Fenced }, 10*time.Second, 10*time.Millisecond)
					require.Contains(t, s.quarantined(), order[0])
					s.requireReserved(t)
					for _, q := range s.conns.Quarantined() {
						require.Equal(t, s.recs[q.Name], q.ID, "the record is where it was")
					}
				}
				for _, n := range order {
					if slices.Contains(s.quarantined(), n) {
						require.NoError(t, s.retry(n))
					}
				}
				s.requireBoth(t)
			})
		}
	}
}

// TestRetryRestoreSharedClosed: the endpoint that is restored is closed and removed:
// the shared components stay for the quarantined one.
func TestRetryRestoreSharedClosed(t *testing.T) {
	t.Parallel()
	for _, order := range [][2]string{{endpointA, endpointB}, {endpointB, endpointA}} {
		t.Run(order[0], func(t *testing.T) {
			t.Parallel()
			s := newSharedFX(t, pubConn)
			s.resolve(t, pubConn)
			require.NoError(t, s.retry(order[0]))
			sc, res, err := uafx.CloseConnections(context.Background(), s.c, s.id(ctlID), []*ua.NodeID{s.nodes[order[0]]}, true)
			require.NoError(t, err)
			require.Equal(t, ua.StatusOK, sc)
			require.Equal(t, []ua.StatusCode{ua.StatusOK}, res)
			require.Equal(t, []string{order[1]}, s.quarantined())
			s.requireReserved(t)
			require.NoError(t, s.retry(order[1]))
			s.waitStatus(t, s.nodes[order[1]], uafx.ConnectionEndpointOperational)
			want := allEnabled(sharedParts)
			if order[1] == endpointA {
				want = allEnabled(sharedParts, ownParts)
			}
			require.Equal(t, want, s.components())
			s.fx = s.restart(t, s.opts)
			s.waitStatus(t, s.nodes[order[1]], uafx.ConnectionEndpointOperational)
			require.Empty(t, s.quarantined())
		})
	}
}
