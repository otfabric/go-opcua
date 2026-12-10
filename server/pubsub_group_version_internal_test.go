// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/fakeclock"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/ua"
)

func versionedConn(url string, v uint32, writers ...uint16) *ua.PubSubConnectionDataType {
	g := pubsub.WriterGroup("wg", 7, time.Hour)
	for _, x := range writers {
		g.DataSetWriters = append(g.DataSetWriters, pubsub.DataSetWriter("w"+string(rune('0'+x)), x, "pds"))
	}
	g.MessageSettings = withGroupVersion(g.MessageSettings, v)
	c := pubsub.UDPConnection("C", url, uint16(5))
	c.WriterGroups = []*ua.WriterGroupDataType{g}
	return c
}

func versionedConfig(url string, v uint32, writers ...uint16) *ua.PubSubConfigurationDataType {
	return pubsub.NewConfiguration([]*ua.PublishedDataSetDataType{
		pubsub.PublishedDataItems("pds", pubsub.Var("a", ua.NewNumericNodeID(0, id.ServerServerStatusCurrentTime), ua.TypeIDDateTime))},
		versionedConn(url, v, writers...))
}

func versionedServer(t *testing.T, cfg *ua.PubSubConfigurationDataType, st PubSubConfigurationStore, more ...Option) *Server {
	t.Helper()
	opts := append([]Option{EndPoint("localhost", 0), InsecureNoSecurity(), WithPubSub(cfg)}, more...)
	if st != nil {
		opts = append(opts, WithPubSubStore(st))
	}
	s, err := New(opts...)
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = s.Close() })
	return s
}

func versionedGroup(t *testing.T, s *Server) uint32 {
	t.Helper()
	cid, _ := s.PubSub().Lookup(pubsub.KindConnection, pubsub.Root, "C")
	gid, _ := s.PubSub().Lookup(pubsub.KindWriterGroup, cid, "wg")
	v, err := s.PubSub().GroupVersion(gid)
	require.NoError(t, err)
	return v
}

// A stored configuration takes the place of the one given to WithPubSub, with
// its GroupVersion, also a lower one.
func TestGroupVersionOfStore(t *testing.T) {
	t.Parallel()
	const url = "opc.udp://239.0.0.1:4850"
	for _, writers := range [][]uint16{{1}, {1, 2}} {
		st := &fakeStore{}
		first := versionedServer(t, versionedConfig(url, 10, writers...), st)
		require.NoError(t, first.PersistPubSubConfiguration(context.Background()))
		require.NoError(t, first.Close())
		s := versionedServer(t, versionedConfig(url, 50, 1), st)
		require.NoError(t, s.startPubSub(context.Background()))
		require.Equal(t, uint32(10), versionedGroup(t, s))
		require.Equal(t, st.cfg.Connections, s.PubSub().Configuration().Connections)
	}
}

// When a change cannot be undone its WriterGroups do not publish until another
// one stands. Not parallel: it replaces reconcileTo.
func TestGroupVersionUndoFails(t *testing.T) {
	boom := errors.New("boom")
	failing := func(*pubsub.PubSub, *ua.PubSubConfigurationDataType) error { return boom }
	defer func() { reconcileTo = reconcilePubSub }()
	st := &fakeStore{}
	s := versionedServer(t, versionedConfig("opc.udp://127.0.0.1:4851", 10, 1), st)
	require.NoError(t, s.startPubSub(context.Background()))
	require.NoError(t, s.PersistPubSubConfiguration(context.Background()))
	rt := s.PubSub()
	before := rt.Configuration()
	replace := func(rt *pubsub.PubSub) error {
		cid, _ := rt.Lookup(pubsub.KindConnection, pubsub.Root, "C")
		gid, _ := rt.Lookup(pubsub.KindWriterGroup, cid, "wg")
		_, err := rt.AddDataSetWriter(gid, pubsub.DataSetWriter("w2", 2, "pds"))
		return err
	}
	other := func(rt *pubsub.PubSub) error {
		_, err := rt.AddConnection(pubsub.UDPConnection("other", "opc.udp://127.0.0.1:4852", uint16(6)))
		return err
	}
	st.fail = boom
	reconcileTo = failing
	require.ErrorIs(t, s.ChangePubSubConfiguration(replace), boom)
	require.True(t, s.ps.broken)
	require.Equal(t, before, rt.StandingConfiguration())
	require.Equal(t, uint32(10), versionedGroup(t, s))
	// The same for one the hook refused, and one that changes nothing.
	require.ErrorIs(t, s.ChangePubSubConfiguration(other), boom)
	require.NoError(t, s.ChangePubSubConfiguration(func(*pubsub.PubSub) error { return nil }))
	require.Equal(t, before, rt.StandingConfiguration())
	st.fail = nil
	require.NoError(t, s.ChangePubSubConfiguration(func(rt *pubsub.PubSub) error {
		cid, _ := rt.Lookup(pubsub.KindConnection, pubsub.Root, "other")
		return rt.RemoveConnection(cid)
	}))
	require.False(t, s.ps.broken)
	v := versionedGroup(t, s)
	require.Greater(t, v, uint32(10))
	require.Equal(t, rt.Configuration(), rt.StandingConfiguration())

	// A Revert that fails keeps the configuration it would have replaced.
	after := rt.Configuration()
	u := &PubSubConfigurationUpdate{ChangesApplied: true, f: s.ps.model.file, before: before, after: after, topBefore: s.pubsubTop(), topAfter: s.pubsubTop()}
	reconcileTo = func(rt *pubsub.PubSub, want *ua.PubSubConfigurationDataType) error {
		if want == before {
			return errors.Join(boom, replace2(rt))
		}
		return reconcilePubSub(rt, want)
	}
	_, err := u.RevertMoves()
	require.ErrorIs(t, err, boom)
	require.Equal(t, after, rt.Configuration())
	require.Equal(t, v, versionedGroup(t, s))
	reconcileTo = reconcilePubSub
	_, err = u.RevertMoves()
	require.NoError(t, err)
	require.Greater(t, versionedGroup(t, s), v)
	require.Len(t, rt.Configuration().Connections[0].WriterGroups[0].DataSetWriters, 1)
}

// replace2 removes a DataSetWriter.
func replace2(rt *pubsub.PubSub) error {
	cid, _ := rt.Lookup(pubsub.KindConnection, pubsub.Root, "C")
	gid, _ := rt.Lookup(pubsub.KindWriterGroup, cid, "wg")
	wid, _ := rt.Lookup(pubsub.KindDataSetWriter, gid, "w2")
	return rt.RemoveDataSetWriter(wid)
}

// A closed server does not settle its store any more.
func TestPubSubSettleClosed(t *testing.T) {
	t.Parallel()
	st, clk := &fakeStore{}, fakeclock.New(time.Unix(1_700_000_000, 0))
	s := versionedServer(t, versionedConfig("opc.udp://127.0.0.1:4853", 10, 1), st, WithPubSubSettleClock(clk))
	require.NotNil(t, s.PubSub())
	s.ps.txn.Lock()
	s.settlePubSubLater()
	s.settlePubSubLater()
	require.Equal(t, 2*settleMin, s.ps.wait)
	require.Equal(t, 1, clk.Pending(), "the second takes the place of the first")
	fired := make(chan struct{})
	go func() {
		defer close(fired)
		clk.Advance(2 * settleMin)
	}()
	// It runs, and waits for the transaction.
	require.Eventually(t, func() bool { return clk.Pending() == 0 }, 10*time.Second, time.Millisecond)
	s.closePubSub()
	s.ps.unsettled = true
	s.settlePubSubLater()
	require.Equal(t, 2*settleMin, s.ps.wait)
	require.Zero(t, clk.Pending())
	s.ps.txn.Unlock()
	<-fired
	s.ps.txn.Lock()
	defer s.ps.txn.Unlock()
	require.True(t, s.ps.unsettled)
	require.Nil(t, st.cfg)
}

// What is started is not published again, and what could not be undone is not
// taken for a change.
func TestPubSubNoteBroken(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st := &fakeStore{}
	s := versionedServer(t, versionedConfig("opc.udp://127.0.0.1:4855", 10, 1), st)
	require.NoError(t, s.startPubSub(ctx))
	require.NoError(t, s.publishRestored(ctx))
	s.ps.txn.Lock()
	s.ps.broken = true
	shown := s.ps.shown
	s.ps.txn.Unlock()
	_, err := s.PubSub().AddConnection(pubsub.UDPConnection("other", "opc.udp://127.0.0.1:4856", uint16(6)))
	require.NoError(t, err)
	s.notePubSub(ctx)
	s.ps.txn.Lock()
	require.NoError(t, s.writePubSubLocked(ctx))
	require.Equal(t, shown, s.ps.shown)
	s.ps.txn.Unlock()
	require.NoError(t, s.PersistPubSubConfiguration(ctx))
	s.ps.txn.Lock()
	defer s.ps.txn.Unlock()
	require.NotEqual(t, shown, s.ps.shown)
	require.False(t, s.ps.broken)
}

// The GroupVersion of MessageSettings that have none.
func TestGroupVersionOf(t *testing.T) {
	t.Parallel()
	json := ua.NewExtensionObject(&ua.JSONWriterGroupMessageDataType{})
	require.Zero(t, groupVersionOf(&ua.WriterGroupDataType{}))
	require.Zero(t, groupVersionOf(&ua.WriterGroupDataType{MessageSettings: json}))
	require.Nil(t, withGroupVersion(nil, 1))
	require.Same(t, json, withGroupVersion(json, 1))
}

// notingGoroutines counts the goroutines of notePubSubSoon.
func notingGoroutines() int {
	buf := make([]byte, 1<<22)
	return strings.Count(string(buf[:runtime.Stack(buf, true)]), "server.(*Server).notePubSubThen(")
}

// Changes made while a background note waits for the PubSub transaction start
// no further one: it reads the configuration once it has the transaction, after
// them.
func TestNotePubSubSoonCoalesces(t *testing.T) {
	ctx := context.Background()
	s := versionedServer(t, versionedConfig("opc.udp://127.0.0.1:4857", 10, 1), &fakeStore{})
	require.NoError(t, s.startPubSub(ctx))
	require.NoError(t, s.publishRestored(ctx))
	before := notingGoroutines()

	s.ps.txn.Lock()
	s.notePubSubSoon()
	// Once the note waits for the transaction, later changes are its own.
	require.Eventually(t, func() bool { return notingGoroutines()-before == 1 }, 10*time.Second, time.Millisecond)
	require.True(t, s.ps.noting.Load(), "the waiting note covers the later changes")
	for range 100 {
		s.notePubSubSoon()
	}
	require.LessOrEqual(t, notingGoroutines()-before, 1, "one note waits for the transaction")
	_, err := s.PubSub().AddConnection(pubsub.UDPConnection("other", "opc.udp://127.0.0.1:4858", uint16(6)))
	require.NoError(t, err)
	shown := s.ps.shown
	s.ps.txn.Unlock()

	// The note runs and shows the configuration with the connection.
	require.Eventually(t, func() bool {
		s.ps.txn.Lock()
		defer s.ps.txn.Unlock()
		return !s.ps.noting.Load() && s.ps.shown != shown
	}, 10*time.Second, time.Millisecond)
	s.ps.txn.Lock()
	defer s.ps.txn.Unlock()
	require.Equal(t, s.pubsubDigest(s.PubSub().Configuration(), nil), s.ps.shown)
}

// Without a runtime there is nothing to note; the call is still told it holds
// nothing back.
func TestNotePubSubThenWithoutRuntime(t *testing.T) {
	s, err := New(EndPoint("localhost", 0), InsecureNoSecurity())
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = s.Close() })
	called := false
	s.notePubSubThen(context.Background(), func() { called = true })
	require.True(t, called)
}
