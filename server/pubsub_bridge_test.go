// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/pubsub/transport"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// bridgeServer is a server with PubSub and a Method that runs fn with the
// context of the call, as a Method of a companion specification would.
type bridgeServer struct {
	srv *server.Server
	url string
	fn  func(ctx context.Context) ua.StatusCode
}

var bridgeMethod = ua.NewStringNodeID(0, "bridge-test")

func newBridgeServer(t *testing.T, opts ...server.Option) *bridgeServer {
	t.Helper()
	b := &bridgeServer{}
	b.srv, b.url = testutil.NewTestServer(t, append([]server.Option{testutil.AdminRoles(),
		// The clients all connect from 127.0.0.1, one source: the share of a
		// source has tests of its own in server/.
		server.WithMaxSessionsPerSource(99), server.WithMaxConnectionsPerSource(999)}, opts...)...)
	b.srv.RegisterMethod(nid(id.Server), bridgeMethod, func(ctx context.Context, _, _ *ua.NodeID, _ []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		return nil, b.fn(ctx)
	})
	return b
}

func (b *bridgeServer) call(t *testing.T, fn func(ctx context.Context) ua.StatusCode) ua.StatusCode {
	t.Helper()
	b.fn = fn
	c := testutil.NewTestClient(t, b.url)
	return psCall(t, c, nid(id.Server), bridgeMethod).StatusCode
}

func bridgeConfig(name string) *ua.PubSubConfiguration2DataType {
	conn := pubsub.UDPConnection(name, psURL(name), uint16(7))
	conn.WriterGroups = []*ua.WriterGroupDataType{pubsub.WriterGroup("G", 0, time.Second)}
	return &ua.PubSubConfiguration2DataType{Connections: []*ua.PubSubConnectionDataType{conn}}
}

// TestPubSubBridge: ReservePubSubIDs and UpdatePubSubConfiguration act as
// ReserveIds and CloseAndUpdate (Part 14 §9.1.3.7.6, §9.1.3.7.5) for the
// session of a Method call, and Revert undoes an update.
func TestPubSubBridge(t *testing.T) {
	t.Parallel()
	b := newBridgeServer(t, server.WithPubSub(nil))
	rt := b.srv.PubSub()

	var res *server.PubSubIDReservation
	require.Equal(t, ua.StatusOK, b.call(t, func(ctx context.Context) ua.StatusCode {
		var sc ua.StatusCode
		res, sc = b.srv.ReservePubSubIDs(ctx, 1, 2)
		return sc
	}))
	require.Equal(t, []uint16{0x8000}, res.WriterGroupIDs)
	require.Equal(t, []uint16{0x8000, 0x8001}, res.DataSetWriterIDs)
	require.NotNil(t, res.DefaultPublisherID)

	var u *server.PubSubConfigurationUpdate
	require.Equal(t, ua.StatusOK, b.call(t, func(ctx context.Context) ua.StatusCode {
		var sc ua.StatusCode
		u, sc = b.srv.UpdatePubSubConfiguration(ctx, bridgeConfig("A"), true,
			[]*ua.PubSubConfigurationRefDataType{{ConfigurationMask: refAdd | refConn}, {ConfigurationMask: refAdd | refWG}})
		return sc
	}))
	require.True(t, u.ChangesApplied)
	require.Equal(t, []ua.StatusCode{ua.StatusOK, ua.StatusOK}, u.ReferenceResults)
	require.Len(t, u.ConfigurationObjects, 2)
	require.Len(t, u.ConfigurationValues, 2)
	a, ok := rt.Lookup(pubsub.KindConnection, pubsub.Root, "A")
	require.True(t, ok)
	g, ok := rt.Lookup(pubsub.KindWriterGroup, a, "G")
	require.True(t, ok)
	require.True(t, u.Created(a), "the update created the connection")
	require.True(t, u.Created(g), "and its group")
	require.False(t, u.Created(pubsub.Root))
	require.False(t, (*server.PubSubConfigurationUpdate)(nil).Created(a))

	require.NoError(t, u.Revert())
	_, ok = rt.Lookup(pubsub.KindConnection, pubsub.Root, "A")
	require.False(t, ok)
	require.NoError(t, u.Revert(), "a second Revert does nothing")
	require.NoError(t, (*server.PubSubConfigurationUpdate)(nil).Revert())

	// A change after the update: Revert leaves the configuration alone.
	require.Equal(t, ua.StatusOK, b.call(t, func(ctx context.Context) ua.StatusCode {
		var sc ua.StatusCode
		u, sc = b.srv.UpdatePubSubConfiguration(ctx, bridgeConfig("B"), false, []*ua.PubSubConfigurationRefDataType{{ConfigurationMask: refAdd | refConn}})
		return sc
	}))
	_, err := rt.AddConnection(pubsub.UDPConnection("Other", psURL("Other"), uint16(8)))
	require.NoError(t, err)
	require.True(t, errors.Is(u.Revert(), server.ErrPubSubChanged))
	_, ok = rt.Lookup(pubsub.KindConnection, pubsub.Root, "B")
	require.True(t, ok)

	// A match changes nothing; Revert of it does nothing.
	require.Equal(t, ua.StatusOK, b.call(t, func(ctx context.Context) ua.StatusCode {
		var sc ua.StatusCode
		u, sc = b.srv.UpdatePubSubConfiguration(ctx, bridgeConfig("B"), false, []*ua.PubSubConfigurationRefDataType{{ConfigurationMask: refMatch | refConn}})
		return sc
	}))
	require.False(t, u.ChangesApplied)
	bid, _ := rt.Lookup(pubsub.KindConnection, pubsub.Root, "B")
	require.False(t, u.Created(bid), "a matched connection is not the update's")
	require.NoError(t, u.Revert())

	// A group added to a connection that exists is the update's; the
	// connection is not.
	cfg := bridgeConfig("B")
	cfg.Connections[0].WriterGroups = append(cfg.Connections[0].WriterGroups, pubsub.WriterGroup("G2", 0, time.Second))
	require.Equal(t, ua.StatusOK, b.call(t, func(ctx context.Context) ua.StatusCode {
		var sc ua.StatusCode
		u, sc = b.srv.UpdatePubSubConfiguration(ctx, cfg, true, []*ua.PubSubConfigurationRefDataType{
			{ConfigurationMask: refMatch | refConn}, {ConfigurationMask: refAdd | refWG, GroupIndex: 1}})
		return sc
	}))
	require.True(t, u.ChangesApplied, "%v", u.ReferenceResults)
	g2, ok := rt.Lookup(pubsub.KindWriterGroup, bid, "G2")
	require.True(t, ok)
	require.True(t, u.Created(g2))
	require.False(t, u.Created(bid))
	require.NoError(t, u.Revert())

	// Argument errors.
	for name, want := range map[string]ua.StatusCode{"nil": ua.StatusBadTypeMismatch, "norefs": ua.StatusBadNothingToDo} {
		cfg := bridgeConfig("C")
		if name == "nil" {
			cfg = nil
		}
		require.Equal(t, want, b.call(t, func(ctx context.Context) ua.StatusCode {
			_, sc := b.srv.UpdatePubSubConfiguration(ctx, cfg, false, nil)
			return sc
		}), name)
	}

	// Outside a Method call there is no session.
	_, sc := b.srv.ReservePubSubIDs(context.Background(), 1, 1)
	require.Equal(t, ua.StatusBadSessionIDInvalid, sc)
}

// denyCall is an AccessController that denies the Method deny.
type denyCall struct {
	server.DefaultAccessController
	deny uint32
}

func (d denyCall) CheckCall(_ context.Context, _ *server.Session, m *ua.NodeID) ua.StatusCode {
	if m.Equal(nid(d.deny)) {
		return ua.StatusBadUserAccessDenied
	}
	return ua.StatusOK
}

// TestPubSubBridgeAccess: the bridge checks what a call of ReserveIds or
// CloseAndUpdate by the same session would: the AccessController, the
// AccessRestrictions of the Method node and the PubSubAuthorizer.
func TestPubSubBridgeAccess(t *testing.T) {
	t.Parallel()
	refs := []*ua.PubSubConfigurationRefDataType{{ConfigurationMask: refAdd | refConn}}
	update := func(b *bridgeServer) func(ctx context.Context) ua.StatusCode {
		return func(ctx context.Context) ua.StatusCode {
			_, sc := b.srv.UpdatePubSubConfiguration(ctx, bridgeConfig("X"), false, refs)
			return sc
		}
	}
	reserve := func(b *bridgeServer) func(ctx context.Context) ua.StatusCode {
		return func(ctx context.Context) ua.StatusCode {
			_, sc := b.srv.ReservePubSubIDs(ctx, 1, 1)
			return sc
		}
	}

	t.Run("no pubsub", func(t *testing.T) {
		t.Parallel()
		b := newBridgeServer(t)
		require.Equal(t, ua.StatusBadNotSupported, b.call(t, update(b)))
		require.Equal(t, ua.StatusBadNotSupported, b.call(t, reserve(b)))
	})
	t.Run("session closed", func(t *testing.T) {
		t.Parallel()
		b := newBridgeServer(t, server.WithPubSub(nil))
		var late context.Context
		b.fn = func(ctx context.Context) ua.StatusCode {
			late = ctx
			return ua.StatusOK
		}
		c := testutil.NewTestClient(t, b.url)
		require.Equal(t, ua.StatusOK, psCall(t, c, nid(id.Server), bridgeMethod).StatusCode)
		require.NoError(t, c.Close(context.Background()))
		require.Equal(t, ua.StatusBadSessionIDInvalid, update(b)(late))
		require.Equal(t, ua.StatusBadSessionIDInvalid, reserve(b)(late))
	})
	t.Run("access controller", func(t *testing.T) {
		t.Parallel()
		b := newBridgeServer(t, server.WithPubSub(nil), server.WithAccessController(denyCall{deny: id.PublishSubscribePubSubConfigurationCloseAndUpdate}))
		require.Equal(t, ua.StatusBadUserAccessDenied, b.call(t, update(b)))
		require.Equal(t, ua.StatusOK, b.call(t, reserve(b)))
	})
	t.Run("authorizer", func(t *testing.T) {
		t.Parallel()
		var names []string
		b := newBridgeServer(t, server.WithPubSub(nil), server.WithPubSubAuthorizer(func(_ context.Context, c *server.MethodCaller, m string) ua.StatusCode {
			names = append(names, m)
			if c == nil || c.SessionID == nil {
				return ua.StatusBadInternalError
			}
			return ua.StatusBadUserAccessDenied
		}))
		require.Equal(t, ua.StatusBadUserAccessDenied, b.call(t, update(b)))
		require.Equal(t, ua.StatusBadUserAccessDenied, b.call(t, reserve(b)))
		require.Equal(t, []string{"CloseAndUpdate", "ReserveIds"}, names)
	})
	t.Run("access restrictions", func(t *testing.T) {
		t.Parallel()
		b := newBridgeServer(t, server.WithPubSub(nil))
		n := b.srv.Node(nid(id.PublishSubscribePubSubConfigurationCloseAndUpdate))
		require.NotNil(t, n)
		require.NoError(t, n.SetAttribute(ua.AttributeIDAccessRestrictions, server.DataValueFromValue(uint16(ua.AccessRestrictionTypeSigningRequired))))
		require.Equal(t, ua.StatusBadSecurityModeInsufficient, b.call(t, update(b)))
	})
	t.Run("object and executable", func(t *testing.T) {
		t.Parallel()
		b := newBridgeServer(t, server.WithPubSub(nil))
		n := b.srv.Node(nid(id.PublishSubscribePubSubConfiguration))
		require.NotNil(t, n)
		require.NoError(t, n.SetAttribute(ua.AttributeIDAccessRestrictions, server.DataValueFromValue(uint16(ua.AccessRestrictionTypeSigningRequired))))
		require.Equal(t, ua.StatusBadSecurityModeInsufficient, b.call(t, reserve(b)))
		require.NoError(t, n.SetAttribute(ua.AttributeIDAccessRestrictions, server.DataValueFromValue(uint16(0))))
		require.Equal(t, ua.StatusOK, b.call(t, reserve(b)))
		m := b.srv.Node(nid(id.PublishSubscribePubSubConfigurationCloseAndUpdate))
		require.NoError(t, m.SetAttribute(ua.AttributeIDExecutable, server.DataValueFromValue(false)))
		require.Equal(t, ua.StatusBadNotExecutable, b.call(t, update(b)))
	})
	t.Run("guard", func(t *testing.T) {
		t.Parallel()
		refuse := false
		b := newBridgeServer(t, server.WithPubSub(nil), server.WithPubSubAuthorizer(func(context.Context, *server.MethodCaller, string) ua.StatusCode {
			if refuse {
				return ua.StatusBadUserAccessDenied
			}
			return ua.StatusOK
		}))
		g := &callGuard{method: nid(id.PublishSubscribePubSubConfigurationCloseAndUpdate), locked: true}
		b.srv.AddGuard(g)
		require.Equal(t, ua.StatusBadLocked, b.call(t, update(b)))
		require.Zero(t, g.done)
		g.locked = false
		require.Equal(t, ua.StatusOK, b.call(t, update(b)))
		refuse = true
		require.Equal(t, ua.StatusBadUserAccessDenied, b.call(t, update(b)))
		require.Equal(t, 2, g.done)
	})
}

// callGuard is a Guard of one Method.
type callGuard struct {
	method *ua.NodeID
	locked bool
	done   int
}

func (g *callGuard) CheckWrite(context.Context, *server.Session, *ua.NodeID) ua.StatusCode {
	return ua.StatusOK
}

func (g *callGuard) CheckCall(_ context.Context, _ *server.Session, _, m *ua.NodeID) ua.StatusCode {
	if g.locked && m.Equal(g.method) {
		return ua.StatusBadLocked
	}
	return ua.StatusOK
}

func (g *callGuard) WriteDone(context.Context, *server.Session, *ua.NodeID) {}

func (g *callGuard) CallDone(_ context.Context, _ *server.Session, _, m *ua.NodeID) {
	if m.Equal(g.method) {
		g.done++
	}
}

// TestPubSubConfigurationTransaction: an AddConnection Method call and a
// ChangePubSubConfiguration that come while an update is between reading
// the configuration and applying it wait for the update, so the update
// does not remove what they add (Part 14 §9.1.3.7.6 and §9.1.2: elements the update
// does not reference are left alone).
func TestPubSubConfigurationTransaction(t *testing.T) {
	t.Parallel()
	b := newBridgeServer(t, server.WithPubSub(nil))
	rt := b.srv.PubSub()
	c := testutil.NewTestClient(t, b.url)
	others := make(chan ua.StatusCode, 2)
	server.SetPubSubBeforeReconcile(b.srv, func() {
		go func() {
			res := psCall(t, c, nid(id.PublishSubscribe), nid(id.PublishSubscribeAddConnection),
				eoArg(pubsub.UDPConnection("ByMethod", psURL("ByMethod"), uint16(21))))
			others <- res.StatusCode
		}()
		go func() {
			err := b.srv.ChangePubSubConfiguration(func(rt *pubsub.PubSub) error {
				_, err := rt.AddConnection(pubsub.UDPConnection("ByAPI", psURL("ByAPI"), uint16(22)))
				return err
			})
			sc := ua.StatusOK
			if err != nil {
				sc = ua.StatusBadInternalError
			}
			others <- sc
		}()
		// Without the transaction both would land here, before the update
		// applies the configuration it read without them.
		select {
		case sc := <-others:
			t.Errorf("a change came in during the update (%v)", sc)
			others <- sc
		case <-time.After(200 * time.Millisecond):
		}
	})
	require.Equal(t, ua.StatusOK, b.call(t, func(ctx context.Context) ua.StatusCode {
		u, sc := b.srv.UpdatePubSubConfiguration(ctx, bridgeConfig("A"), true,
			[]*ua.PubSubConfigurationRefDataType{{ConfigurationMask: refAdd | refConn}})
		if sc == ua.StatusOK && !u.ChangesApplied {
			sc = ua.StatusBadInvalidState
		}
		return sc
	}))
	server.SetPubSubBeforeReconcile(b.srv, nil)
	require.Equal(t, ua.StatusOK, <-others)
	require.Equal(t, ua.StatusOK, <-others)
	for _, n := range []string{"A", "ByMethod", "ByAPI"} {
		_, ok := rt.Lookup(pubsub.KindConnection, pubsub.Root, n)
		require.True(t, ok, n)
	}

	// Without PubSub there is nothing to change.
	plain, _ := testutil.NewTestServer(t)
	require.ErrorIs(t, plain.ChangePubSubConfiguration(func(*pubsub.PubSub) error { return nil }), ua.StatusBadNotSupported)
}

// TestPubSubReserveDuringUpdate: ReserveIds runs in the PubSub
// transaction, so a reservation made while an update assigns ids never gets
// one of them (Part 14 §9.1.3.7.5: the ids are neither used nor reserved).
func TestPubSubReserveDuringUpdate(t *testing.T) {
	t.Parallel()
	b := newBridgeServer(t, server.WithPubSub(nil))
	rt := b.srv.PubSub()
	c := testutil.NewTestClient(t, b.url)
	type reserved struct {
		groups []uint16
		err    error
	}
	got := make(chan reserved, 1)
	server.SetPubSubBeforeReconcile(b.srv, func() {
		go func() {
			res, err := c.Call(context.Background(), &ua.CallMethodRequest{
				ObjectID: nid(id.PublishSubscribePubSubConfiguration),
				MethodID: nid(id.PublishSubscribePubSubConfigurationReserveIDs),
				InputArguments: []*ua.Variant{ua.MustVariant(transport.ProfileUDPUADP),
					ua.MustVariant(uint16(1)), ua.MustVariant(uint16(0))},
			})
			if err == nil && res.StatusCode != ua.StatusOK {
				err = res.StatusCode
			}
			var gs []uint16
			if err == nil && len(res.OutputArguments) == 3 {
				gs, _ = res.OutputArguments[1].Value().([]uint16)
			}
			got <- reserved{gs, err}
		}()
		// Without the transaction the reservation is made here, from the
		// configuration before the update.
		select {
		case r := <-got:
			t.Errorf("ReserveIds ran during the update (%v)", r.groups)
			got <- r
		case <-time.After(200 * time.Millisecond):
		}
	})
	require.Equal(t, ua.StatusOK, b.call(t, func(ctx context.Context) ua.StatusCode {
		u, sc := b.srv.UpdatePubSubConfiguration(ctx, bridgeConfig("A"), true,
			[]*ua.PubSubConfigurationRefDataType{{ConfigurationMask: refAdd | refConn}, {ConfigurationMask: refAdd | refWG}})
		if sc == ua.StatusOK && !u.ChangesApplied {
			sc = ua.StatusBadInvalidState
		}
		return sc
	}))
	server.SetPubSubBeforeReconcile(b.srv, nil)
	r := <-got
	require.NoError(t, r.err)
	require.Len(t, r.groups, 1)
	a, ok := rt.Lookup(pubsub.KindConnection, pubsub.Root, "A")
	require.True(t, ok)
	g, ok := rt.Lookup(pubsub.KindWriterGroup, a, "G")
	require.True(t, ok)
	cfg, err := rt.WriterGroupConfig(g)
	require.NoError(t, err)
	require.GreaterOrEqual(t, cfg.WriterGroupID, uint16(0x8000), "the update assigned the id")
	require.NotEqual(t, cfg.WriterGroupID, r.groups[0], "the reservation does not get the id the update uses")
}

// TestPubSubRevertConcurrent: concurrent Revert calls of one update restore
// the configuration once; the others do nothing and return nil.
func TestPubSubRevertConcurrent(t *testing.T) {
	t.Parallel()
	b := newBridgeServer(t, server.WithPubSub(nil))
	rt := b.srv.PubSub()
	var u *server.PubSubConfigurationUpdate
	require.Equal(t, ua.StatusOK, b.call(t, func(ctx context.Context) ua.StatusCode {
		var sc ua.StatusCode
		u, sc = b.srv.UpdatePubSubConfiguration(ctx, bridgeConfig("A"), true,
			[]*ua.PubSubConfigurationRefDataType{{ConfigurationMask: refAdd | refConn}})
		return sc
	}))
	require.True(t, u.ChangesApplied)
	const n = 8
	errs := make(chan error, n)
	var wg sync.WaitGroup
	for range n {
		wg.Go(func() { errs <- u.Revert() })
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	_, ok := rt.Lookup(pubsub.KindConnection, pubsub.Root, "A")
	require.False(t, ok, "the update is reverted")
}

// TestUpdatePubSubConfigurationCreated: the DataSetWriters and DataSetReaders an
// update adds are the update's, with their group or connection or to a group
// that exists; those that were there are not.
func TestUpdatePubSubConfigurationCreated(t *testing.T) {
	b := newBridgeServer(t, server.WithPubSub(nil))
	rt := b.srv.PubSub()
	md := pubsub.MetaData("m", pubsub.Field{Name: "x", Type: ua.TypeIDDouble})
	config := func(names ...string) *ua.PubSubConfiguration2DataType {
		c := bridgeConfig("A")
		c.PublishedDataSets = []*ua.PublishedDataSetDataType{pubsub.PublishedDataItems("P", pubsub.Var("x", ua.NewNumericNodeID(0, 2258), ua.TypeIDDouble))}
		wg, rg := pubsub.WriterGroup("WG", 5, time.Second), pubsub.ReaderGroup("RG")
		for i, n := range names {
			wg.DataSetWriters = append(wg.DataSetWriters, pubsub.DataSetWriter("W"+n, uint16(i+1), "P"))
			rg.DataSetReaders = append(rg.DataSetReaders, pubsub.DataSetReader("R"+n, uint16(9), 1, uint16(i+1), md))
		}
		c.Connections[0].WriterGroups = []*ua.WriterGroupDataType{wg}
		c.Connections[0].ReaderGroups = []*ua.ReaderGroupDataType{rg}
		return c
	}
	update := func(c *ua.PubSubConfiguration2DataType, refs ...*ua.PubSubConfigurationRefDataType) (u *server.PubSubConfigurationUpdate) {
		t.Helper()
		require.Equal(t, ua.StatusOK, b.call(t, func(ctx context.Context) ua.StatusCode {
			var sc ua.StatusCode
			u, sc = b.srv.UpdatePubSubConfiguration(ctx, c, true, refs)
			return sc
		}))
		require.True(t, u.ChangesApplied, "%v", u.ReferenceResults)
		return u
	}
	elements := func(n string) (w, r pubsub.ComponentID) {
		t.Helper()
		conn, ok := rt.Lookup(pubsub.KindConnection, pubsub.Root, "A")
		require.True(t, ok)
		wg, _ := rt.Lookup(pubsub.KindWriterGroup, conn, "WG")
		rg, _ := rt.Lookup(pubsub.KindReaderGroup, conn, "RG")
		w, ok = rt.Lookup(pubsub.KindDataSetWriter, wg, "W"+n)
		require.True(t, ok)
		r, ok = rt.Lookup(pubsub.KindDataSetReader, rg, "R"+n)
		require.True(t, ok)
		return w, r
	}
	const (
		refPDS    = ua.PubSubConfigurationRefMaskReferencePubDataset
		refRG     = ua.PubSubConfigurationRefMaskReferenceReaderGroup
		refWriter = ua.PubSubConfigurationRefMaskReferenceWriter
		refReader = ua.PubSubConfigurationRefMaskReferenceReader
	)
	u := update(config("1"), &ua.PubSubConfigurationRefDataType{ConfigurationMask: refAdd | refPDS},
		&ua.PubSubConfigurationRefDataType{ConfigurationMask: refAdd | refConn}, &ua.PubSubConfigurationRefDataType{ConfigurationMask: refAdd | refWG},
		&ua.PubSubConfigurationRefDataType{ConfigurationMask: refAdd | refRG}, &ua.PubSubConfigurationRefDataType{ConfigurationMask: refAdd | refWriter},
		&ua.PubSubConfigurationRefDataType{ConfigurationMask: refAdd | refReader})
	w1, r1 := elements("1")
	require.True(t, u.Created(w1))
	require.True(t, u.Created(r1))

	u = update(config("1", "2"),
		&ua.PubSubConfigurationRefDataType{ConfigurationMask: refAdd | refWriter, ElementIndex: 1},
		&ua.PubSubConfigurationRefDataType{ConfigurationMask: refAdd | refReader, ElementIndex: 1})
	w2, r2 := elements("2")
	require.True(t, u.Created(w2))
	require.True(t, u.Created(r2))
	require.False(t, u.Created(w1))
	require.False(t, u.Created(r1))
}

// TestCheckPubSubEnable: the checks of the Enable Method, for the caller.
func TestCheckPubSubEnable(t *testing.T) {
	var deny atomic.Bool
	b := newBridgeServer(t, server.WithPubSub(nil), server.WithPubSubAuthorizer(func(context.Context, *server.MethodCaller, string) ua.StatusCode {
		if deny.Load() {
			return ua.StatusBadUserAccessDenied
		}
		return ua.StatusOK
	}))
	cid, err := b.srv.PubSub().AddConnection(pubsub.UDPConnection("C", psURL("C"), uint16(8)))
	require.NoError(t, err)
	enable := func(id pubsub.ComponentID) ua.StatusCode {
		return b.call(t, func(ctx context.Context) ua.StatusCode { return b.srv.CheckPubSubEnable(ctx, id) })
	}
	require.Equal(t, ua.StatusOK, enable(cid))
	require.Equal(t, ua.StatusBadNodeIDUnknown, enable(1<<30))
	require.Equal(t, ua.StatusBadSessionIDInvalid, b.srv.CheckPubSubEnable(context.Background(), cid))
	deny.Store(true)
	require.Equal(t, ua.StatusBadUserAccessDenied, enable(cid))
	plain := newBridgeServer(t)
	require.Equal(t, ua.StatusBadNotSupported, plain.call(t, func(ctx context.Context) ua.StatusCode { return plain.srv.CheckPubSubEnable(ctx, cid) }))
}

// TestCheckPubSubDisableRemove: the checks of the Disable and Remove Methods, for the
// caller, with the name the PubSubAuthorizer gets for a call of each.
func TestCheckPubSubDisableRemove(t *testing.T) {
	t.Parallel()
	var deny atomic.Bool
	var asked atomic.Pointer[string]
	b := newBridgeServer(t, server.WithPubSub(nil), server.WithPubSubAuthorizer(func(_ context.Context, _ *server.MethodCaller, method string) ua.StatusCode {
		asked.Store(&method)
		if deny.Load() {
			return ua.StatusBadUserAccessDenied
		}
		return ua.StatusOK
	}))
	pds := pubsub.PublishedDataItems("D", pubsub.Var("x", ua.NewNumericNodeID(0, id.ServerServerStatusCurrentTime), ua.TypeIDDateTime))
	rt := b.srv.PubSub()
	_, err := rt.AddPublishedDataSet(pds)
	require.NoError(t, err)
	_, err = rt.AddConnection(pubsub.AttachReaderGroups(pubsub.AttachWriterGroups(pubsub.UDPConnection("C", psURL("C"), uint16(8)),
		pubsub.WriterGroup("W", 1, time.Hour, pubsub.DataSetWriter("DW", 1, "D"))),
		pubsub.ReaderGroup("R", pubsub.DataSetReader("DR", uint16(1), 1, 1, nil))))
	require.NoError(t, err)
	remove := map[pubsub.ComponentKind]string{pubsub.KindConnection: "RemoveConnection", pubsub.KindWriterGroup: "RemoveGroup", pubsub.KindReaderGroup: "RemoveGroup",
		pubsub.KindDataSetWriter: "RemoveDataSetWriter", pubsub.KindDataSetReader: "RemoveDataSetReader", pubsub.KindPublishedDataSet: "RemovePublishedDataSet"}
	type check = func(context.Context, pubsub.ComponentID) ua.StatusCode
	call := func(c check, id pubsub.ComponentID) ua.StatusCode {
		return b.call(t, func(ctx context.Context) ua.StatusCode { return c(ctx, id) })
	}
	n := 0
	for _, c := range rt.Components() {
		method, ok := remove[c.Kind]
		if !ok {
			continue
		}
		n++
		deny.Store(false)
		require.Equal(t, ua.StatusOK, call(b.srv.CheckPubSubRemove, c.ID), c.Name)
		require.Equal(t, method, *asked.Load())
		deny.Store(true)
		require.Equal(t, ua.StatusBadUserAccessDenied, call(b.srv.CheckPubSubRemove, c.ID), c.Name)
		if c.Kind == pubsub.KindPublishedDataSet {
			require.Equal(t, ua.StatusBadNodeIDUnknown, call(b.srv.CheckPubSubDisable, c.ID), "it has no Status")
			continue
		}
		require.Equal(t, ua.StatusBadUserAccessDenied, call(b.srv.CheckPubSubDisable, c.ID), c.Name)
		require.Equal(t, "Disable", *asked.Load())
		deny.Store(false)
		require.Equal(t, ua.StatusOK, call(b.srv.CheckPubSubDisable, c.ID), c.Name)
	}
	require.Equal(t, 6, n)
	// The RolePermissions, without an Authorizer.
	viewer := newBridgeServer(t, server.WithPubSub(rt.Configuration()), server.WithRoleMapper(server.DefaultRoleMapper))
	for _, c := range viewer.srv.PubSub().Components() {
		if _, ok := remove[c.Kind]; ok {
			require.Equal(t, ua.StatusBadUserAccessDenied, viewer.call(t, func(ctx context.Context) ua.StatusCode { return viewer.srv.CheckPubSubRemove(ctx, c.ID) }), c.Name)
		}
	}
	plain := newBridgeServer(t)
	for _, c := range []check{b.srv.CheckPubSubDisable, b.srv.CheckPubSubRemove} {
		require.Equal(t, ua.StatusBadNodeIDUnknown, call(c, 1<<30))
		require.Equal(t, ua.StatusBadSessionIDInvalid, c(context.Background(), rt.Components()[1].ID))
	}
	for _, c := range []check{plain.srv.CheckPubSubDisable, plain.srv.CheckPubSubRemove} {
		require.Equal(t, ua.StatusBadNotSupported, plain.call(t, func(ctx context.Context) ua.StatusCode { return c(ctx, 1) }))
	}
}
