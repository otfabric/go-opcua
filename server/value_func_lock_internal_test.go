// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// valueLockProbe is a value function of the application that records whether the
// lock of the request or the lock of the Value of its node is held when it is
// called.
type valueLockProbe struct {
	srv   *Server
	node  *Node
	value atomic.Pointer[ua.DataValue]
	calls atomic.Int32
	// heldService and heldValue are set when a call found the lock held.
	heldService, heldValue atomic.Bool
	// during, if set, is called by each call.
	during func()
}

func (p *valueLockProbe) fn() *ua.DataValue {
	p.calls.Add(1)
	if held(&p.srv.serviceMu) {
		p.heldService.Store(true)
	}
	if n := p.node; n != nil && held(reservationLock{&n.valueMu}) {
		p.heldValue.Store(true)
	}
	if p.during != nil {
		p.during()
	}
	return p.value.Load()
}

// held reports whether mu stays locked for 200 ms: a lock that the caller of
// the value function holds is held until the function returns, one that
// another request holds for a moment is free again.
// tryLocker is a sync.Mutex or a reservationLock.
type tryLocker interface {
	TryLock() bool
	Unlock()
}

// reservationLock is a reservation as a tryLocker.
type reservationLock struct{ r *reservation }

func (l reservationLock) TryLock() bool { return l.r.tryBegin() }
func (l reservationLock) Unlock()       { l.r.end() }

func held(mu tryLocker) bool {
	for deadline := time.Now().Add(200 * time.Millisecond); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		if mu.TryLock() {
			mu.Unlock()
			return false
		}
	}
	return true
}

// requireFree requires that the value function was called, and never with a
// lock held.
func (p *valueLockProbe) requireFree(t *testing.T) {
	t.Helper()
	require.Positive(t, p.calls.Load(), "the value function is called")
	require.False(t, p.heldService.Load(), "the lock of the request is free")
	require.False(t, p.heldValue.Load(), "the lock of the Value is free")
}

// lockedCtx is the context of a request that holds the lock of the server,
// which the caller has taken.
func lockedCtx(srv *Server) context.Context {
	return context.WithValue(context.Background(), serviceLockKey{}, &serviceLock{mu: &srv.serviceMu})
}

// TestWriteValueFuncLock: the Write service calls the value function of a
// Variable of the application, for the Value before (what changes, the
// merge of an IndexRange, the audit), without the lock of the request and
// without the lock of the Value.
func TestWriteValueFuncLock(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	ss := newSessionsServer(t)
	ns := ss.obj.ns.(*NodeNameSpace)
	p := &valueLockProbe{srv: ss.srv}
	n := NewVariableNode(ua.NewStringNodeID(ns.ID(), "appArray"), "appArray", ValueFunc(p.fn))
	require.NoError(t, n.SetAttribute(ua.AttributeIDAccessLevel, DataValueFromValue(byte(3))))
	require.NoError(t, n.SetAttribute(ua.AttributeIDUserAccessLevel, DataValueFromValue(byte(3))))
	ns.AddNode(n)
	p.node = n
	c := ss.connect(t, ctx)

	for _, tc := range []struct {
		name  string
		rng   string
		value []int32
		want  []int32
		audit bool
		noSub bool
	}{
		{name: "whole", value: []int32{4, 5, 6}, want: []int32{4, 5, 6}},
		{name: "range", rng: "1", value: []int32{9}, want: []int32{1, 9, 3}},
		{name: "audited", value: []int32{7, 8}, want: []int32{7, 8}, audit: true},
		{name: "no subtypes", value: []int32{6}, want: []int32{6}, noSub: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ss.srv.SetAuditing(tc.audit)
			// With NoSubDataTypes, the DataType of the Variable follows
			// from the Value before.
			bits := uint32(0)
			if tc.noSub {
				bits = uint32(ua.AccessLevelExTypeNoSubDataTypes)
			}
			require.NoError(t, n.SetAttribute(ua.AttributeIDAccessLevelEx, DataValueFromValue(bits|3)))
			p.calls.Store(0)
			p.value.Store(DataValueFromValue([]int32{1, 2, 3}))
			n.SetValueFunc(p.fn)
			res, err := c.Write(ctx, &ua.WriteRequest{NodesToWrite: []*ua.WriteValue{{
				NodeID: n.ID(), AttributeID: ua.AttributeIDValue, IndexRange: tc.rng,
				Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(tc.value)},
			}}})
			require.NoError(t, err)
			require.Equal(t, ua.StatusOK, res.Results[0])
			p.requireFree(t)
			require.False(t, n.appValue(), "the write replaced the value function")
			require.Equal(t, tc.want, n.Value().Value.Value())
		})
	}
	ss.srv.SetAuditing(false)
}

// TestLockValue: lockValue returns the Value a write starts from.
func TestLockValue(t *testing.T) {
	t.Parallel()
	srv := newTestServer()
	ns, _ := addTestNamespace(srv)

	t.Run("a write of the server meanwhile", func(t *testing.T) {
		// The value function of the application is called before the lock;
		// a write of the server that replaced it meanwhile is the Value.
		var n *Node
		var once atomic.Bool
		n = ns.AddNewVariableStringNode("written", ValueFunc(func() *ua.DataValue {
			if once.CompareAndSwap(false, true) {
				require.NoError(t, n.SetAttribute(ua.AttributeIDValue, DataValueFromValue(int32(5))))
			}
			return DataValueFromValue(int32(1))
		}))
		before, relocked, _ := lockValue(context.Background(), ns, n.ID(), n, true)
		require.True(t, relocked)
		require.Equal(t, int32(5), valueBefore(ns, n.ID(), before).Value.Value(), "read under the lock")
		require.Equal(t, int32(5), before.of(n).Value.Value())
		n.valueMu.end()
	})

	t.Run("another value function meanwhile", func(t *testing.T) {
		// The application replaced its function: the Value of the one
		// called is that of the write, as if the replacement came after.
		var n *Node
		var once atomic.Bool
		n = ns.AddNewVariableStringNode("replaced", ValueFunc(func() *ua.DataValue {
			if once.CompareAndSwap(false, true) {
				n.SetValueFunc(func() *ua.DataValue { return DataValueFromValue(int32(9)) })
			}
			return DataValueFromValue(int32(1))
		}))
		before, relocked, _ := lockValue(context.Background(), ns, n.ID(), n, true)
		n.valueMu.end()
		require.True(t, relocked)
		require.Equal(t, int32(1), valueBefore(ns, n.ID(), before).Value.Value())
		require.Equal(t, int32(1), before.of(n).Value.Value())
		require.Equal(t, int32(1), before.appOf(n).Value.Value(), "the application's")
	})

	t.Run("a NameSpace of the application", func(t *testing.T) {
		// Its Value is read without the locks; its SetAttribute is its own.
		app := appNameSpace{ns}
		n := ns.AddNewVariableStringNode("ofApp", ValueFunc(func() *ua.DataValue { return DataValueFromValue(int32(4)) }))
		require.NoError(t, n.SetAttribute(ua.AttributeIDAccessLevel, DataValueFromValue(byte(3))))
		before, relocked, _ := lockValue(context.Background(), app, n.ID(), n, true)
		require.True(t, relocked)
		require.Equal(t, int32(4), valueBefore(app, n.ID(), before).Value.Value())
		require.Equal(t, ua.StatusOK, setValue(app, n.ID(), DataValueFromValue(int32(5)), before))
		n.valueMu.end()
		require.Equal(t, int32(5), n.Value().Value.Value())
	})

	t.Run("without a read", func(t *testing.T) {
		n := ns.AddNewVariableStringNode("unread", ValueFunc(func() *ua.DataValue {
			t.Error("the value function is called")
			return nil
		}))
		before, relocked, _ := lockValue(context.Background(), ns, n.ID(), n, false)
		require.False(t, relocked)
		require.Nil(t, before.of(n), "the application's")
		require.Nil(t, before.appOf(n))
		require.Nil(t, valueBefore(ns, n.ID(), before))
		n.valueMu.end()
		// Of a NameSpace of the application, the NameSpace is asked.
		stored := ns.AddNewVariableStringNode("stored", int32(2))
		require.Equal(t, int32(2), valueBefore(appNameSpace{ns}, stored.ID(), before).Value.Value())
	})

	t.Run("waits without the lock of the request", func(t *testing.T) {
		n := ns.AddNewVariableStringNode("held", int32(3))
		n.valueMu.hold()
		srv.serviceMu.Lock()
		type result struct {
			cur      *ua.DataValue
			relocked bool
		}
		done := make(chan result)
		go func() {
			before, relocked, _ := lockValue(lockedCtx(srv), ns, n.ID(), n, true)
			done <- result{valueBefore(ns, n.ID(), before), relocked}
		}()
		// The waiting write lets the lock of the request go.
		require.Eventually(t, func() bool {
			if !srv.serviceMu.TryLock() {
				return false
			}
			srv.serviceMu.Unlock()
			return true
		}, 10*time.Second, time.Millisecond)
		n.valueMu.end()
		r := <-done
		require.True(t, r.relocked)
		require.Equal(t, int32(3), r.cur.Value.Value())
		require.False(t, srv.serviceMu.TryLock(), "taken again for the request")
		srv.serviceMu.Unlock()
		n.valueMu.end()
	})
}

// appNameSpace is a NameSpace of the application: the server does not know
// its type.
type appNameSpace struct{ *NodeNameSpace }

// TestUpdateValueOffRequests: while the update of UpdateValue runs, a Write
// of the same Variable waits for it without holding up the requests of the
// other sessions.
func TestUpdateValueOffRequests(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	ss := newSessionsServer(t)
	ns := ss.obj.ns.(*NodeNameSpace)
	v := ns.AddNewVariableStringNode("updated", int32(1))
	require.NoError(t, v.SetAttribute(ua.AttributeIDAccessLevel, DataValueFromValue(byte(3))))
	require.NoError(t, v.SetAttribute(ua.AttributeIDUserAccessLevel, DataValueFromValue(byte(3))))
	ss.obj.AddRef(v, id.HasComponent, true)
	update := ua.NewStringNodeID(ns.ID(), "update")
	m := NewFolderNode(update, "update")
	m.SetNodeClass(ua.NodeClassMethod)
	ns.AddNode(m)
	ss.obj.AddRef(m, RefType(id.HasComponent), true)
	entered, release := make(chan struct{}), make(chan struct{})
	ss.srv.RegisterMethod(ss.obj.ID(), update, func(ctx context.Context, _, _ *ua.NodeID, _ []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		return nil, ss.srv.UpdateValue(ctx, v.ID(), func(cur *ua.Variant) (*ua.Variant, ua.StatusCode) {
			close(entered)
			<-release
			return ua.MustVariant(cur.Value().(int32) + 10), ua.StatusOK
		})
	})

	a, b, c := ss.connect(t, ctx), ss.connect(t, ctx), ss.connect(t, ctx)
	called := make(chan ua.StatusCode, 1)
	go func() {
		res, err := a.Call(ctx, &ua.CallMethodRequest{ObjectID: ss.obj.ID(), MethodID: update})
		if err != nil {
			called <- ua.StatusBadUnexpectedError
			return
		}
		called <- res.StatusCode
	}()
	<-entered
	written := make(chan ua.StatusCode, 1)
	go func() {
		res, err := b.Write(ctx, &ua.WriteRequest{NodesToWrite: []*ua.WriteValue{{
			NodeID: v.ID(), AttributeID: ua.AttributeIDValue,
			Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(int32(100))},
		}}})
		if err != nil {
			written <- ua.StatusBadUnexpectedError
			return
		}
		written <- res.Results[0]
	}()
	// The Write waits for the lock of the Value without the lock of the
	// requests: another session reads meanwhile.
	require.Eventually(t, func() bool {
		select {
		case st := <-written:
			t.Fatalf("the Write did not wait for the update: %v", st)
		default:
		}
		return waitsInLockValue()
	}, 10*time.Second, time.Millisecond)
	dv, err := c.ReadValue(ctx, ss.probe)
	require.NoError(t, err)
	require.Equal(t, int32(7), dv.Value.Value())

	close(release)
	require.Equal(t, ua.StatusOK, <-called)
	require.Equal(t, ua.StatusOK, <-written)
	require.Equal(t, int32(100), v.Value().Value.Value(), "the Write came after the update")
}

// waitsInLockValue reports whether a goroutine waits for the lock of a Value
// in lockValue, without the lock of the request (outside).
func waitsInLockValue() bool {
	buf := make([]byte, 1<<20)
	for _, g := range strings.Split(string(buf[:runtime.Stack(buf, true)]), "\n\n") {
		if strings.Contains(g, "server.lockValue.func1") && strings.Contains(g, "server.(*reservation).begin") {
			return true
		}
	}
	return false
}

// TestQueryValueFuncLock: a Query reads the Value of a Variable of the
// application, for its data and for its filter, without the lock of the
// request.
func TestQueryValueFuncLock(t *testing.T) {
	t.Parallel()
	srv := newTestServer()
	srv.cfg.query = true
	ns, _ := addTestNamespace(srv)
	p := &valueLockProbe{srv: srv}
	p.value.Store(DataValueFromValue(int32(42)))
	n := ns.AddNewVariableStringNode("queried", ValueFunc(p.fn))
	p.node = n
	_, hdr := activatedSession(t, srv)
	svc := &QueryService{srv: srv}
	q := &ua.QueryFirstRequest{
		RequestHeader: hdr,
		NodeTypes: []*ua.NodeTypeDescription{{
			TypeDefinitionNode: ua.NewExpandedNodeID(ua.NewNumericNodeID(0, id.BaseDataVariableType), "", 0),
			DataToReturn:       []*ua.QueryDataDescription{{AttributeID: ua.AttributeIDValue}},
		}},
		Filter: &ua.ContentFilter{Elements: []*ua.ContentFilterElement{{
			FilterOperator: ua.FilterOperatorEquals,
			FilterOperands: []*ua.ExtensionObject{
				ua.NewExtensionObject(&ua.AttributeOperand{AttributeID: ua.AttributeIDValue}),
				ua.NewExtensionObject(&ua.LiteralOperand{Value: ua.MustVariant(int32(42))}),
			},
		}}},
	}
	srv.serviceMu.Lock()
	resp, err := svc.QueryFirst(lockedCtx(srv), nil, q, 1)
	srv.serviceMu.Unlock()
	require.NoError(t, err)
	found := false
	for _, ds := range resp.(*ua.QueryFirstResponse).QueryDataSets {
		if ds.NodeID.NodeID.Equal(n.ID()) {
			found = true
			require.Equal(t, int32(42), ds.Values[0].Value())
		}
	}
	require.True(t, found, "the Variable matches the filter")
	require.GreaterOrEqual(t, p.calls.Load(), int32(2), "for the filter and the data")
	p.requireFree(t)
}

// TestViewVersionValueFuncLock: the ViewVersion of a View, which a Browse
// compares, is read from a value function of the application without the
// lock of the request.
func TestViewVersionValueFuncLock(t *testing.T) {
	t.Parallel()
	f := newViewFixture(t)
	p := &valueLockProbe{srv: f.srv}
	p.value.Store(DataValueFromValue(uint32(7)))
	f.version.SetValueFunc(p.fn)
	for _, tc := range []struct {
		version uint32
		want    ua.StatusCode
	}{{7, ua.StatusOK}, {8, ua.StatusBadViewVersionInvalid}} {
		f.srv.serviceMu.Lock()
		_, st := f.srv.viewOf(lockedCtx(f.srv), nil, nil, &ua.ViewDescription{ViewID: f.view.ID(), ViewVersion: tc.version})
		f.srv.serviceMu.Unlock()
		require.Equal(t, tc.want, st)
	}
	p.requireFree(t)
}

// TestValueFuncDecisionOvertaken: a change of the permissions while the value
// function of the application runs refuses what was decided before it.
func TestValueFuncDecisionOvertaken(t *testing.T) {
	t.Parallel()
	t.Run("ViewVersion", func(t *testing.T) {
		f := newViewFixture(t)
		p := &valueLockProbe{srv: f.srv, during: func() { f.srv.permGen.Add(1) }}
		p.value.Store(DataValueFromValue(uint32(7)))
		f.version.SetValueFunc(p.fn)
		f.srv.serviceMu.Lock()
		_, st := f.srv.viewOf(lockedCtx(f.srv), nil, nil, &ua.ViewDescription{ViewID: f.view.ID(), ViewVersion: 7})
		f.srv.serviceMu.Unlock()
		require.Equal(t, ua.StatusBadUserAccessDenied, st)
	})

	t.Run("Query filter", func(t *testing.T) {
		srv := newTestServer()
		srv.cfg.query = true
		ns, _ := addTestNamespace(srv)
		p := &valueLockProbe{srv: srv}
		p.value.Store(DataValueFromValue(int32(43)))
		var once atomic.Bool
		p.during = func() {
			if once.CompareAndSwap(false, true) {
				srv.permGen.Add(1)
			}
		}
		n := ns.AddNewVariableStringNode("overtaken", ValueFunc(p.fn))
		_, hdr := activatedSession(t, srv)
		q := &ua.QueryFirstRequest{
			RequestHeader: hdr,
			NodeTypes: []*ua.NodeTypeDescription{{
				TypeDefinitionNode: ua.NewExpandedNodeID(ua.NewNumericNodeID(0, id.BaseDataVariableType), "", 0),
				DataToReturn:       []*ua.QueryDataDescription{{AttributeID: ua.AttributeIDValue}},
			}},
			Filter: &ua.ContentFilter{Elements: []*ua.ContentFilterElement{{
				FilterOperator: ua.FilterOperatorEquals,
				FilterOperands: []*ua.ExtensionObject{
					ua.NewExtensionObject(&ua.AttributeOperand{AttributeID: ua.AttributeIDValue}),
					ua.NewExtensionObject(&ua.LiteralOperand{Value: ua.MustVariant(int32(43))}),
				},
			}}},
		}
		resp, err := (&QueryService{srv: srv}).QueryFirst(context.Background(), nil, q, 1)
		require.NoError(t, err)
		for _, ds := range resp.(*ua.QueryFirstResponse).QueryDataSets {
			require.False(t, ds.NodeID.NodeID.Equal(n.ID()), "the filter read nothing")
		}
		require.Positive(t, p.calls.Load())
	})
}
