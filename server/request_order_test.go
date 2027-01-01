// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// sessionsServer is a server with a Method that blocks until released and a
// Variable whose value function counts its calls.
type sessionsServer struct {
	srv      *Server
	obj      *Node
	block    *ua.NodeID
	probe    *ua.NodeID
	probed   atomic.Int32
	entered  chan struct{}
	release  chan struct{}
	url      string
	released bool
}

func newSessionsServer(t *testing.T, opts ...Option) *sessionsServer {
	t.Helper()
	srv, err := New(append([]Option{EndPoint("localhost", 0), InsecureNoSecurity(),
		EnableAuthMode(ua.UserTokenTypeAnonymous)}, opts...)...)
	require.NoError(t, err)
	ss := &sessionsServer{srv: srv, entered: make(chan struct{}), release: make(chan struct{})}
	ns, obj := addTestNamespace(srv)
	ss.obj = obj
	ss.block = ua.NewStringNodeID(ns.ID(), "block")
	method := NewFolderNode(ss.block, "block")
	method.SetNodeClass(ua.NodeClassMethod)
	ns.AddNode(method)
	obj.AddRef(method, RefType(id.HasComponent), true)
	srv.RegisterMethod(obj.ID(), ss.block, func(ctx context.Context, _, _ *ua.NodeID, _ []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		close(ss.entered)
		select {
		case <-ss.release:
			return nil, ua.StatusOK
		case <-ctx.Done():
			return nil, ua.StatusBadShutdown
		}
	})
	probe := ns.AddNewVariableStringNode("probe", ValueFunc(func() *ua.DataValue {
		ss.probed.Add(1)
		return DataValueFromValue(int32(7))
	}))
	obj.AddRef(probe, id.HasComponent, true)
	ss.probe = probe.ID()
	require.NoError(t, srv.Start(context.Background()))
	cleanup.Register(t, func() {
		ss.unblock()
		_ = srv.Close()
	})
	ss.url = srv.Endpoints()[0].EndpointURL
	return ss
}

func (ss *sessionsServer) unblock() {
	if !ss.released {
		ss.released = true
		close(ss.release)
	}
}

func (ss *sessionsServer) connect(t *testing.T, ctx context.Context) *opcua.Client {
	t.Helper()
	c, err := opcua.NewClient(ss.url, opcua.InsecureNoSecurity(),
		opcua.AutoReconnect(false), opcua.RequestTimeout(30*time.Second))
	require.NoError(t, err)
	require.NoError(t, c.Connect(ctx))
	cleanup.Register(t, func() { _ = c.Close(context.Background()) })
	return c
}

// callBlock calls the blocking Method in c and waits until it is entered.
func (ss *sessionsServer) callBlock(t *testing.T, ctx context.Context, c *opcua.Client) <-chan ua.StatusCode {
	t.Helper()
	called := make(chan ua.StatusCode, 1)
	go func() {
		res, err := c.Call(ctx, &ua.CallMethodRequest{ObjectID: ss.obj.ID(), MethodID: ss.block})
		if err != nil {
			called <- ua.StatusBadUnexpectedError
			return
		}
		called <- res.StatusCode
	}()
	select {
	case <-ss.entered:
	case <-ctx.Done():
		t.Fatal("the method handler was not called")
	}
	return called
}

// read reads the probe in c in the background.
func (ss *sessionsServer) read(ctx context.Context, c *opcua.Client) <-chan error {
	done := make(chan error, 1)
	go func() {
		_, err := c.ReadValue(ctx, ss.probe)
		done <- err
	}()
	return done
}

// TestSessionMultiple: a long running operation of one Session does not
// block another Session (ConformanceUnit Session Multiple, OPC 10000-7),
// and the requests of one Session are still handled in the order they
// arrived.
func TestSessionMultiple(t *testing.T) {
	t.Parallel()
	ss := newSessionsServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	slow, other := ss.connect(t, ctx), ss.connect(t, ctx)

	called := ss.callBlock(t, ctx, slow)
	// The request of the slow session that arrives after the Method waits
	// for it.
	queued := ss.read(ctx, slow)

	// The other Session is served meanwhile: a Read through the value
	// function, a Browse and a Method call.
	dv, err := other.ReadValue(ctx, ss.probe)
	require.NoError(t, err)
	require.Equal(t, int32(7), dv.Value.Value())
	require.Equal(t, int32(1), ss.probed.Load())
	_, err = other.Browse(ctx, &ua.BrowseRequest{NodesToBrowse: []*ua.BrowseDescription{{
		NodeID: ss.obj.ID(), BrowseDirection: ua.BrowseDirectionForward, ResultMask: uint32(ua.BrowseResultMaskAll),
	}}})
	require.NoError(t, err)
	res, err := other.Call(ctx, &ua.CallMethodRequest{ObjectID: ss.obj.ID(), MethodID: ua.NewStringNodeID(ss.block.Namespace(), "missing")})
	require.NoError(t, err)
	require.NotEqual(t, ua.StatusOK, res.StatusCode)

	select {
	case err := <-queued:
		t.Fatalf("a request was handled before the one of its session that came first: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	require.Equal(t, int32(1), ss.probed.Load(), "the queued Read ran early")

	ss.unblock()
	require.Equal(t, ua.StatusOK, <-called)
	require.NoError(t, <-queued)
	require.Equal(t, int32(2), ss.probed.Load())
	require.Eventually(t, func() bool { return ss.srv.order.pending() == 0 }, 10*time.Second, time.Millisecond,
		"the order of a session is forgotten when its requests are done")
}

// TestSessionMultipleSerial: WithParallelSessions(false) restores the
// behaviour of v1.42: a slow request holds up every Session.
func TestSessionMultipleSerial(t *testing.T) {
	t.Parallel()
	ss := newSessionsServer(t, WithParallelSessions(false))
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	slow, other := ss.connect(t, ctx), ss.connect(t, ctx)

	called := ss.callBlock(t, ctx, slow)
	held := ss.read(ctx, other)
	select {
	case err := <-held:
		t.Fatalf("the other session was served during the slow request: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	ss.unblock()
	require.Equal(t, ua.StatusOK, <-called)
	require.NoError(t, <-held)
}

// TestSessionMultipleClose: Close cancels the context of the request a
// handler is working on; a handler may close the server itself.
func TestSessionMultipleClose(t *testing.T) {
	t.Parallel()
	ss := newSessionsServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c := ss.connect(t, ctx)
	ss.callBlock(t, ctx, c)
	require.NoError(t, ss.srv.Close())
	require.Eventually(t, func() bool { return ss.srv.order.pending() == 0 }, 10*time.Second, time.Millisecond,
		"the handler ends with the server")

	own := newSessionsServer(t)
	closed := make(chan error, 1)
	own.srv.RegisterMethod(own.obj.ID(), own.block, func(context.Context, *ua.NodeID, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		closed <- own.srv.Close()
		return nil, ua.StatusOK
	})
	c = own.connect(t, ctx)
	go func() { _, _ = c.Call(ctx, &ua.CallMethodRequest{ObjectID: own.obj.ID(), MethodID: own.block}) }()
	require.NoError(t, <-closed)
}

// TestSessionMultipleSerialMethod: while a Method of RegisterSerialMethod
// runs, the requests of other sessions are handled, and another call of the
// Method is refused at once with Bad_TooManyOperations; once the handler
// returned, the Method is called again.
func TestSessionMultipleSerialMethod(t *testing.T) {
	t.Parallel()
	ss := newSessionsServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var calls atomic.Int32
	ss.srv.RegisterSerialMethod(ss.obj.ID(), ss.block, func(context.Context, *ua.NodeID, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		if calls.Add(1) == 1 {
			close(ss.entered)
			<-ss.release
		}
		return nil, ua.StatusOK
	})
	slow, other := ss.connect(t, ctx), ss.connect(t, ctx)
	called := ss.callBlock(t, ctx, slow)
	require.NoError(t, <-ss.read(ctx, other), "the other session is served during the serial Method")
	res, err := other.Call(ctx, &ua.CallMethodRequest{ObjectID: ss.obj.ID(), MethodID: ss.block})
	require.NoError(t, err)
	require.Equal(t, ua.StatusBadTooManyOperations, res.StatusCode)
	ss.unblock()
	require.Equal(t, ua.StatusOK, <-called)
	res, err = other.Call(ctx, &ua.CallMethodRequest{ObjectID: ss.obj.ID(), MethodID: ss.block})
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, res.StatusCode)
	require.EqualValues(t, 2, calls.Load())
}

func TestRequestOrder(t *testing.T) {
	var o requestOrder
	p1, d1 := o.next("a")
	require.Nil(t, p1)
	p2, d2 := o.next("a")
	require.Equal(t, d1, p2)
	p3, d3 := o.next("b")
	require.Nil(t, p3)
	require.Equal(t, 2, o.pending())

	// The first request of a is done; the second is the latest.
	o.finish("a", d1)
	<-d1
	require.Equal(t, 2, o.pending())
	o.finish("a", d2)
	o.finish("b", d3)
	require.Zero(t, o.pending())
}

func TestSessionOrderKey(t *testing.T) {
	tok := ua.NewNumericNodeID(1, 42)
	for _, tc := range []struct {
		in   inbound
		want string
	}{
		{inbound{}, ""},
		{inbound{req: &ua.ReadRequest{}}, ""},
		{inbound{req: &ua.ReadRequest{RequestHeader: &ua.RequestHeader{}}}, ""},
		{inbound{req: &ua.ReadRequest{RequestHeader: &ua.RequestHeader{AuthenticationToken: ua.NewNumericNodeID(0, 0)}}}, ""},
		{inbound{req: &ua.ReadRequest{RequestHeader: &ua.RequestHeader{AuthenticationToken: tok}}}, tok.String()},
	} {
		require.Equal(t, tc.want, sessionOrderKey(tc.in))
	}
}

// TestDispatchPanic: a panic around the handler of a request is recovered, and the order of its
// session goes on.
func TestDispatchPanic(t *testing.T) {
	s := newTestServer()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tok := ua.NewNumericNodeID(1, 42)
	w := &channelWriter{waiting: func(uint32) bool { panic("around the handler") }}
	for range 2 {
		s.dispatch(ctx, inbound{w: w, req: &ua.ReadRequest{RequestHeader: &ua.RequestHeader{AuthenticationToken: tok}}})
	}
	require.Eventually(t, func() bool { return s.order.pending() == 0 }, 10*time.Second, time.Millisecond)
}

// TestOutside: the lock of a request is released once, also when the
// context is used in application code or after a panic of it, and no lock is
// needed.
func TestOutside(t *testing.T) {
	s := newTestServer()
	called := 0
	count := func(context.Context) { called++ }
	outside(context.Background(), count)

	ctx, unlock := s.lockService(context.Background())
	outside(ctx, func(ctx context.Context) {
		require.True(t, s.serviceMu.TryLock())
		outside(ctx, count)
		s.serviceMu.Unlock()
	})
	require.False(t, s.serviceMu.TryLock())
	require.Panics(t, func() { outside(ctx, func(context.Context) { panic("application") }) })
	require.False(t, s.serviceMu.TryLock())
	unlock()
	require.True(t, s.serviceMu.TryLock())
	s.serviceMu.Unlock()
	require.Equal(t, 2, called)
}
