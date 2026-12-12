// SPDX-License-Identifier: MIT

package uasc

import (
	"context"
	stderrors "errors"
	"io"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/internal/callback"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/internal/reqhandle"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uacp"
	"github.com/stretchr/testify/require"
)

// wsReq is a request a held peer received, with the means to answer it.
type wsReq struct {
	req  ua.Request
	conn uacp.MessageConn
}

// reply writes resp to the connection of the request.
func (r wsReq) reply(t *testing.T, resp any) {
	t.Helper()
	b, err := EncodeServiceMessageJSON(resp, testNamespaces)
	require.NoError(t, err)
	require.NoError(t, r.conn.WriteMessage(b))
}

// raw writes b to the connection of the request.
func (r wsReq) raw(t *testing.T, b []byte) {
	t.Helper()
	require.NoError(t, r.conn.WriteMessage(b))
}

// newHeldPeer returns a peer that reads every request of a connection as it
// comes, the way a server that serves them concurrently does, and hands them
// to the test, which answers them in any order.
func newHeldPeer(t *testing.T) (*wssJSONPeer, chan wsReq) {
	t.Helper()
	reqs := make(chan wsReq, 2*maxWebSocketRequests)
	peer := newWSSJSONPeer(t, func(c uacp.MessageConn) {
		for {
			b, err := c.ReadMessage(1 << 20)
			if err != nil {
				return
			}
			v, err := DecodeServiceMessageJSON(b, testNamespaces)
			if err != nil {
				return
			}
			reqs <- wsReq{req: v.(ua.Request), conn: c}
		}
	})
	return peer, reqs
}

// send sends req on sc in the background; the channel receives its response
// or error.
func send(sc *SecureChannel, ctx context.Context, req ua.Request, timeout time.Duration) chan any {
	out := make(chan any, 1)
	go func() {
		var got ua.Response
		err := sc.SendRequestWithTimeout(ctx, req, nil, timeout, func(r ua.Response) error {
			got = r
			return nil
		})
		if err != nil {
			out <- err
			return
		}
		out <- got
	}()
	return out
}

// readAnswer is a ReadResponse to req whose value is v.
func readAnswer(req ua.Request, v int32) *ua.ReadResponse {
	return &ua.ReadResponse{
		ResponseHeader: okHeader(req, ua.StatusOK),
		Results:        []*ua.DataValue{{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(v)}},
	}
}

// valueOf returns the value of the ReadResponse r, or fails.
func valueOf(t *testing.T, r any) int32 {
	t.Helper()
	resp, ok := r.(*ua.ReadResponse)
	require.True(t, ok, "%v", r)
	return resp.Results[0].Value.Value().(int32)
}

func TestWebSocketJSONPublishDoesNotHoldUpOthers(t *testing.T) {
	peer, reqs := newHeldPeer(t)
	sc, errCh := peer.channel(t)
	ctx := context.Background()

	publish := send(sc, ctx, &ua.PublishRequest{}, time.Minute)
	held := <-reqs
	require.IsType(t, &ua.PublishRequest{}, held.req)

	// While the Publish waits, the other services of a session complete on
	// the same WebSocket.
	for _, tc := range []struct {
		req  ua.Request
		resp func(ua.Request) any
	}{
		{&ua.ReadRequest{}, func(r ua.Request) any { return readAnswer(r, 1) }},
		{&ua.WriteRequest{}, func(r ua.Request) any { return &ua.WriteResponse{ResponseHeader: okHeader(r, ua.StatusOK)} }},
		{&ua.CreateMonitoredItemsRequest{}, func(r ua.Request) any {
			return &ua.CreateMonitoredItemsResponse{ResponseHeader: okHeader(r, ua.StatusOK)}
		}},
		{&ua.ModifySubscriptionRequest{}, func(r ua.Request) any {
			return &ua.ModifySubscriptionResponse{ResponseHeader: okHeader(r, ua.StatusOK)}
		}},
		{&ua.DeleteMonitoredItemsRequest{}, func(r ua.Request) any {
			return &ua.DeleteMonitoredItemsResponse{ResponseHeader: okHeader(r, ua.StatusOK)}
		}},
	} {
		out := send(sc, ctx, tc.req, time.Minute)
		r := <-reqs
		require.IsType(t, tc.req, r.req)
		r.reply(t, tc.resp(r.req))
		require.NotImplements(t, (*error)(nil), <-out)
	}
	held.reply(t, &ua.PublishResponse{ResponseHeader: okHeader(held.req, ua.StatusOK)})
	require.IsType(t, &ua.PublishResponse{}, <-publish)
	require.Equal(t, int32(1), peer.conns.Load(), "one WebSocket")
	require.Empty(t, errCh)
}

func TestWebSocketJSONResponsesOutOfOrder(t *testing.T) {
	peer, reqs := newHeldPeer(t)
	sc, _ := peer.channel(t)
	ctx := context.Background()

	const n = 10
	outs := make(map[uint32]chan any, n)
	var held []wsReq
	for range n {
		out := send(sc, ctx, &ua.ReadRequest{}, time.Minute)
		r := <-reqs
		outs[r.req.Header().RequestHandle] = out
		held = append(held, r)
	}
	// Answered last to first, each request gets its own response: the value
	// is the handle it was sent with.
	for i := n - 1; i >= 0; i-- {
		h := held[i].req.Header().RequestHandle
		held[i].reply(t, readAnswer(held[i].req, int32(h)))
	}
	for h, out := range outs {
		require.Equal(t, int32(h), valueOf(t, <-out))
	}
	require.Equal(t, int32(1), peer.conns.Load())
}

func TestWebSocketJSONGivenUpKeepsItsHandle(t *testing.T) {
	peer, reqs := newHeldPeer(t)
	sc, errCh := peer.channel(t)
	m := sc.direct.ws
	waiting := make(chan struct{})
	var once atomic.Bool
	m.waitHandle = func() {
		if once.CompareAndSwap(false, true) {
			close(waiting)
		}
	}

	// An application handle, which two requests share.
	handle := reqhandle.New()
	ctx, cancel := context.WithCancel(context.Background())
	first := send(sc, reqhandle.With(ctx, handle), &ua.ReadRequest{}, time.Minute)
	r1 := <-reqs
	cancel()
	require.ErrorIs(t, (<-first).(error), context.Canceled)

	// The second request with the handle waits for the response to the
	// first, so that it cannot be taken for its own.
	second := send(sc, reqhandle.With(context.Background(), handle), &ua.ReadRequest{}, time.Minute)
	<-waiting

	// Others are not held up meanwhile.
	other := send(sc, context.Background(), &ua.ReadRequest{}, time.Minute)
	r := <-reqs
	r.reply(t, readAnswer(r.req, 7))
	require.Equal(t, int32(7), valueOf(t, <-other))

	r1.reply(t, readAnswer(r1.req, 1)) // late: dropped
	r2 := <-reqs
	require.Equal(t, handle, r2.req.Header().RequestHandle)
	r2.reply(t, readAnswer(r2.req, 2))
	require.Equal(t, int32(2), valueOf(t, <-second))
	require.Equal(t, int32(1), peer.conns.Load())
	require.Empty(t, errCh)

	m.mu.Lock()
	defer m.mu.Unlock()
	require.Zero(t, m.abandoned)
	require.Empty(t, m.calls)
}

func TestWebSocketJSONTimeout(t *testing.T) {
	peer, reqs := newHeldPeer(t)
	sc, errCh := peer.channel(t)

	timedOut := send(sc, context.Background(), &ua.ReadRequest{}, time.Millisecond)
	require.ErrorIs(t, (<-timedOut).(error), ua.StatusBadTimeout)

	// Whether or not the request timed out before it was written, a late
	// response to it does not answer the next one, which is written last.
	// Each request is answered with its handle.
	next := send(sc, context.Background(), &ua.ReadRequest{}, time.Minute)
	var last uint32
	for {
		select {
		case r := <-reqs:
			last = r.req.Header().RequestHandle
			r.reply(t, readAnswer(r.req, int32(last)))
			continue
		case got := <-next:
			require.Equal(t, int32(last), valueOf(t, got))
		}
		break
	}
	require.Empty(t, errCh)
}

func TestWebSocketJSONLost(t *testing.T) {
	peer, reqs := newHeldPeer(t)
	sc, errCh := peer.channel(t)
	ctx := context.Background()

	const n = 3
	outs := make([]chan any, n)
	var r wsReq
	for i := range outs {
		outs[i] = send(sc, ctx, &ua.ReadRequest{}, time.Minute)
		r = <-reqs
	}
	require.NoError(t, r.conn.Close())
	for _, out := range outs {
		require.ErrorIs(t, (<-out).(error), io.EOF, "not sent again")
	}
	require.ErrorIs(t, <-errCh, io.EOF)

	// The channel takes no other request: the session would be on another
	// WebSocket without an ActivateSession.
	require.ErrorIs(t, sc.SendRequest(ctx, &ua.ReadRequest{}, nil, func(ua.Response) error { return nil }), io.EOF)
	require.Equal(t, int32(1), peer.conns.Load())
}

func TestWebSocketJSONRequestSlots(t *testing.T) {
	peer, reqs := newHeldPeer(t)
	sc, errCh := peer.channel(t)
	m := sc.direct.ws
	waiting := make(chan struct{}, 1)
	m.waitSlot = func() { waiting <- struct{}{} }
	ctx := context.Background()

	outs := make([]chan any, maxWebSocketRequests)
	held := make([]wsReq, maxWebSocketRequests)
	for i := range outs {
		outs[i] = send(sc, ctx, &ua.ReadRequest{}, time.Minute)
		held[i] = <-reqs
	}
	extra := send(sc, ctx, &ua.ReadRequest{}, time.Minute)
	<-waiting
	held[0].reply(t, readAnswer(held[0].req, 0))
	require.Equal(t, int32(0), valueOf(t, <-outs[0]))
	r := <-reqs // the extra one, sent once a slot was free
	r.reply(t, readAnswer(r.req, 9))
	require.Equal(t, int32(9), valueOf(t, <-extra))
	for i := 1; i < len(held); i++ {
		held[i].reply(t, readAnswer(held[i].req, int32(i)))
		require.Equal(t, int32(i), valueOf(t, <-outs[i]))
	}
	require.Empty(t, errCh)
}

func TestWebSocketJSONAllSlotsGivenUp(t *testing.T) {
	peer, reqs := newHeldPeer(t)
	sc, errCh := peer.channel(t)

	ctx, cancel := context.WithCancel(context.Background())
	outs := make([]chan any, maxWebSocketRequests)
	for i := range outs {
		outs[i] = send(sc, ctx, &ua.ReadRequest{}, time.Minute)
		<-reqs
	}
	cancel()
	for _, out := range outs {
		require.ErrorIs(t, (<-out).(error), context.Canceled)
	}
	// No response will free a slot: the WebSocket ends instead of holding
	// the next request for ever.
	err := sc.SendRequest(context.Background(), &ua.ReadRequest{}, nil, func(ua.Response) error { return nil })
	require.ErrorIs(t, err, io.EOF)
	require.ErrorIs(t, <-errCh, io.EOF)
	require.Equal(t, int32(1), peer.conns.Load())
}

// warnings is a slog handler that hands the warning messages to a channel.
type warnings chan string

func (w warnings) Enabled(_ context.Context, l slog.Level) bool { return l >= slog.LevelWarn }
func (w warnings) Handle(_ context.Context, r slog.Record) error {
	w <- r.Message
	return nil
}
func (w warnings) WithAttrs([]slog.Attr) slog.Handler { return w }
func (w warnings) WithGroup(string) slog.Handler      { return w }

func TestWebSocketJSONUnattributableResponses(t *testing.T) {
	ctx := context.Background()

	t.Run("unknown handle dropped", func(t *testing.T) {
		peer, reqs := newHeldPeer(t)
		sc, errCh := peer.channel(t)
		warned := make(warnings, 4)
		sc.direct.ws.logger = callback.NewLogger(slog.New(callback.SyncHandler{Handler: warned}))
		out := send(sc, ctx, &ua.ReadRequest{}, time.Minute)
		r := <-reqs
		other := readAnswer(r.req, 1)
		other.ResponseHeader.RequestHandle += 1000
		r.reply(t, other)
		require.Contains(t, <-warned, "no waiting request")
		r.reply(t, readAnswer(r.req, 2))
		require.Equal(t, int32(2), valueOf(t, <-out))
		require.Empty(t, errCh)
	})

	t.Run("nothing waits", func(t *testing.T) {
		peer, reqs := newHeldPeer(t)
		sc, errCh := peer.channel(t)
		warned := make(warnings, 4)
		sc.direct.ws.logger = callback.NewLogger(slog.New(callback.SyncHandler{Handler: warned}))
		out := send(sc, ctx, &ua.ReadRequest{}, time.Minute)
		r := <-reqs
		r.reply(t, readAnswer(r.req, 1))
		require.Equal(t, int32(1), valueOf(t, <-out))
		r.raw(t, []byte(`{}`))
		require.Contains(t, <-warned, "no waiting request")
		require.Empty(t, errCh)
	})

	t.Run("handle 0 to the only request", func(t *testing.T) {
		peer, reqs := newHeldPeer(t)
		sc, errCh := peer.channel(t)
		out := send(sc, ctx, &ua.ReadRequest{}, time.Minute)
		r := <-reqs
		r.reply(t, &ua.ServiceFault{ResponseHeader: &ua.ResponseHeader{ServiceResult: ua.StatusBadDecodingError}})
		require.ErrorIs(t, (<-out).(error), ua.StatusBadDecodingError)
		require.Empty(t, errCh)
	})

	t.Run("handle 0 while two wait", func(t *testing.T) {
		peer, reqs := newHeldPeer(t)
		sc, errCh := peer.channel(t)
		a := send(sc, ctx, &ua.ReadRequest{}, time.Minute)
		<-reqs
		b := send(sc, ctx, &ua.ReadRequest{}, time.Minute)
		r := <-reqs
		r.reply(t, &ua.ServiceFault{ResponseHeader: &ua.ResponseHeader{ServiceResult: ua.StatusBadDecodingError}})
		for _, out := range []chan any{a, b} {
			err := (<-out).(error)
			require.ErrorIs(t, err, io.EOF)
			require.ErrorContains(t, err, "without a RequestHandle")
		}
		require.ErrorIs(t, <-errCh, io.EOF)
	})
}

func TestWebSocketJSONClose(t *testing.T) {
	peer, reqs := newHeldPeer(t)
	sc, errCh := peer.channel(t)
	out := send(sc, context.Background(), &ua.ReadRequest{}, time.Minute)
	<-reqs
	require.NoError(t, sc.Close())
	require.ErrorIs(t, (<-out).(error), errors.ErrSecureChannelClosed)
	require.ErrorIs(t, sc.SendRequest(context.Background(), &ua.ReadRequest{}, nil, nil), errors.ErrSecureChannelClosed)
	require.Empty(t, errCh)
}

func TestWebSocketJSONOpening(t *testing.T) {
	t.Run("shared", func(t *testing.T) {
		peer, reqs := newHeldPeer(t)
		sc, _ := peer.channel(t)
		m := sc.direct.ws
		dial := m.dial
		release := make(chan struct{})
		var dials atomic.Int32
		m.dial = func(ctx context.Context) (uacp.MessageConn, error) {
			dials.Add(1)
			<-release
			return dial(ctx)
		}
		const n = 5
		outs := make([]chan any, n)
		for i := range outs {
			outs[i] = send(sc, context.Background(), &ua.ReadRequest{}, time.Minute)
		}
		close(release)
		for range n {
			r := <-reqs
			r.reply(t, readAnswer(r.req, 1))
		}
		for _, out := range outs {
			require.Equal(t, int32(1), valueOf(t, <-out))
		}
		require.Equal(t, int32(1), dials.Load())
		require.Equal(t, int32(1), peer.conns.Load())
	})

	t.Run("given up", func(t *testing.T) {
		peer, reqs := newHeldPeer(t)
		sc, errCh := peer.channel(t)
		m := sc.direct.ws
		dial := m.dial
		var dials atomic.Int32
		dialing := make(chan struct{})
		m.dial = func(ctx context.Context) (uacp.MessageConn, error) {
			if dials.Add(1) == 1 {
				close(dialing)
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return dial(ctx)
		}
		waiting := make(chan struct{})
		var once atomic.Bool
		m.waitOpen = func() {
			if once.CompareAndSwap(false, true) {
				close(waiting)
			}
		}
		ctx, cancel := context.WithCancel(context.Background())
		first := send(sc, ctx, &ua.ReadRequest{}, time.Minute)
		<-dialing
		second := send(sc, context.Background(), &ua.ReadRequest{}, time.Minute)
		<-waiting // the second waits for the opening of the first
		cancel()
		require.ErrorIs(t, (<-first).(error), context.Canceled)
		// The second request opens the WebSocket itself; the opening given
		// up is not a lost connection.
		r := <-reqs
		r.reply(t, readAnswer(r.req, 2))
		require.Equal(t, int32(2), valueOf(t, <-second))
		require.Equal(t, int32(2), dials.Load())
		require.Empty(t, errCh)
	})

	t.Run("failed", func(t *testing.T) {
		peer, _ := newHeldPeer(t)
		sc, errCh := peer.channel(t)
		m := sc.direct.ws
		release := make(chan struct{})
		m.dial = func(context.Context) (uacp.MessageConn, error) {
			<-release
			return nil, stderrors.New("refused")
		}
		a := send(sc, context.Background(), &ua.ReadRequest{}, time.Minute)
		b := send(sc, context.Background(), &ua.ReadRequest{}, time.Minute)
		close(release)
		for _, out := range []chan any{a, b} {
			require.ErrorIs(t, (<-out).(error), io.EOF)
		}
		require.ErrorIs(t, <-errCh, io.EOF)
	})
}

// failingWrites is a MessageConn whose writes fail.
type failingWrites struct{ uacp.MessageConn }

func (failingWrites) WriteMessage([]byte) error { return stderrors.New("broken pipe") }

func TestWebSocketJSONWriteFails(t *testing.T) {
	accepted := make(chan struct{})
	peer := newWSSJSONPeer(t, func(c uacp.MessageConn) {
		close(accepted)
		_, _ = c.ReadMessage(1 << 20)
	})
	sc, errCh := peer.channel(t)
	m := sc.direct.ws
	dial := m.dial
	m.dial = func(ctx context.Context) (uacp.MessageConn, error) {
		c, err := dial(ctx)
		if err != nil {
			return nil, err
		}
		return failingWrites{c}, nil
	}
	err := sc.SendRequest(context.Background(), &ua.ReadRequest{}, nil, func(ua.Response) error { return nil })
	require.ErrorIs(t, err, io.EOF)
	require.ErrorContains(t, err, "broken pipe")
	require.ErrorIs(t, <-errCh, io.EOF)
	<-accepted // the peer's handler runs before its cleanup
}

func TestWebSocketJSONClosedWhileOpening(t *testing.T) {
	pki, err := testpki.TLS()
	require.NoError(t, err)
	errCh := make(chan error, 1)
	sc, err := NewWebSocketJSONChannel("opc.wss://localhost:1/ua", &uacp.Dialer{TLSConfig: pki.ClientConfig()}, noneConfig(), errCh)
	require.NoError(t, err)
	m := sc.direct.ws
	opened := &fakeOpened{closed: make(chan struct{})}
	m.dial = func(context.Context) (uacp.MessageConn, error) {
		m.close()
		return opened, nil
	}
	err = sc.SendRequest(context.Background(), &ua.ReadRequest{}, nil, func(ua.Response) error { return nil })
	require.ErrorIs(t, err, errors.ErrSecureChannelClosed)
	<-opened.closed
	require.NoError(t, sc.Close())
}

// fakeOpened is a MessageConn that only records that it was closed.
type fakeOpened struct {
	uacp.MessageConn
	closed chan struct{}
}

func (c *fakeOpened) Close() error { close(c.closed); return nil }

func TestResponseHandle(t *testing.T) {
	for _, tc := range []struct {
		in     string
		handle uint32
		named  bool
	}{
		{`{"UaTypeId":"i=634","ResponseHeader":{"RequestHandle":7}}`, 7, true},
		{` { "UaTypeId" : "i=634" , "ResponseHeader" : { "RequestHandle" : 7 } } `, 7, true},
		{`{"UaTypeId":"i=634","UaEncoding":0,"ResponseHeader":{"RequestHandle":7}}`, 7, true},
		{`{"UaTypeId":"i=634","ResponseHeader":{"Timestamp":"2026-12-09T00:00:00Z"}}`, 0, true},
		{`{"UaTypeId":"i=634","ResponseHeader":{"RequestHandle":null}}`, 0, true},
		{`{"UaTypeId":"i=634","ResponseHeader":null}`, 0, true},
		{`{"UaTypeId":"i=634"}`, 0, true},
		{`{"UaTypeId":"i=634","ResponseHeader":{"RequestHandle":4294967295}}`, 4294967295, true},
		{`{"TypeId":{"Id":634},"Body":{"ResponseHeader":{"RequestHandle":9}}}`, 9, true},
		{`{"TypeId":{"Id":634},"Encoding":0,"Body":{"ResponseHeader":{"RequestHandle":9}}}`, 9, true},
		{`{"TypeId":{"Id":634},"ResponseHeader":{"RequestHandle":9}}`, 0, false},
		{`{"UaTypeId":"i=634","Body":{"ResponseHeader":{"RequestHandle":9}}}`, 0, true},

		{`{"UaTypeId":"i=634","UaEncoding":1,"UaBody":"AA=="}`, 0, false},
		{`{"TypeId":{"Id":634},"Encoding":1,"Body":"AA=="}`, 0, false},
		{`{"TypeId":{"Id":634},"Body":"AA=="}`, 0, false},
		{`{"TypeId":{"Id":634}}`, 0, false},
		{`{"ResponseHeader":{"RequestHandle":7}}`, 0, false},
		{`{"UaTypeId":"i=634","ResponseHeader":{"RequestHandle":4294967296}}`, 0, false},
		{`{"UaTypeId":"i=634","ResponseHeader":{"RequestHandle":-1}}`, 0, false},
		{`{"UaTypeId":"i=634","ResponseHeader":{"RequestHandle":7.0}}`, 0, false},
		{`{"UaTypeId":"i=634","ResponseHeader":{"RequestHandle":"7"}}`, 0, false},
		{`{"UaTypeId":"i=634","ResponseHeader":[]}`, 0, false},
		{`null`, 0, false},
		{`[]`, 0, false},
		{`{`, 0, false},
		{``, 0, false},
	} {
		t.Run(tc.in, func(t *testing.T) {
			h, named := responseHandle([]byte(tc.in))
			require.Equal(t, tc.named, named)
			require.Equal(t, tc.handle, h)
		})
	}

	// The messages of the encoder.
	for _, h := range []uint32{0, 1, 1 << 31, 1<<32 - 1} {
		b, err := EncodeServiceMessageJSON(&ua.ReadResponse{ResponseHeader: &ua.ResponseHeader{RequestHandle: h}}, nil)
		require.NoError(t, err)
		got, named := responseHandle(b)
		require.True(t, named, "%s", b)
		require.Equal(t, h, got, "%s", b)
	}
}

// FuzzResponseHandle feeds arbitrary bytes to the lookup of the
// RequestHandle of a wss-uajson response. It must never panic, and a handle
// it finds must be the one the decoder reads.
func FuzzResponseHandle(f *testing.F) {
	for _, h := range []uint32{0, 7, 1<<32 - 1} {
		b, err := EncodeServiceMessageJSON(&ua.ReadResponse{ResponseHeader: &ua.ResponseHeader{RequestHandle: h}}, testNamespaces)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Add([]byte(`{"TypeId":{"Id":634},"Body":{"ResponseHeader":{"RequestHandle":9}}}`))
	f.Add([]byte(`{"UaTypeId":"i=634","UaEncoding":1,"UaBody":"AA=="}`))
	f.Add([]byte(`{"UaTypeId":"i=397","ResponseHeader":{"RequestHandle":5,"ServiceResult":2147614720}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		h, named := responseHandle(data)
		if !named {
			return
		}
		v, err := DecodeServiceMessageJSON(data, testNamespaces)
		if err != nil {
			return
		}
		r, ok := v.(ua.Response)
		if !ok {
			return
		}
		if got := r.Header().RequestHandle; got != h {
			t.Fatalf("handle %d found, %d decoded\n%s", h, got, data)
		}
	})
}

func TestWebSocketJSONMuxInternals(t *testing.T) {
	noDial := func(context.Context) (uacp.MessageConn, error) { return nil, stderrors.New("no dial") }

	t.Run("no logger", func(t *testing.T) {
		require.Nil(t, newWSMux(noDial, nil).logger, "discards")
	})

	t.Run("given up before it was written", func(t *testing.T) {
		m := newWSMux(noDial, nil) // no writer: nothing is written
		c, err := m.register(context.Background(), 1, nil, time.Time{})
		require.NoError(t, err)
		m.abandon(c)
		require.Empty(t, m.calls, "slot and handle free at once")
		require.Zero(t, m.abandoned)
		c, ok := func() (*wsCall, bool) { m.fail(errors.ErrSecureChannelClosed); return m.next() }()
		require.False(t, ok, "the writer skips it")
		require.Nil(t, c)
	})

	t.Run("response after the end", func(t *testing.T) {
		m := newWSMux(noDial, nil)
		c, err := m.register(context.Background(), 1, nil, time.Time{})
		require.NoError(t, err)
		m.mu.Lock()
		c.written = true
		m.mu.Unlock()
		m.fail(errors.ErrSecureChannelClosed)
		m.dispatch([]byte(`{"UaTypeId":"i=634","ResponseHeader":{"RequestHandle":1}}`))
		require.Empty(t, c.resp)
	})

	t.Run("response that came with the end", func(t *testing.T) {
		m := newWSMux(noDial, nil)
		m.fail(errors.ErrSecureChannelClosed)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		// Whichever the wait sees first, the response is returned.
		for range 64 {
			c := &wsCall{resp: make(chan []byte, 1)}
			c.resp <- []byte("r")
			b, err := m.wait(ctx, c)
			require.NoError(t, err)
			require.Equal(t, []byte("r"), b)
		}
	})

	t.Run("waiting for its handle given up", func(t *testing.T) {
		m := newWSMux(noDial, nil)
		_, err := m.register(context.Background(), 1, nil, time.Time{})
		require.NoError(t, err)
		ctx, cancel := context.WithCancel(context.Background())
		m.waitHandle = cancel
		_, err = m.register(ctx, 1, nil, time.Time{})
		require.ErrorIs(t, err, context.Canceled)
	})
}

func TestWebSocketJSONWaitForOpening(t *testing.T) {
	// A request that waits for the opening of another gives up.
	release, dialing := make(chan struct{}), make(chan struct{})
	m := newWSMux(func(context.Context) (uacp.MessageConn, error) {
		close(dialing) // m.dialing is set
		<-release
		return nil, stderrors.New("refused")
	}, nil)
	first := make(chan error, 1)
	go func() { first <- m.open(context.Background()) }()
	<-dialing
	ctx, cancel := context.WithCancel(context.Background())
	m.waitOpen = cancel
	require.ErrorIs(t, m.open(ctx), context.Canceled)
	close(release)
	var lost *lostError
	require.ErrorAs(t, <-first, &lost)
}

func TestWebSocketJSONWriteDeadlines(t *testing.T) {
	peer, reqs := newHeldPeer(t)
	sc, errCh := peer.channel(t)
	// Neither a timeout nor a deadline: the default write timeout.
	out := send(sc, context.Background(), &ua.ReadRequest{}, 0)
	r := <-reqs
	r.reply(t, readAnswer(r.req, 1))
	require.Equal(t, int32(1), valueOf(t, <-out))
	// A deadline and no timeout: the deadline.
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	out = send(sc, ctx, &ua.ReadRequest{}, 0)
	r = <-reqs
	r.reply(t, readAnswer(r.req, 2))
	require.Equal(t, int32(2), valueOf(t, <-out))
	require.Empty(t, errCh)
}
