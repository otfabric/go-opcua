// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// taken acquires a slot and returns the request id, 0 if there is none.
func taken(ctx context.Context, c *virtualChannel, client requestClient) uint32 {
	id, err := c.acquire(ctx, client, 0, 0, "")
	if err != nil {
		return 0
	}
	return id
}

// TestVirtualChannelClients: the requests one client of a virtual channel has in
// flight are bounded, and do not keep another client waiting.
func TestVirtualChannelClients(t *testing.T) {
	c := newVirtualChannel(nil, nil, 0, 2)
	require.Equal(t, 2*virtualChannelClients, cap(c.sessions.slots))
	require.Equal(t, 2*virtualChannelOthers, cap(c.others.slots))
	require.Equal(t, 2*(virtualChannelClients+virtualChannelOthers), cap(c.w.slots))
	require.Equal(t, defaultMaxPendingResponses, newVirtualChannel(nil, nil, 0, 0).perClient)
	ctx := context.Background()
	a, b := requestClient{name: "a"}, requestClient{name: "b"}

	first, second := taken(ctx, c, a), taken(ctx, c, a)
	require.NotZero(t, first)
	require.NotZero(t, second)
	ended, cancel := context.WithCancel(ctx)
	cancel()
	_, err := c.acquire(ended, a, 0, 0, "")
	require.ErrorIs(t, err, errRequestEnded, "two are in flight")
	other := taken(ctx, c, b)
	require.NotZero(t, other, "another client")

	got := make(chan uint32, 2)
	for n := range 2 {
		go func() { got <- taken(ctx, c, a) }()
		require.Eventually(t, func() bool {
			c.mu.Lock()
			defer c.mu.Unlock()
			return c.shares[a].users == 3+n
		}, 5*time.Second, time.Millisecond)
	}
	require.Empty(t, got, "two are in flight")
	_, err = c.acquire(ctx, a, 0, 0, "")
	require.ErrorIs(t, err, errTooManyRequests, "two are in flight, and two wait")
	// The answer to a request whose client has gone frees its slot too, as
	// a parked Publish request does.
	c.deliver(first, &ua.ReadResponse{})
	third := <-got
	require.NotZero(t, third)
	c.w.park(second)
	fourth := <-got
	require.NotZero(t, fourth)

	for _, id := range []uint32{other, third, fourth, fourth, 99} {
		c.releaseShare(id)
	}
	require.Empty(t, c.shares)
	require.Empty(t, c.held)
	require.Empty(t, c.others.slots)
	require.Zero(t, c.others.users)
}

// TestVirtualChannelClients_channelFull: a request that gets no slot of the
// channel keeps none of its client.
func TestVirtualChannelClients_channelFull(t *testing.T) {
	a := requestClient{name: "a"}
	for name, fill := range map[string]func(c *virtualChannel) chan struct{}{
		"clients of the kind": func(c *virtualChannel) chan struct{} { return c.others.slots },
		"writer":              func(c *virtualChannel) chan struct{} { return c.w.slots },
	} {
		t.Run(name, func(t *testing.T) {
			c := newVirtualChannel(nil, nil, 0, 1)
			slots := fill(c)
			for len(slots) < cap(slots) {
				slots <- struct{}{}
			}
			ctx, cancel := context.WithCancel(context.Background())
			got := make(chan error, 1)
			go func() {
				_, err := c.acquire(ctx, a, 0, 0, "")
				got <- err
			}()
			require.Eventually(t, func() bool {
				c.mu.Lock()
				defer c.mu.Unlock()
				return c.shares[a] != nil && len(c.shares[a].slots) == 1
			}, 5*time.Second, time.Millisecond)
			cancel()
			require.ErrorIs(t, <-got, errRequestEnded)
			require.Empty(t, c.shares)
			require.Empty(t, c.held)
			require.Zero(t, c.others.users)
		})
	}
}

// TestVirtualChannelClients_kinds: sessions that have all the requests in flight
// that they may have keep no other client waiting, and the other way round; what
// waits is bounded for all of a kind together.
func TestVirtualChannelClients_kinds(t *testing.T) {
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	for _, session := range []bool{true, false} {
		c := newVirtualChannel(nil, nil, 0, 1)
		n := virtualChannelOthers
		if session {
			n = virtualChannelClients
		}
		for i := range n {
			require.NotZero(t, taken(context.Background(), c, requestClient{session: session, name: strconv.Itoa(i)}))
		}
		_, err := c.acquire(ended, requestClient{session: session, name: "one more"}, 0, 0, "")
		require.ErrorIs(t, err, errRequestEnded)
		require.NotZero(t, taken(context.Background(), c, requestClient{session: !session, name: "0"}))

		ctx, stop := context.WithCancel(context.Background())
		waited := make(chan error, n)
		for i := range n {
			go func() {
				_, err := c.acquire(ctx, requestClient{session: session, name: "more " + strconv.Itoa(i)}, 0, 0, "")
				waited <- err
			}()
		}
		pool := &c.others
		if session {
			pool = &c.sessions
		}
		require.Eventually(t, func() bool {
			c.mu.Lock()
			defer c.mu.Unlock()
			return pool.users == 2*n
		}, 5*time.Second, time.Millisecond)
		_, err = c.acquire(ctx, requestClient{session: session, name: "too many"}, 0, 0, "")
		require.ErrorIs(t, err, errTooManyRequests)
		stop()
		for range n {
			require.ErrorIs(t, <-waited, errRequestEnded)
		}
	}
}

// TestVirtualChannelRequestIDs: a request gets the id of no other one that the
// server has not answered, its client may have gone or not.
func TestVirtualChannelRequestIDs(t *testing.T) {
	c := newVirtualChannel(nil, nil, 0, 4)
	c.nextID = math.MaxUint32 - 1
	ctx, a := context.Background(), requestClient{name: "a"}
	last := taken(ctx, c, a)
	require.Equal(t, uint32(math.MaxUint32), last)
	first := taken(ctx, c, a)
	require.Equal(t, uint32(1), first, "0 is no request id")

	parked := c.wait(first)
	c.w.park(first)
	require.True(t, c.isWaiting(first))
	c.nextID = 0
	second := taken(ctx, c, a)
	require.Equal(t, uint32(2), second, "1 waits for its response")
	c.nextID = 1
	require.Equal(t, uint32(3), taken(ctx, c, a), "2 holds a slot")

	c.abandon(first)
	c.nextID = 0
	require.Equal(t, uint32(4), taken(ctx, c, a), "the server still has 1")
	require.False(t, c.isWaiting(first), "the server drops it")
	for _, id := range []uint32{last, second, 3, 4} {
		c.forget(id)
	}
	c.abandon(99)
	require.Empty(t, c.waiting)
	c.nextID = 0
	require.Equal(t, first, taken(ctx, c, a))
	resp := c.wait(first)
	c.deliver(first, &ua.ReadResponse{})
	require.IsType(t, &ua.ReadResponse{}, <-resp)
	require.Empty(t, parked)
}

func TestVirtualChannelClientOf(t *testing.T) {
	s := newTestServer()
	s.cfg.enabledSec = []security{{ua.SecurityPolicyURINone, ua.MessageSecurityModeNone}}
	v := newVirtualChannels(s, s.httpsModes())
	cleanup.Register(t, v.close)
	sc := v.channels[ua.SecurityPolicyURINone].sc
	sess := s.sb.NewSession()
	sess.channel.Store(sc)
	read := func(token *ua.NodeID) ua.Request {
		return &ua.ReadRequest{RequestHeader: &ua.RequestHeader{AuthenticationToken: token}}
	}
	address := requestClient{name: "192.0.2.1"}
	require.Equal(t, address, v.clientOf(sc, read(sess.AuthTokenID), "192.0.2.1:5"), "not activated")
	sess.activated.Store(true)
	require.Equal(t, requestClient{session: true, name: sess.AuthTokenID.String()}, v.clientOf(sc, read(sess.AuthTokenID), "192.0.2.1:5"))
	require.Equal(t, address, v.clientOf(scNone(), read(sess.AuthTokenID), "192.0.2.1:5"), "another channel")
	require.Equal(t, address, v.clientOf(sc, read(ua.NewNumericNodeID(0, 9)), "192.0.2.1:5"), "no session of the server")
	require.Equal(t, requestClient{name: "2001:db8::1"}, v.clientOf(sc, read(nil), "[2001:db8::1]:5"))
	require.Equal(t, requestClient{name: "pipe"}, v.clientOf(sc, &ua.ReadRequest{}, "pipe"))
}

// TestHTTPSClientsInFlight: the requests of sessions do not keep those without
// one waiting, nor the requests of one address those of a session.
func TestHTTPSClientsInFlight(t *testing.T) {
	r := &limitRecorder{}
	s, url, c := startHTTPSServer(t, WithMetrics(r))
	ch := s.hs.vc.channels[ua.SecurityPolicyURINone]
	encode := func(req ua.Request) []byte {
		b, err := uasc.EncodeServiceMessage(req)
		require.NoError(t, err)
		return b
	}
	read := func(token *ua.NodeID) ua.Request {
		return &ua.ReadRequest{RequestHeader: &ua.RequestHeader{Timestamp: time.Now(), AuthenticationToken: token}}
	}
	for i := range virtualChannelClients {
		for range ch.perClient {
			require.NotZero(t, taken(context.Background(), ch, requestClient{session: true, name: strconv.Itoa(i)}))
		}
	}
	require.Equal(t, http.StatusOK, postBody(t, c, url, encode(&ua.GetEndpointsRequest{RequestHeader: &ua.RequestHeader{Timestamp: time.Now()}, EndpointURL: url})))
	ids := make([]uint32, 0, len(ch.held))
	for id := range ch.held {
		ids = append(ids, id)
	}
	for _, id := range ids {
		ch.forget(id)
	}

	local := requestClient{name: "127.0.0.1"}
	var first, second uint32
	for range ch.perClient {
		first, second = second, taken(context.Background(), ch, local)
		require.NotZero(t, second)
	}
	sess := s.sb.NewSession()
	sess.channel.Store(ch.sc)
	sess.activated.Store(true)
	require.Equal(t, http.StatusOK, postBody(t, c, url, encode(read(sess.AuthTokenID))))

	// Those beyond the backlog of the address are refused.
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan ua.Response, ch.perClient)
	for range ch.perClient {
		go func() { ended <- s.hs.vc.serve(ctx, "", "127.0.0.1:1", read(nil), nil) }()
	}
	require.Eventually(t, func() bool {
		ch.mu.Lock()
		defer ch.mu.Unlock()
		return ch.shares[local].users == 2*ch.perClient
	}, 5*time.Second, time.Millisecond)
	refused := s.hs.vc.serve(ctx, "", "127.0.0.1:1", read(nil), nil)
	require.Equal(t, ua.StatusBadResourceUnavailable, refused.Header().ServiceResult)
	requireLimit(t, s, r, LimitRequestRefused, "opc.https", 1)
	cancel()
	for range ch.perClient {
		require.Nil(t, <-ended)
	}

	ch.deliver(first, nil)
	require.Equal(t, http.StatusOK, postBody(t, c, url, encode(read(nil))))

	// A request that ends before the server takes it keeps no slot.
	ch.releaseShare(second)
	held := len(ch.held)
	gone, stop := context.WithCancel(context.Background())
	stop()
	require.Nil(t, s.hs.vc.serve(gone, "", "127.0.0.1:1", read(nil), nil))
	require.Len(t, ch.held, held)
}

// TestHTTPSReaders: the requests that are read and decoded at the same time are
// bounded, for each address and for all.
func TestHTTPSReaders(t *testing.T) {
	h := &httpsServer{srv: newTestServer(), readTimeout: 5 * time.Second}
	limits := recordLimits(h.srv)
	for range httpsMaxReadersOf {
		require.True(t, h.startReading("192.0.2.1"))
	}
	require.False(t, h.startReading("192.0.2.1"))
	for i := range httpsMaxReaders - httpsMaxReadersOf {
		require.True(t, h.startReading(strconv.Itoa(i)))
	}
	require.False(t, h.startReading("192.0.2.2"))

	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("x"))
	r.Header.Set("Content-Type", uasc.HTTPSContentType)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	require.Equal(t, http.StatusServiceUnavailable, rec.Code)
	require.Equal(t, "1", rec.Header().Get("Retry-After"))
	requireLimit(t, h.srv, limits, LimitRequestRefused, "opc.https", 1)

	for range httpsMaxReadersOf {
		h.endReading("192.0.2.1")
	}
	for i := range httpsMaxReaders - httpsMaxReadersOf {
		h.endReading(strconv.Itoa(i))
	}
	require.Empty(t, h.reading)
	require.Zero(t, h.readers)
	rec = httptest.NewRecorder()
	r.Body = io.NopCloser(strings.NewReader("x"))
	h.ServeHTTP(rec, r)
	require.Equal(t, http.StatusOK, rec.Code, "a fault: x is no request")
}

// deadlineRecorder records the write deadlines of a response.
type deadlineRecorder struct {
	*httptest.ResponseRecorder
	deadlines []time.Time
	atHeader  time.Time
}

func (r *deadlineRecorder) SetWriteDeadline(t time.Time) error {
	r.deadlines = append(r.deadlines, t)
	return nil
}

func (r *deadlineRecorder) WriteHeader(code int) {
	r.atHeader = r.deadlines[len(r.deadlines)-1]
	r.ResponseRecorder.WriteHeader(code)
}

// TestHTTPSWriteDeadline: every answer has a time in which it is written, and a
// request that waits for its response has none.
func TestHTTPSWriteDeadline(t *testing.T) {
	s, _, _ := startHTTPSServer(t)
	h := &httpsServer{srv: newTestServer()}
	require.Equal(t, defaultResponseWriteTimeout, h.writeTimeout())
	h.srv.cfg.responseWriteTimeout = time.Second
	require.Equal(t, time.Second, h.writeTimeout())
	for _, tc := range []struct {
		method, contentType string
		code                int
		deadlines           int
	}{
		{http.MethodPut, uasc.HTTPSContentType, http.StatusMethodNotAllowed, 1},
		{http.MethodPost, "text/plain", http.StatusUnsupportedMediaType, 1},
		{http.MethodPost, uasc.HTTPSContentType, http.StatusOK, 3},
	} {
		rec := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
		r := httptest.NewRequest(tc.method, "/", strings.NewReader("x"))
		r.Header.Set("Content-Type", tc.contentType)
		s.hs.ServeHTTP(rec, r)
		require.Equal(t, tc.code, rec.Code)
		require.Len(t, rec.deadlines, tc.deadlines)
		require.False(t, rec.deadlines[len(rec.deadlines)-1].IsZero())
		if tc.deadlines == 1 {
			require.False(t, rec.atHeader.IsZero())
			continue
		}
		require.True(t, rec.deadlines[1].IsZero(), "while it is served")
	}
}

// TestHTTPSRequestGone: a request whose client has gone is neither decoded nor
// handled when its turn comes.
func TestHTTPSRequestGone(t *testing.T) {
	s := newTestServer()
	gone, stop := context.WithCancel(context.Background())
	stop()
	for range cap(jsonDecodes) {
		jsonDecodes <- struct{}{}
	}
	req, fault, _ := s.decodeDirectRequest(gone, []byte(`{}`), true)
	for range cap(jsonDecodes) {
		<-jsonDecodes
	}
	require.Nil(t, req)
	require.Nil(t, fault)

	c := newVirtualChannel(nil, nil, 0, 1)
	c.w.waiting = c.isWaiting
	require.True(t, c.w.acquire(context.Background()))
	s.handleRequest(context.Background(), inbound{w: c.w, reqID: 5})
	require.Empty(t, c.w.slots)
}

// TestHTTPSRefusedBody: the body of a request that is refused is read within
// the read timeout too.
func TestHTTPSRefusedBody(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(&httpsServer{srv: newTestServer(), readTimeout: 200 * time.Millisecond})
	cleanup.Register(t, srv.Close)
	for _, tc := range []struct{ head, status string }{
		{"PUT / HTTP/1.1\r\nContent-Type: application/octet-stream\r\n", "405"},
		{"POST / HTTP/1.1\r\nContent-Type: text/plain\r\n", "415"},
	} {
		conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", srv.Listener.Addr().String())
		require.NoError(t, err)
		require.NoError(t, conn.SetDeadline(time.Now().Add(10*time.Second)))
		_, err = io.WriteString(conn, tc.head+"Host: x\r\nContent-Length: 1000\r\n\r\npart")
		require.NoError(t, err)
		b, err := io.ReadAll(conn)
		require.NoError(t, err)
		require.True(t, strings.HasPrefix(string(b), "HTTP/1.1 "+tc.status), "%s", b)
		_ = conn.Close()
	}
}

// TestVirtualChannelsServe_notTaken: a request that ends before the server has
// taken it keeps no slot.
func TestVirtualChannelsServe_notTaken(t *testing.T) {
	for _, stop := range []string{"request", "server"} {
		t.Run(stop, func(t *testing.T) {
			s := newTestServer()
			s.cb.msgChan = make(chan inbound) // nothing takes a request
			s.cfg.enabledSec = []security{{ua.SecurityPolicyURINone, ua.MessageSecurityModeNone}}
			v := newVirtualChannels(s, s.httpsModes())
			cleanup.Register(t, v.close)
			c := v.channels[ua.SecurityPolicyURINone]
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			got := make(chan ua.Response, 1)
			go func() { got <- v.serve(ctx, "", "192.0.2.1:5", &ua.ReadRequest{}, nil) }()
			require.Eventually(t, func() bool { return len(c.w.slots) == 1 }, 5*time.Second, time.Millisecond)
			if stop == "server" {
				v.stop()
			} else {
				cancel()
			}
			require.Nil(t, <-got)
			require.Empty(t, c.w.slots)
			require.Empty(t, c.held)
			require.Empty(t, c.shares)
		})
	}
}
