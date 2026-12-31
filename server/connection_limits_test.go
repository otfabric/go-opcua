// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uacp"
	"github.com/otfabric/go-opcua/uasc"
)

func TestWithMaxConnections(t *testing.T) {
	for n, want := range map[int]int{-1: defaultMaxConnections, 0: defaultMaxConnections, 3: 3} {
		s, err := New(WithMaxConnections(n), InsecureNoSecurity(), EnableAuthMode(ua.UserTokenTypeAnonymous))
		require.NoError(t, err)
		require.Equal(t, want, s.cfg.connectionLimit())
	}
}

// openChannel opens a SecureChannel to the server at endpoint.
func openChannel(t *testing.T, endpoint string) (*uacp.Conn, *uasc.SecureChannel, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c, err := uacp.Dial(ctx, endpoint)
	if err != nil {
		return nil, nil, err
	}
	sc, err := uasc.NewSecureChannel(endpoint, c, &uasc.Config{
		SecurityPolicyURI: ua.SecurityPolicyURINone, SecurityMode: ua.MessageSecurityModeNone,
		Lifetime: uint32(time.Hour / time.Millisecond), RequestTimeout: 30 * time.Second, Logger: silentLogger().Slog(),
	}, make(chan error, 1))
	require.NoError(t, err)
	cleanup.Register(t, func() {
		_ = sc.Close()
		_ = c.Close()
	})
	return c, sc, sc.Open(ctx)
}

func send(sc *uasc.SecureChannel, req ua.Request) (ua.Response, error) {
	var got ua.Response
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	err := sc.SendRequest(ctx, req, nil, func(r ua.Response) error {
		got = r
		return nil
	})
	return got, err
}

// TestMaxConnections: at the limit the oldest unused SecureChannel without a
// Session is closed (OPC 10000-4 §5.6.2.1); a channel with a Session never is, and
// with Sessions on all of them a new one is refused.
func TestMaxConnections(t *testing.T) {
	r := &limitRecorder{}
	s, err := New(EndPoint("localhost", 0), ListenOn("127.0.0.1:0"), InsecureNoSecurity(),
		EnableAuthMode(ua.UserTokenTypeAnonymous), WithMaxConnections(3), WithMetrics(r))
	require.NoError(t, err)
	require.NoError(t, s.Start(context.Background()))
	// The connections all come from 127.0.0.1: this test is about the limit
	// of the server, the share of a source has tests of its own.
	s.cb.mu.Lock()
	s.cb.sourceShare = 0
	s.cb.mu.Unlock()
	cleanup.Register(t, func() { _ = s.Close() })
	endpoint := "opc.tcp://" + s.l.Addr().String()
	header := func() *ua.RequestHeader { return &ua.RequestHeader{Timestamp: time.Now()} }
	endpoints := func(sc *uasc.SecureChannel) error {
		_, err := send(sc, &ua.GetEndpointsRequest{RequestHeader: header(), EndpointURL: endpoint})
		return err
	}
	session := func(sc *uasc.SecureChannel) {
		_, err := send(sc, &ua.CreateSessionRequest{RequestHeader: header(), ClientDescription: &ua.ApplicationDescription{ApplicationName: &ua.LocalizedText{}},
			EndpointURL: endpoint, SessionName: "s", RequestedSessionTimeout: 60000, MaxResponseMessageSize: 1 << 20})
		require.NoError(t, err)
	}

	_, a, err := openChannel(t, endpoint)
	require.NoError(t, err)
	session(a)
	_, b, err := openChannel(t, endpoint)
	require.NoError(t, err)
	_, c, err := openChannel(t, endpoint)
	require.NoError(t, err)
	require.NoError(t, endpoints(b), "b is used after c")

	_, d, err := openChannel(t, endpoint)
	require.NoError(t, err)
	requireLimit(t, s, r, LimitConnectionEvicted, "opc.tcp", 1)
	require.Error(t, endpoints(c), "the oldest unused channel without a session")
	for _, sc := range []*uasc.SecureChannel{a, b, d} {
		require.NoError(t, endpoints(sc))
	}
	session(b)
	session(d)
	_, _, err = openChannel(t, endpoint)
	require.ErrorIs(t, err, ua.StatusBadTCPServerTooBusy)
	requireLimit(t, s, r, LimitConnectionRefused, "opc.tcp", 1)
	for _, sc := range []*uasc.SecureChannel{a, b, d} {
		require.NoError(t, endpoints(sc))
	}
	require.Equal(t, 3, s.ResourceUsage().SecureChannels)
}

// TestRefuseBusy: a client that is refused gets to read why while it sends, and the
// refused connections do not stay: the client closes them, the server stops, or there
// are too many of them.
func TestRefuseBusy(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	l, err := uacp.Listen(ctx, "opc.tcp://127.0.0.1:0", nil)
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = l.Close() })
	pair := func() (client, srv *uacp.Conn) {
		accepted := make(chan *uacp.Conn, 1)
		go func() {
			c, _ := l.Accept(ctx)
			accepted <- c
		}()
		client, err := uacp.Dial(ctx, "opc.tcp://"+l.Addr().String())
		require.NoError(t, err)
		cleanup.Register(t, func() { _ = client.Close() })
		require.NoError(t, client.SetDeadline(time.Now().Add(30*time.Second)))
		srv = <-accepted
		require.NotNil(t, srv)
		return client, srv
	}
	cb := newChannelBroker(silentLogger(), "opc.tcp://localhost:1", nil)
	refuse := func(ctx context.Context, conn *uacp.Conn) <-chan struct{} {
		done := make(chan struct{})
		go func() {
			defer close(done)
			cb.refuseBusy(ctx, conn)
		}()
		return done
	}

	client, srv := pair()
	require.NoError(t, client.Send("OPNF", &ua.ReadRequest{RequestHeader: &ua.RequestHeader{}}))
	done := refuse(ctx, srv)
	_, err = client.Receive()
	require.ErrorIs(t, err, ua.StatusBadTCPServerTooBusy)
	_ = client.Close()
	<-done

	client, srv = pair()
	stopped, stop := context.WithCancel(ctx)
	stop()
	<-refuse(stopped, srv)
	_, err = client.Receive()
	require.Error(t, err)

	cb.refusing.Store(maxRefusing)
	client, srv = pair()
	cb.refuseBusy(ctx, srv)
	_, err = client.Receive()
	require.ErrorIs(t, err, ua.StatusBadTCPServerTooBusy)
	require.Equal(t, int32(maxRefusing), cb.refusing.Load())
}

// stateConn is a connection that tells when it is closed.
type stateConn struct {
	net.Conn
	closed chan struct{}
	once   sync.Once
}

func newStateConn() *stateConn { return &stateConn{closed: make(chan struct{})} }

// RemoteAddr is that of one client: the share of a source does not apply to
// the tests of the limit (WithMaxConnectionsPerSource has tests of its own).
func (c *stateConn) RemoteAddr() net.Addr { return &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1} }

func (c *stateConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func (c *stateConn) isClosed() bool {
	select {
	case <-c.closed:
		return true
	default:
		return false
	}
}

// TestHTTPConns: at the limit a new connection takes the place of the one that
// has been without a request longest, and is closed without one.
func TestHTTPConns(t *testing.T) {
	r := &limitRecorder{}
	h := newHTTPConns(3, 0, nil)
	h.limits = newLimitCounters(r, silentLogger())
	a, b, c, d, e := newStateConn(), newStateConn(), newStateConn(), newStateConn(), newStateConn()
	for i, conn := range []*stateConn{a, b, c} {
		h.state(conn, http.StateNew)
		hc := h.conns[conn]
		hc.since = hc.since.Add(time.Duration(i-10) * time.Second)
		h.conns[conn] = hc
	}
	h.state(a, http.StateActive)
	h.state(d, http.StateNew)
	<-b.closed
	h.state(b, http.StateIdle) // of no account any more
	require.Len(t, h.conns, 3)
	h.state(c, http.StateActive)
	h.state(d, http.StateActive)
	h.state(e, http.StateNew)
	<-e.closed
	require.Len(t, h.conns, 3)
	settleReports(t, h.limits.reports)
	require.Equal(t, 1, r.count(LimitConnectionEvicted, "opc.https"))
	require.Equal(t, 1, r.count(LimitConnectionRefused, "opc.https"))
	require.Equal(t, uint64(1), h.limits.counts()[LimitConnectionRefused])
	require.Equal(t, 3, h.count())
	h.state(c, http.StateIdle)
	h.state(c, http.StateClosed)
	e = newStateConn()
	h.state(e, http.StateNew)
	for _, conn := range []*stateConn{a, c, d, e} {
		require.False(t, conn.isClosed())
	}
	h.state(newStateConn(), http.StateNew)
	<-e.closed
}

// TestHTTPConns_server: the HTTPS server bounds its connections.
func TestHTTPConns_server(t *testing.T) {
	pki, err := testpki.TLS()
	require.NoError(t, err)
	s, err := New(EndPoint("localhost", 0), ListenOn("127.0.0.1:0"), HTTPSEndPoint("localhost", 0), ListenHTTPSOn("127.0.0.1:0"),
		TLSConfig(pki.ServerConfig()), InsecureNoSecurity(), EnableAuthMode(ua.UserTokenTypeAnonymous), WithMaxConnections(2))
	require.NoError(t, err)
	require.NoError(t, s.Start(context.Background()))
	cleanup.Register(t, func() { _ = s.Close() })
	var conns []net.Conn
	for range 3 {
		c, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", s.hs.ln.Addr().String())
		require.NoError(t, err)
		defer func() { _ = c.Close() }()
		conns = append(conns, c)
	}
	require.NoError(t, conns[0].SetReadDeadline(time.Now().Add(5*time.Second)))
	_, err = conns[0].Read(make([]byte, 1))
	var ne net.Error
	if require.Error(t, err); err != io.EOF {
		require.ErrorAs(t, err, &ne)
		require.False(t, ne.Timeout(), "the oldest is closed")
	}
}

// waitingConn is a MessageConn without messages.
type waitingConn struct {
	ip net.IP
	closedConn
	end chan struct{}
}

func (c *waitingConn) ReadMessage(int64) ([]byte, error) {
	<-c.end
	return nil, io.EOF
}
func (c *waitingConn) SetReadDeadline(time.Time) error { return nil }
func (c *waitingConn) RemoteAddr() net.Addr            { return &net.TCPAddr{IP: c.ip} }
func (c *waitingConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.closed {
		c.closed = true
		close(c.end)
	}
	return nil
}

// TestWSSJSONConnections: the same for opcua+uajson.
func TestWSSJSONConnections(t *testing.T) {
	s := newTestServer()
	r := recordLimits(s)
	s.cfg.maxConnections, s.cfg.maxConnectionsPerSource = 2, 2
	w := newWSSJSONServer(s)
	conn := func() *waitingConn { return &waitingConn{end: make(chan struct{})} }
	var served sync.WaitGroup
	serve := func(c *waitingConn) *wssJSONConn {
		w.mu.Lock()
		n := len(w.conns)
		w.mu.Unlock()
		served.Add(1)
		go func() {
			defer served.Done()
			w.serve(c)
		}()
		var cc *wssJSONConn
		require.Eventually(t, func() bool {
			w.mu.Lock()
			defer w.mu.Unlock()
			cc = w.conns[c]
			return cc != nil && len(w.conns) <= n+1
		}, 5*time.Second, time.Millisecond)
		return cc
	}
	a, b := conn(), conn()
	ca, cb := serve(a), serve(b)
	cb.mu.Lock()
	cb.idleSince = ca.idleSince.Add(-time.Second)
	cb.mu.Unlock()
	cc := serve(conn())
	<-b.end
	requireLimit(t, s, r, LimitConnectionEvicted, "opcua+uajson", 1)
	require.Equal(t, 2, w.count())

	ca.begin()
	cc.begin()
	refused := conn()
	w.serve(refused)
	<-refused.end
	requireLimit(t, s, r, LimitConnectionRefused, "opcua+uajson", 1)
	ca.end()
	cc.end()
	w.close()
	served.Wait()
}

// TestWSSJSONConnections_Source: a source has a share of the opcua+uajson
// connections, and does not close those of others as they open.
func TestWSSJSONConnections_Source(t *testing.T) {
	s := newTestServer()
	r := recordLimits(s)
	s.cfg.maxConnections, s.cfg.maxConnectionsPerSource = 3, 2
	w := newWSSJSONServer(s)
	now := time.Now()
	add := func(ip string, opened, idle time.Time) (*wssJSONConn, *waitingConn, bool) {
		c := &waitingConn{end: make(chan struct{}), ip: net.ParseIP(ip)}
		cc := &wssJSONConn{c: c, source: auditSource(c.RemoteAddr()), opened: opened, idleSince: idle}
		return cc, c, w.add(cc)
	}
	other, otherConn, ok := add("192.0.2.2", now, now.Add(-time.Minute))
	require.True(t, ok)
	first, firstConn, ok := add("192.0.2.1", now, now)
	require.True(t, ok)
	second, _, ok := add("192.0.2.1", now, now.Add(time.Second))
	require.True(t, ok)

	// At its share a source makes room from its own connections, though
	// another has been unused for longer.
	third, thirdConn, ok := add("192.0.2.1", now, now.Add(time.Second))
	require.True(t, ok)
	<-firstConn.end
	requireLimit(t, s, r, LimitConnectionEvicted, "opcua+uajson", 1)
	require.Nil(t, w.conns[first.c])
	second.begin()
	third.begin()
	_, _, ok = add("192.0.2.1", now, now)
	require.False(t, ok)
	requireLimit(t, s, r, LimitConnectionSourceRefused, "opcua+uajson", 1)

	// At the limit of the server a connection of another source goes once it
	// has been open for a while.
	_, _, ok = add("192.0.2.3", now.Add(channelReclaimAge-1), now)
	require.False(t, ok)
	requireLimit(t, s, r, LimitConnectionRefused, "opcua+uajson", 1)
	_, _, ok = add("192.0.2.3", now.Add(channelReclaimAge), now)
	require.True(t, ok)
	<-otherConn.end
	require.Nil(t, w.conns[other.c])
	select {
	case <-thirdConn.end:
		t.Fatal("a connection with a request was closed")
	default:
	}
}
