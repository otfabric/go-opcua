// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// The shares of a source (WithMaxSessionsPerSource,
// WithMaxConnectionsPerSource): one client, authenticated or not, cannot take
// all the sessions or connections of the server, nor close those of others.
//
// The end-to-end tests have two sources on one machine: 127.0.0.1 and ::1.

// twoSources starts a server on every address with opts and returns the
// endpoints of the sources 127.0.0.1 and ::1. It skips the test without IPv6.
func twoSources(t *testing.T, opts ...Option) (srv *Server, v4, v6 string) {
	t.Helper()
	if l, err := net.Listen("tcp6", "[::1]:0"); err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	} else {
		_ = l.Close()
	}
	srv, err := New(append([]Option{EndPoint("localhost", 0), ListenOn("[::]:0"), InsecureNoSecurity(),
		EnableAuthMode(ua.UserTokenTypeAnonymous)}, opts...)...)
	require.NoError(t, err)
	require.NoError(t, srv.Start(context.Background()))
	cleanup.Register(t, func() { _ = srv.Close() })
	port := srv.l.Addr().(*net.TCPAddr).Port
	return srv, fmt.Sprintf("opc.tcp://127.0.0.1:%d", port), fmt.Sprintf("opc.tcp://[::1]:%d", port)
}

// createSession sends a CreateSession on sc and returns its token.
func createSession(sc *uasc.SecureChannel, endpoint string) (*ua.NodeID, error) {
	resp, err := send(sc, &ua.CreateSessionRequest{
		RequestHeader:     &ua.RequestHeader{Timestamp: time.Now()},
		ClientDescription: &ua.ApplicationDescription{ApplicationName: &ua.LocalizedText{}},
		EndpointURL:       endpoint, SessionName: "s", RequestedSessionTimeout: 60000, MaxResponseMessageSize: 1 << 20,
	})
	if err != nil {
		return nil, err
	}
	return resp.(*ua.CreateSessionResponse).AuthenticationToken, nil
}

// activateSession activates the session tok anonymously on sc.
func activateSession(sc *uasc.SecureChannel, tok *ua.NodeID) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return sc.SendRequest(ctx, &ua.ActivateSessionRequest{
		RequestHeader:     &ua.RequestHeader{Timestamp: time.Now()},
		UserIdentityToken: ua.NewExtensionObject(&ua.AnonymousIdentityToken{PolicyID: "anonymous"}),
	}, tok, func(ua.Response) error { return nil })
}

// TestSourceShare_OneSourceCannotHoldAllSessions: with WithMaxSessions(8),
// the clients of one source get one activated session, not all eight, and a
// client of another source still gets one.
func TestSourceShare_OneSourceCannotHoldAllSessions(t *testing.T) {
	_, v4, v6 := twoSources(t, WithMaxSessions(8))
	held := 0
	for range 8 {
		_, sc, err := openChannel(t, v4)
		require.NoError(t, err)
		tok, err := createSession(sc, v4)
		if err != nil {
			require.ErrorIs(t, err, ua.StatusBadTooManySessions)
			continue
		}
		require.NoError(t, activateSession(sc, tok))
		held++
	}
	require.Equal(t, 1, held, "the share of a source of 8 sessions")

	_, sc, err := openChannel(t, v6)
	require.NoError(t, err)
	tok, err := createSession(sc, v6)
	require.NoError(t, err, "a client of another source gets a session")
	require.NoError(t, activateSession(sc, tok))
}

// TestSourceShare_PendingNotClosedByOtherSources: with WithMaxSessions(4), a
// session that waits for its ActivateSession is not closed by the
// CreateSession requests of another source, which close their own instead.
func TestSourceShare_PendingNotClosedByOtherSources(t *testing.T) {
	_, v4, v6 := twoSources(t, WithMaxSessions(4))
	_, victim, err := openChannel(t, v6)
	require.NoError(t, err)
	tok, err := createSession(victim, v6)
	require.NoError(t, err)
	for range 4 {
		_, sc, err := openChannel(t, v4)
		require.NoError(t, err)
		_, err = createSession(sc, v4)
		require.NoError(t, err, "the source closes its own session that is not activated")
	}
	require.NoError(t, activateSession(victim, tok), "the session of the other source is still there")
}

// TestSourceShare_OneSourceCannotHoldAllConnections: with
// WithMaxConnections(8), the clients of one source keep one channel with a
// session, and the connection of a client of another source is accepted.
func TestSourceShare_OneSourceCannotHoldAllConnections(t *testing.T) {
	_, v4, v6 := twoSources(t, WithMaxConnections(8))
	held := 0
	for range 8 {
		_, sc, err := openChannel(t, v4)
		if err != nil {
			continue // refused: Bad_TcpServerTooBusy
		}
		if _, err := createSession(sc, v4); err == nil {
			held++
		}
	}
	require.Equal(t, 1, held)
	_, sc, err := openChannel(t, v6)
	require.NoError(t, err, "a client of another source is accepted")
	_, err = createSession(sc, v6)
	require.NoError(t, err)
}

// TestSourceShare_SameSourceReconnect: with WithMaxConnections(2), a share of
// 1, a client whose connection with a session is closed by the server (as
// the keep-alive closes that of a peer that is gone) connects again from the
// same source at once.
func TestSourceShare_SameSourceReconnect(t *testing.T) {
	r := &limitRecorder{}
	srv, v4, _ := twoSources(t, WithMaxConnections(2), WithMetrics(r))
	_, sc, err := openChannel(t, v4)
	require.NoError(t, err)
	_, err = createSession(sc, v4)
	require.NoError(t, err)
	_, _, err = openChannel(t, v4)
	require.ErrorIs(t, err, ua.StatusBadTCPServerTooBusy, "the share of the source is taken")
	require.Eventually(t, func() bool { return r.total(LimitConnectionSourceRefused) == 1 }, 5*time.Second, 10*time.Millisecond)
	require.Zero(t, r.total(LimitConnectionRefused))

	// The server finds the connection dead: its connection is closed.
	srv.cb.mu.Lock()
	for _, w := range srv.cb.writers {
		_ = w.conn.Close()
	}
	srv.cb.mu.Unlock()
	start := time.Now()
	require.Eventually(t, func() bool {
		_, _, err := openChannel(t, v4)
		return err == nil
	}, 5*time.Second, 20*time.Millisecond)
	require.Less(t, time.Since(start), 5*time.Second)
}

// TestDefaultSourceShare: an eighth of the limit, at least 1.
func TestDefaultSourceShare(t *testing.T) {
	for total, want := range map[int]int{1: 1, 2: 1, 3: 1, 8: 1, 9: 1, 16: 2, 100: 12, 1000: 125} {
		require.Equal(t, want, defaultSourceShare(total), "total %d", total)
		require.True(t, shareBelow(want, total), "total %d", total)
	}
	var c serverConfig
	require.Equal(t, 12, c.sessionSourceShare())
	require.Equal(t, 125, c.connectionSourceShare())
}

// TestSourceShareOptions: a share is at least 1 and below its limit, or 1 of
// a limit of 1; it cannot be raised to the limit or turned off.
func TestSourceShareOptions(t *testing.T) {
	newWith := func(opts ...Option) error {
		s, err := New(append([]Option{InsecureNoSecurity()}, opts...)...)
		if err == nil {
			_ = s.Close()
		}
		return err
	}
	for _, n := range []int{0, -1} {
		require.Error(t, newWith(WithMaxSessionsPerSource(n)))
		require.Error(t, newWith(WithMaxConnectionsPerSource(n)))
	}
	require.Error(t, newWith(WithMaxSessionsPerSource(100)))
	require.Error(t, newWith(WithMaxSessions(10), WithMaxSessionsPerSource(10)))
	require.NoError(t, newWith(WithMaxSessions(10), WithMaxSessionsPerSource(9)))
	require.NoError(t, newWith(WithMaxSessions(1), WithMaxSessionsPerSource(1)))
	require.Error(t, newWith(WithMaxConnectionsPerSource(1000)))
	require.Error(t, newWith(WithMaxConnections(2), WithMaxConnectionsPerSource(2)))
	require.NoError(t, newWith(WithMaxConnections(2), WithMaxConnectionsPerSource(1)))
	require.NoError(t, newWith(WithMaxConnections(1), WithMaxConnectionsPerSource(1)))

	var c serverConfig
	require.NoError(t, WithMaxSessionsPerSource(3)(&c))
	require.NoError(t, WithMaxConnectionsPerSource(5)(&c))
	require.Equal(t, 3, c.sessionSourceShare())
	require.Equal(t, 5, c.connectionSourceShare())
}

// TestWithResponseWriteTimeout_Bound: the write timeout may be lowered or
// raised up to 60 s, not beyond.
func TestWithResponseWriteTimeout_Bound(t *testing.T) {
	var c serverConfig
	require.NoError(t, WithResponseWriteTimeout(maxResponseWriteTimeout)(&c))
	require.Error(t, WithResponseWriteTimeout(maxResponseWriteTimeout+time.Nanosecond)(&c))
	require.Error(t, WithResponseWriteTimeout(time.Hour)(&c))
}

// TestRequestSource: the source of a request on a virtual channel is that of
// its address, else that of the channel.
func TestRequestSource(t *testing.T) {
	ctx := context.Background()
	require.Equal(t, auditSourceUnknown, requestSource(ctx, nil))
	require.Equal(t, "192.0.2.5", requestSource(withRequestRemote(ctx, "192.0.2.5:4843"), nil))
	require.Equal(t, "2001:db8::/64", requestSource(withRequestRemote(ctx, "[2001:db8::7]:4843"), nil))
	require.Equal(t, "192.0.2.5", requestSource(withRequestRemote(ctx, "192.0.2.5"), nil))
	require.Equal(t, auditSourceUnknown, requestSource(withRequestRemote(ctx, "pipe"), nil))
}

// TestSessionBroker_SourceShare: at its share a source makes room from its
// own sessions only: the oldest that is not activated, then one whose channel
// is gone; without one it is refused. Another source is not.
func TestSessionBroker_SourceShare(t *testing.T) {
	sb := newSessionBroker(silentLogger())
	open := map[uint32]bool{1: true, 2: true, 3: true}
	a := func(source string, ch uint32) sessionAdmission {
		return sessionAdmission{limit: 10, share: 2, source: source, channelID: ch, channelOpen: func(id uint32) bool { return open[id] }}
	}
	s1, _, err := sb.newSessionOf(a("A", 1))
	require.NoError(t, err)
	s2, _, err := sb.newSessionOf(a("A", 2))
	require.NoError(t, err)
	b1, _, err := sb.newSessionOf(a("B", 3))
	require.NoError(t, err)

	_, gone, err := sb.newSessionOf(a("A", 1))
	require.NoError(t, err)
	require.Same(t, s1, gone, "the oldest of the source that is not activated")

	for _, s := range sb.all() {
		_, ok := sb.activate(s)
		require.True(t, ok)
	}
	_, _, err = sb.newSessionOf(a("A", 1))
	require.ErrorIs(t, err, errSessionSourceFull, "activated on open channels")

	open[2] = false
	_, gone, err = sb.newSessionOf(a("A", 1))
	require.NoError(t, err)
	require.Same(t, s2, gone, "the one whose channel is gone")
	require.True(t, sb.has(b1), "the other source is not touched")
}

// TestSessionBroker_AgeGate: at WithMaxSessions a CreateSession closes a
// session of another source that is not activated only once it has waited
// pendingReclaimAge; one of its own source at any age.
func TestSessionBroker_AgeGate(t *testing.T) {
	sb := newSessionBroker(silentLogger())
	a := func(source string) sessionAdmission { return sessionAdmission{limit: 2, source: source} }
	b1, _ := sb.newSessionWithin(a("B"))
	b2, _ := sb.newSessionWithin(a("B"))
	created, gone := sb.newSessionWithin(a("A"))
	require.Nil(t, created, "the sessions of B are young")
	require.Nil(t, gone)

	created, gone = sb.newSessionWithin(a("B"))
	require.NotNil(t, created)
	require.Same(t, b1, gone, "B closes its own")

	sb.mu.Lock()
	b2.diag.created = b2.diag.created.Add(-pendingReclaimAge)
	sb.mu.Unlock()
	created, gone = sb.newSessionWithin(a("A"))
	require.NotNil(t, created)
	require.Same(t, b2, gone, "past the age")
}

// TestMakeRoom_SourceShare: at its share a source makes room from its own
// channels without a session; at the limit a channel of another source goes
// only once it has been open for channelReclaimAge.
func TestMakeRoom_SourceShare(t *testing.T) {
	now := time.Now()
	c := &channelBroker{s: map[uint32]*uasc.SecureChannel{}, writers: map[*uasc.SecureChannel]*channelWriter{}, maxChannels: 3, sourceShare: 2}
	add := func(id uint32, source string, opened time.Time, used int64) *channelWriter {
		sc := &uasc.SecureChannel{}
		w := &channelWriter{source: source, opened: opened}
		w.used.Store(used)
		c.s[id], c.writers[sc] = sc, w
		return w
	}
	a1 := add(1, "A", now, 1)
	add(2, "A", now, 2)
	b := add(3, "B", now, 3)

	victim, id, room, ofSource := c.makeRoomLocked(nil, "A", now)
	require.True(t, room)
	require.False(t, ofSource)
	require.Same(t, a1, victim)
	require.Equal(t, uint32(1), id)

	add(1, "A", now, 1) // A has two channels again, both with a session
	assigned := map[*uasc.SecureChannel]bool{findChannel(c, 1): true, findChannel(c, 2): true}
	_, _, room, ofSource = c.makeRoomLocked(assigned, "A", now)
	require.False(t, room)
	require.True(t, ofSource, "its channels have a session")

	victim, _, room, _ = c.makeRoomLocked(nil, "C", now)
	require.False(t, room, "the channels of A and B are young")
	require.Nil(t, victim)

	b.opened = now.Add(-channelReclaimAge)
	victim, _, room, _ = c.makeRoomLocked(nil, "C", now)
	require.True(t, room)
	require.Same(t, b, victim)

	c.maxChannels = 0
	_, _, room, _ = c.makeRoomLocked(nil, "C", now)
	require.True(t, room, "no limit")
}

func findChannel(c *channelBroker, id uint32) *uasc.SecureChannel { return c.s[id] }

// TestHTTPConns_SourceShare: the connections of opc.https have the share of
// a source and the age gate of the channels.
func TestHTTPConns_SourceShare(t *testing.T) {
	h := newHTTPConns(3, 2, nil)
	h.limits = &limitCounters{}
	conn := func(ip net.IP) *addrConn {
		return &addrConn{stateConn: newStateConn(), addr: &net.TCPAddr{IP: ip, Port: 1}}
	}
	a1, a2, a3 := conn(net.IPv4(192, 0, 2, 1)), conn(net.IPv4(192, 0, 2, 1)), conn(net.IPv4(192, 0, 2, 1))
	age := func(c net.Conn, by time.Duration) {
		h.mu.Lock()
		defer h.mu.Unlock()
		hc := h.conns[c]
		hc.opened = hc.opened.Add(-by)
		h.conns[c] = hc
	}
	h.state(a1, http.StateNew)
	age(a1, time.Second) // the clock need not have moved between the two
	h.state(a2, http.StateNew)
	h.state(a3, http.StateNew)
	require.True(t, a1.isClosed(), "the source makes room from its own")
	require.False(t, a2.isClosed())
	require.False(t, a3.isClosed())

	h.state(a2, http.StateActive)
	h.state(a3, http.StateActive)
	a4 := conn(net.IPv4(192, 0, 2, 1))
	h.state(a4, http.StateNew)
	require.True(t, a4.isClosed(), "its connections have requests")

	b := conn(net.IPv4(198, 51, 100, 1))
	h.state(b, http.StateNew)
	require.False(t, b.isClosed())
	c1 := conn(net.IPv4(203, 0, 113, 1))
	h.state(c1, http.StateNew)
	require.True(t, c1.isClosed(), "full, and the connection of b is young")

	age(b, channelReclaimAge)
	c2 := conn(net.IPv4(203, 0, 113, 1))
	h.state(c2, http.StateNew)
	require.False(t, c2.isClosed())
	require.True(t, b.isClosed(), "past the age")
	counts := h.limits.counts()
	require.Equal(t, uint64(1), counts[LimitConnectionSourceRefused])
	require.Equal(t, uint64(1), counts[LimitConnectionRefused])
}

// addrConn is a stateConn of an address of its own.
type addrConn struct {
	*stateConn
	addr net.Addr
}

func (c *addrConn) RemoteAddr() net.Addr { return c.addr }
