// SPDX-License-Identifier: MIT

package uacp

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/testport"
)

// TestListener_DetectsDeadPeers: a connection the listener accepts has the
// keep-alive of this library (15 s idle, 5 s between probes, 3 probes) and,
// on Linux, its TCP_USER_TIMEOUT: a peer that is gone is found within about
// 30 s, with data in flight too.
func TestListener_DetectsDeadPeers(t *testing.T) {
	ep := fmt.Sprintf("opc.tcp://127.0.0.1:%d", testport.TCP(t))
	ln, err := Listen(context.Background(), ep, nil)
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	accepted := make(chan *Conn, 1)
	go func() {
		c, err := ln.Accept(ctx)
		if err == nil {
			accepted <- c
		}
	}()
	cc, err := Dial(ctx, ep)
	require.NoError(t, err)
	defer func() { _ = cc.Close() }()
	var c *Conn
	select {
	case c = <-accepted:
	case <-ctx.Done():
		t.Fatal("not accepted")
	}
	defer func() { _ = c.Close() }()
	requireDeadPeerDetection(t, c.TCPConn)
}

// TestDetectDeadPeer_NotTCP: a connection that is not over TCP is left as it
// is, and TLS over TCP gets it.
func TestDetectDeadPeer_NotTCP(t *testing.T) {
	a, b := net.Pipe()
	defer func() { _ = a.Close(); _ = b.Close() }()
	DetectDeadPeer(a)
	DetectDeadPeer(nil)
	require.Nil(t, tcpConnOf(a))

	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = l.Close() }()
	go func() {
		if c, err := l.Accept(); err == nil {
			defer func() { _ = c.Close() }()
			time.Sleep(time.Second)
		}
	}()
	c, err := net.Dial("tcp", l.Addr().String())
	require.NoError(t, err)
	defer func() { _ = c.Close() }()
	wrapped := tls.Client(c, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // never handshaken
	require.Same(t, c, tcpConnOf(wrapped))
	require.Nil(t, tcpConnOf(wrapConn{c}), "a connection of the application is not looked into")
	DetectDeadPeer(wrapped)
	requireDeadPeerDetection(t, c.(*net.TCPConn))
}

type wrapConn struct{ net.Conn }

func (w wrapConn) NetConn() net.Conn { return w.Conn }

// TestListener_HandshakeShare: the peers of one source have an eighth of the
// handshakes. At it, their own oldest goes once it has been in the handshake
// for handshakeReclaimAge, not that of another source; with none that old the
// new connection is not admitted. At the limit of the listener the oldest of
// any source goes.
func TestListener_HandshakeShare(t *testing.T) {
	l := &Listener{pending: make(map[*net.TCPConn]pendingConn), maxPending: 2 * handshakeShareDivisor}
	srv, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = srv.Close() }()
	dial := func() *net.TCPConn {
		c, err := net.Dial("tcp", srv.Addr().String())
		require.NoError(t, err)
		s, err := srv.Accept()
		require.NoError(t, err)
		cleanup.Register(t, func() { _ = c.Close(); _ = s.Close() })
		return s.(*net.TCPConn)
	}
	t0 := time.Now()
	a1, a2, a3 := dial(), dial(), dial()
	require.True(t, l.admitLocked(a1, "a", t0))
	require.True(t, l.admitLocked(a2, "a", t0.Add(time.Millisecond)))
	require.Equal(t, 2, l.pendingOfLocked("a"))
	require.Equal(t, 0, l.pendingOfLocked("b"))

	// At its share of 2, with none old enough: a3 is not admitted.
	require.False(t, l.admitLocked(a3, "a", t0.Add(handshakeReclaimAge/2)))
	require.Len(t, l.pending, 2)
	// Later a1 is old enough and makes room for a3; a2 stays.
	require.True(t, l.admitLocked(a3, "a", t0.Add(handshakeReclaimAge+time.Millisecond)))
	require.NotContains(t, l.pending, a1)
	require.Contains(t, l.pending, a2)
	require.Contains(t, l.pending, a3)

	// At the limit of the listener (3) the oldest of any source goes.
	l.maxPending = 3
	b1, c1 := dial(), dial()
	require.True(t, l.admitLocked(b1, "b", t0.Add(2*handshakeReclaimAge)))
	require.Len(t, l.pending, 3)
	require.True(t, l.admitLocked(c1, "c", t0.Add(2*handshakeReclaimAge)))
	require.Len(t, l.pending, 3)
	require.NotContains(t, l.pending, a2) // the oldest
	require.Contains(t, l.pending, c1)

	require.False(t, l.dropOldestLocked("d", time.Time{}))      // none of that source
	require.False(t, l.dropOldestLocked("a", t0))               // none older than t0
	require.True(t, l.dropOldestLocked("a", t0.Add(time.Hour))) // a3
	require.Equal(t, 0, l.pendingOfLocked("a"))
}

// TestSourceOf: an IPv4 address, also mapped into IPv6; the /64 of an IPv6
// address, without its zone; one source for the others.
func TestSourceOf(t *testing.T) {
	for _, tt := range []struct {
		a    net.Addr
		want string
	}{
		{&net.TCPAddr{IP: net.IPv4(192, 0, 2, 7), Port: 1}, "192.0.2.7"},
		{&net.TCPAddr{IP: net.ParseIP("::ffff:192.0.2.7")}, "192.0.2.7"},
		{&net.TCPAddr{IP: net.ParseIP("2001:db8:1:2:3:4:5:6"), Zone: "en0"}, "2001:db8:1:2::/64"},
		{&net.UDPAddr{IP: net.ParseIP("2001:db8:1:2::9")}, "2001:db8:1:2::/64"},
		{&net.UDPAddr{IP: net.IPv4(10, 0, 0, 1)}, "10.0.0.1"},
		{nil, SourceUnknown},
		{(*net.TCPAddr)(nil), SourceUnknown},
		{(*net.UDPAddr)(nil), SourceUnknown},
		{&net.TCPAddr{IP: net.IPv4zero}, SourceUnknown},
		{&net.TCPAddr{}, SourceUnknown},
		{&net.UnixAddr{Name: "/tmp/x", Net: "unix"}, SourceUnknown},
		{addrString("198.51.100.3:4840"), "198.51.100.3"},
	} {
		require.Equal(t, tt.want, SourceOf(tt.a), "%v", tt.a)
	}
}

type addrString string

func (a addrString) Network() string { return "tcp" }
func (a addrString) String() string  { return string(a) }

// TestListener_HandshakeShareYoung: a source at its share whose handshakes
// are all younger than handshakeReclaimAge keeps them; its new connection is
// closed, and Accept reports it.
func TestListener_HandshakeShareYoung(t *testing.T) {
	ln, err := Listen(context.Background(), "opc.tcp://127.0.0.1:0", nil)
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()
	ln.maxPending = handshakeShareDivisor // a share of one
	accepted := make(chan error, 4)
	go func() {
		for {
			_, err := ln.Accept(context.Background())
			if err != nil && !errors.Is(err, errTooManyHandshakes) {
				return
			}
			accepted <- err
		}
	}()
	dial := func() net.Conn {
		c, err := net.Dial("tcp", ln.Addr().String())
		require.NoError(t, err)
		cleanup.Register(t, func() { _ = c.Close() })
		return c
	}
	first := dial()
	require.Eventually(t, func() bool {
		ln.mu.Lock()
		defer ln.mu.Unlock()
		return len(ln.pending) == 1
	}, 5*time.Second, 5*time.Millisecond)
	second := dial()
	require.ErrorIs(t, <-accepted, errTooManyHandshakes)
	_ = second.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err = second.Read(make([]byte, 1))
	var ne net.Error
	require.False(t, errors.As(err, &ne) && ne.Timeout(), "the new connection is closed: %v", err)
	// The first is still in the handshake, not closed.
	_ = first.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	_, err = first.Read(make([]byte, 1))
	require.ErrorAs(t, err, &ne)
	require.True(t, ne.Timeout(), "%v", err)
}

// TestListener_HandshakeShareClosed: a connection not admitted while nobody
// accepts ends the accept loop when the listener is closed.
func TestListener_HandshakeShareClosed(t *testing.T) {
	ln, err := Listen(context.Background(), "opc.tcp://127.0.0.1:0", nil)
	require.NoError(t, err)
	ln.maxPending = handshakeShareDivisor // a share of one
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _ = ln.Accept(ctx) // starts the accept loop; nobody accepts after this
	first, err := net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	defer func() { _ = first.Close() }()
	require.Eventually(t, func() bool {
		ln.mu.Lock()
		defer ln.mu.Unlock()
		return len(ln.pending) == 1
	}, 5*time.Second, 5*time.Millisecond)
	second, err := net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	defer func() { _ = second.Close() }()
	_ = second.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err = second.Read(make([]byte, 1))
	var ne net.Error
	require.False(t, errors.As(err, &ne) && ne.Timeout(), "the new connection is closed: %v", err)
	require.NoError(t, ln.Close())
}
