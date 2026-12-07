// SPDX-License-Identifier: MIT

package uacp

import (
	"context"
	"crypto/tls"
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
// handshakes. While there is room every connection is admitted; when there is
// none, a source at its share makes room from its own handshakes, and another
// one from the source with the most of them.
func TestListener_HandshakeShare(t *testing.T) {
	l := &Listener{pending: make(map[*net.TCPConn]pendingConn), maxPending: 4}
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
	at := func(i int) time.Time { return t0.Add(time.Duration(i) * time.Millisecond) }
	a := []*net.TCPConn{dial(), dial(), dial(), dial()}
	for i, c := range a[:3] {
		l.admitLocked(c, "a", at(i)) // beyond its share of 1: there is room
	}
	b1 := dial()
	l.admitLocked(b1, "b", at(3))
	require.Len(t, l.pending, 4)
	require.Equal(t, 3, l.pendingOfLocked("a"))
	require.Equal(t, 0, l.pendingOfLocked("c"))

	// Full: a, at its share, makes room from its own oldest.
	l.admitLocked(a[3], "a", at(4))
	require.NotContains(t, l.pending, a[0])
	require.Contains(t, l.pending, b1)
	require.Len(t, l.pending, 4)

	// Full: c, below its share, takes the place of the oldest of a, the
	// source with the most.
	c1 := dial()
	l.admitLocked(c1, "c", at(5))
	require.NotContains(t, l.pending, a[1])
	require.Contains(t, l.pending, b1)
	require.Contains(t, l.pending, c1)

	// One each of a, b and c: a tie of the largest goes to the source whose
	// oldest is the oldest.
	l.dropOldestLocked("a")
	require.Equal(t, 1, l.pendingOfLocked("a"))
	require.Equal(t, "b", l.largestSourceLocked()) // b1 (3 ms) is older than a[3] and c1
	l.dropOldestLocked("d")                        // none of that source
	require.Len(t, l.pending, 3)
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
