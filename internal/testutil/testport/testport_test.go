// SPDX-License-Identifier: MIT

package testport

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
)

func TestUDP(t *testing.T) {
	seen := map[int]bool{}
	for range 50 {
		p := UDP(t)
		require.GreaterOrEqual(t, p, lowPort)
		require.Less(t, p, highPort)
		require.False(t, seen[p], "port %d handed out twice", p)
		seen[p] = true
		c, err := net.ListenPacket("udp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(p)))
		require.NoError(t, err)
		require.NoError(t, c.Close())
	}

	// A bound port is not free.
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = c.Close() }()
	require.False(t, freeUDP(c.LocalAddr().(*net.UDPAddr).Port))
}

func TestTCP(t *testing.T) {
	p := TCP(t)
	require.GreaterOrEqual(t, p, lowPort)
	require.Less(t, p, highPort)
	l, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(p)))
	require.NoError(t, err)
	defer func() { _ = l.Close() }()
	require.False(t, freeTCP(p))
	require.NotEqual(t, p, UDP(t), "no number twice")
}

// TestReserve: a port that a test has is not given to another process until
// that test ends, or its process left the reservation behind long ago.
func TestReserve(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ports")
	t.Run("a test", func(t *testing.T) {
		require.True(t, reserve(t, dir, 20001))
		require.False(t, reserve(t, dir, 20001), "another process has it")
		require.True(t, reserve(t, dir, 20002))
		old := time.Now().Add(-2 * staleAfter)
		require.NoError(t, os.Chtimes(filepath.Join(dir, "20002"), old, old))
		require.True(t, reserve(t, dir, 20002), "left behind")
	})
	require.True(t, reserve(t, dir, 20001), "the test has ended")
	require.True(t, reserve(t, filepath.Join(dir, "20001", "no directory"), 20001), "nothing is reserved")

	_, err := os.Stat(filepath.Join(reservations, strconv.Itoa(TCP(t))))
	require.NoError(t, err)
}

func TestFreeOnIPv6Wildcard(t *testing.T) {
	// A port held only on the IPv6 wildcard is not free: a dual-stack bind
	// of it fails.
	c, err := net.ListenPacket("udp6", "[::]:0")
	if err != nil {
		t.Skipf("no IPv6: %v", err)
	}
	defer func() { _ = c.Close() }()
	require.False(t, freeUDP(c.LocalAddr().(*net.UDPAddr).Port))

	l, err := net.Listen("tcp6", "[::]:0")
	require.NoError(t, err)
	defer func() { _ = l.Close() }()
	require.False(t, freeTCP(l.Addr().(*net.TCPAddr).Port))
}

func TestBindUDP(t *testing.T) {
	// The first port is taken between hand-out and bind: BindUDP moves on.
	var conns []net.PacketConn
	cleanup.Register(t, func() {
		for _, c := range conns {
			_ = c.Close()
		}
	})
	attempts := 0
	p := BindUDP(t, func(port int) error {
		attempts++
		if attempts == 1 {
			return &net.OpError{Op: "listen", Net: "udp", Err: os.NewSyscallError("bind", syscall.EADDRINUSE)}
		}
		c, err := net.ListenPacket("udp", net.JoinHostPort("", strconv.Itoa(port)))
		if err != nil {
			return err
		}
		conns = append(conns, c)
		return nil
	})
	require.Equal(t, 2, attempts)
	require.Equal(t, p, conns[0].LocalAddr().(*net.UDPAddr).Port)
}

func TestBindTCP(t *testing.T) {
	var l net.Listener
	p := BindTCP(t, func(port int) error {
		var err error
		l, err = net.Listen("tcp", net.JoinHostPort("", strconv.Itoa(port)))
		return err
	})
	defer func() { _ = l.Close() }()
	require.Equal(t, p, l.Addr().(*net.TCPAddr).Port)
}

func TestEphemeral(t *testing.T) {
	lo, hi := ephemeralLow, ephemeralHigh
	cleanup.Register(t, func() { ephemeralLow, ephemeralHigh = lo, hi })
	ephemeralLow, ephemeralHigh = 25000, 40000
	require.True(t, ephemeral(25000))
	require.False(t, ephemeral(24999))
	ephemeralLow, ephemeralHigh = 1024, 65535 // covers the range: nothing excluded
	require.False(t, ephemeral(25000))
}
