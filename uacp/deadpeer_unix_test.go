// SPDX-License-Identifier: MIT

//go:build linux || darwin

package uacp

import (
	"net"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// requireDeadPeerDetection reads the options of c back from the socket.
func requireDeadPeerDetection(t *testing.T, c *net.TCPConn) {
	t.Helper()
	rc, err := c.SyscallConn()
	require.NoError(t, err)
	get := func(level, opt int) int {
		var v int
		var gerr error
		require.NoError(t, rc.Control(func(fd uintptr) { v, gerr = unix.GetsockoptInt(int(fd), level, opt) }))
		require.NoError(t, gerr)
		return v
	}
	require.NotZero(t, get(unix.SOL_SOCKET, unix.SO_KEEPALIVE))
	require.Equal(t, int(KeepAliveIdle.Seconds()), get(unix.IPPROTO_TCP, keepIdleOption))
	require.Equal(t, int(KeepAliveInterval.Seconds()), get(unix.IPPROTO_TCP, unix.TCP_KEEPINTVL))
	require.Equal(t, KeepAliveCount, get(unix.IPPROTO_TCP, unix.TCP_KEEPCNT))
	if runtime.GOOS == "linux" {
		require.Equal(t, int(UserTimeout.Milliseconds()), get(unix.IPPROTO_TCP, userTimeoutOption))
	}
}
