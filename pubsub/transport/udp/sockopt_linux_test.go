// SPDX-License-Identifier: MIT

package udp

import (
	"context"
	"fmt"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/pubsub/transport"
)

// TestMulticastAllOff: the receiving sockets of a multicast, a broadcast and a
// wildcard address have IP_MULTICAST_ALL at 0.
func TestMulticastAllOff(t *testing.T) {
	for _, host := range []string{"239.255.42.97", "255.255.255.255", ""} {
		c, err := Open(context.Background(), transport.Config{URL: fmt.Sprintf("opc.udp://%s:%d", host, freePort(t))})
		require.NoError(t, err)
		cleanup.Register(t, func() { _ = c.Close() })
		if _, err := c.Subscribe(context.Background(), "", 0, func(*transport.Message) {}); err != nil {
			t.Logf("%q: %v", host, err) // no multicast route on this host
			continue
		}
		rc, err := c.recv.SyscallConn()
		require.NoError(t, err)
		var v int
		var serr error
		require.NoError(t, rc.Control(func(fd uintptr) { v, serr = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_IP, ipMulticastAll) }))
		require.NoError(t, serr, host)
		require.Zero(t, v, host)
	}
}
