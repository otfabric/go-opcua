// SPDX-License-Identifier: MIT

package udp

import "syscall"

// soReusePort is SO_REUSEPORT, which package syscall does not define for
// Linux.
const soReusePort = 0xf

// IP_MULTICAST_ALL (Linux 2.6.31) and IPV6_MULTICAST_ALL (Linux 4.20), which
// package syscall does not define.
const (
	ipMulticastAll   = 49
	ipv6MulticastAll = 29
)

// joinedGroupsOnly limits the multicast datagrams of a socket to the groups it
// joined itself. The default of Linux delivers to a socket bound to the wildcard
// address the datagrams of every group that any socket of the host joined on the
// interface, if the port is the same: a membership belongs to the interface, and
// the socket only filters by it with these options at 0 (ip(7)). Two connections
// with different groups and one port would receive the messages of both, and one
// with a broadcast or a wildcard address those of the groups of others. Best
// effort: the option of the other address family fails, and so do both where the
// system has neither.
func joinedGroupsOnly(fd uintptr) {
	_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, ipMulticastAll, 0)
	_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, ipv6MulticastAll, 0)
}

func setIPv4Option(fd, opt, v int) error {
	return syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, opt, v)
}
