// SPDX-License-Identifier: MIT

package uacp

import (
	"crypto/tls"
	"net"
	"net/netip"
	"time"
)

// A peer that is gone without closing its connection (a power loss, a cable
// pulled, a NAT that forgot the connection) is detected within a bound, so
// that what its connection holds is freed: TCP keep-alive probes find it on
// an idle connection, and TCP_USER_TIMEOUT, where the platform has it, on one
// with data that the peer does not acknowledge. These are limits of this
// library.
const (
	// KeepAliveIdle is how long a connection is idle before the first
	// keep-alive probe, KeepAliveInterval the time between probes, and
	// KeepAliveCount how many go unanswered before the connection is closed:
	// about 30 s in all.
	KeepAliveIdle     = 15 * time.Second
	KeepAliveInterval = 5 * time.Second
	KeepAliveCount    = 3
	// UserTimeout is how long data may stay unacknowledged before the
	// connection is closed (TCP_USER_TIMEOUT, Linux).
	UserTimeout = KeepAliveIdle + KeepAliveCount*KeepAliveInterval
)

// keepAliveConfig is the keep-alive of the connections of this library.
var keepAliveConfig = net.KeepAliveConfig{
	Enable:   true,
	Idle:     KeepAliveIdle,
	Interval: KeepAliveInterval,
	Count:    KeepAliveCount,
}

// DetectDeadPeer sets the keep-alive and the user timeout of this library on
// c, a TCP connection or a connection over one (TLS). It does nothing for
// other connections. Errors of the platform are ignored: the connection is
// usable without.
func DetectDeadPeer(c net.Conn) {
	tc := tcpConnOf(c)
	if tc == nil {
		return
	}
	_ = tc.SetKeepAliveConfig(keepAliveConfig)
	setUserTimeout(tc, UserTimeout)
}

// tcpConnOf returns the TCP connection under c, a TCP connection or TLS over
// one, nil for another connection. Only types of the standard library are
// looked into: no method of a connection of the application is called.
func tcpConnOf(c net.Conn) *net.TCPConn {
	if t, ok := c.(*tls.Conn); ok {
		c = t.NetConn()
	}
	tc, _ := c.(*net.TCPConn)
	return tc
}

// SourceUnknown is the source of every peer without a usable address
// (SourceOf).
const SourceUnknown = "unknown"

// SourceOf returns where a peer at a connects from, for the limits of each
// source: an IPv4 address (also one mapped into IPv6), the /64 prefix of an
// IPv6 address, and SourceUnknown for an address that is missing or not an
// IP address.
func SourceOf(a net.Addr) string {
	var ip netip.Addr
	switch v := a.(type) {
	case nil:
		return SourceUnknown
	case *net.TCPAddr:
		if v == nil {
			return SourceUnknown
		}
		ip, _ = netip.AddrFromSlice(v.IP)
	case *net.UDPAddr:
		if v == nil {
			return SourceUnknown
		}
		ip, _ = netip.AddrFromSlice(v.IP)
	default:
		ap, err := netip.ParseAddrPort(a.String())
		if err != nil {
			return SourceUnknown
		}
		ip = ap.Addr()
	}
	ip = ip.Unmap().WithZone("")
	switch {
	case !ip.IsValid() || ip.IsUnspecified():
		return SourceUnknown
	case ip.Is4():
		return ip.String()
	}
	p, _ := ip.Prefix(64)
	return p.String()
}
