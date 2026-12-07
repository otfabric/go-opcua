// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/otfabric/go-opcua/uasc"
)

// A source is where a client connects from: an IPv4 address (also one mapped
// into IPv6), the /64 prefix of an IPv6 address, or, for every client without
// a usable remote address, one source together (auditSource). The sessions and
// the connections of one source are bounded by a share of the limits of the
// server, so that one client, authenticated or not, cannot take them all.

const (
	// sourceShareDivisor makes the default share of a source: an eighth of
	// the limit, at least 1.
	sourceShareDivisor = 8
	// pendingReclaimAge is how long a session must have waited for its
	// ActivateSession before a CreateSession from another source may close it
	// to make room at WithMaxSessions. A client activates its session at
	// once; one that does not for this long is not about to.
	pendingReclaimAge = 10 * time.Second
	// channelReclaimAge is how long a channel without a session must have
	// been open before a connection from another source may close it to make
	// room at WithMaxConnections.
	channelReclaimAge = 10 * time.Second
)

// defaultSourceShare is the share of a source of the limit total: an eighth,
// at least 1.
func defaultSourceShare(total int) int {
	return max(1, total/sourceShareDivisor)
}

// WithMaxSessionsPerSource lowers how many sessions the clients of one source
// may have together, activated or not: an IPv4 address, the /64 prefix of an
// IPv6 address, or, for all clients without a usable remote address, one
// source together. A CreateSession beyond it closes the session of the same
// source that was created first and is not activated, or one whose channel is
// gone; without one it fails with Bad_TooManySessions
// (LimitSessionSourceRefused).
//
// The default is an eighth of WithMaxSessions, at least 1: 12 of the default
// 100. n must be at least 1 and below WithMaxSessions, or 1 when that is 1;
// other values are an error when the server is made: the share cannot be
// raised to the limit or turned off.
func WithMaxSessionsPerSource(n int) Option {
	return func(s *serverConfig) error {
		if n < 1 {
			return fmt.Errorf("server: WithMaxSessionsPerSource: %d, want at least 1", n)
		}
		s.maxSessionsPerSource = n
		return nil
	}
}

// WithMaxConnectionsPerSource lowers how many connections the clients of one
// source may have together, of each kind that WithMaxConnections limits. A
// connection beyond it closes the connection of the same source without a
// session that has been unused longest; without one it is refused, on
// opc.tcp and opc.wss with Bad_TcpServerTooBusy, before its OpenSecureChannel
// is read (LimitConnectionSourceRefused).
//
// The default is an eighth of WithMaxConnections, at least 1: 125 of the
// default 1000. n must be at least 1 and below WithMaxConnections, or 1 when
// that is 1; other values are an error when the server is made.
func WithMaxConnectionsPerSource(n int) Option {
	return func(s *serverConfig) error {
		if n < 1 {
			return fmt.Errorf("server: WithMaxConnectionsPerSource: %d, want at least 1", n)
		}
		s.maxConnectionsPerSource = n
		return nil
	}
}

// checkSourceShares reports an error for a share of a source that is not
// below its limit.
func (s *serverConfig) checkSourceShares() error {
	if n, total := s.maxSessionsPerSource, s.sessionLimit(); n > 0 && !shareBelow(n, total) {
		return fmt.Errorf("server: WithMaxSessionsPerSource: %d sessions for a source of %d, want 1 to %d", n, total, max(1, total-1))
	}
	if n, total := s.maxConnectionsPerSource, s.connectionLimit(); n > 0 && !shareBelow(n, total) {
		return fmt.Errorf("server: WithMaxConnectionsPerSource: %d connections for a source of %d, want 1 to %d", n, total, max(1, total-1))
	}
	return nil
}

// shareBelow reports whether a share n of the limit total is below it, or 1
// of a limit of 1.
func shareBelow(n, total int) bool {
	return n >= 1 && (n < total || n == 1)
}

// sessionSourceShare is the share of a source of the sessions.
func (s *serverConfig) sessionSourceShare() int {
	if s.maxSessionsPerSource > 0 {
		return s.maxSessionsPerSource
	}
	return defaultSourceShare(s.sessionLimit())
}

// connectionSourceShare is the share of a source of the connections.
func (s *serverConfig) connectionSourceShare() int {
	if s.maxConnectionsPerSource > 0 {
		return s.maxConnectionsPerSource
	}
	return defaultSourceShare(s.connectionLimit())
}

// requestRemoteKey is the context key of the remote address of a request on
// a virtual channel (opc.https, UA JSON over opc.wss), whose clients share
// the channel.
type requestRemoteKey struct{}

// withRequestRemote returns ctx with the remote address of its request.
func withRequestRemote(ctx context.Context, remote string) context.Context {
	return context.WithValue(ctx, requestRemoteKey{}, remote)
}

// requestSource returns the source of the client of the request ctx on sc:
// that of the address of the request on a virtual channel, else that of the
// channel.
func requestSource(ctx context.Context, sc *uasc.SecureChannel) string {
	if remote, ok := ctx.Value(requestRemoteKey{}).(string); ok {
		return sourceOfString(remote)
	}
	return auditSource(remoteAddrOf(sc))
}

// sourceOfString returns the source of the address "host:port" or "host".
func sourceOfString(remote string) string {
	if ap, err := netip.ParseAddrPort(remote); err == nil {
		return auditSource(net.TCPAddrFromAddrPort(ap))
	}
	if ip, err := netip.ParseAddr(remote); err == nil {
		return auditSource(net.TCPAddrFromAddrPort(netip.AddrPortFrom(ip, 0)))
	}
	return auditSourceUnknown
}
