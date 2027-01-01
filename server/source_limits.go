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
// a usable remote address, one source together (auditSource). What the clients
// of one source may have together is bounded by a share of the limits of the
// server: its sessions and connections, and what its sessions make the server
// keep, their subscriptions, monitored items, continuation points and file
// handles. A subscription counts for the source of its session, also once
// that session has ended.

const (
	// sourceShareDivisor makes the default share of a source: an eighth of
	// the limit, at least 1.
	sourceShareDivisor = 8
	// workShareDivisor makes the default share of a source of what its
	// sessions keep: a quarter of the limit, which has room for all that one
	// session may have with the default limits.
	workShareDivisor = 4
	// minSharedLimit is the smallest such limit that has a share by default:
	// the parts of a smaller one are less than an ordinary client uses.
	minSharedLimit = 8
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

// workShare is the default share of a source of the limit total of what its
// sessions keep, of which one session may have perSession: a quarter, or what
// one session may have if that is more, up to half. A total below
// minSharedLimit has none: total itself.
func workShare(total, perSession int64) int64 {
	if total < minSharedLimit {
		return total
	}
	return max(total/workShareDivisor, min(perSession, total-total/2))
}

// shareOr is the share n of an option, or def when it was not set, at most
// total: a share of the total or more bounds nothing.
func shareOr(n, def, total int64) int64 {
	if n > 0 {
		def = n
	}
	return min(def, total)
}

// WithMaxSubscriptionsPerSource sets how many subscriptions the clients of one
// source may have together: an IPv4 address, the /64 prefix of an IPv6
// address, or, for all clients without a usable remote address, one source
// together. A subscription counts for the source of the client that created
// its session, also after that session was closed without deleting it, until
// it is deleted, its lifetime expires or TransferSubscriptions moves it to a
// session of another source. CreateSubscription beyond it, and the
// TransferResult of a subscription of another source, is
// Bad_TooManySubscriptions (LimitSubscriptionSourceRefused).
//
// The default is a quarter of WithMaxSubscriptions, 256 of the default 1024,
// or WithMaxSubscriptionsPerSession if that is more, up to half of
// WithMaxSubscriptions; a server with WithMaxSubscriptions below 8 has no
// share. Raise it when many clients come from one address (a gateway, address
// translation, tests on 127.0.0.1); WithMaxSubscriptions or more lifts it. A
// value below 1 is an error.
func WithMaxSubscriptionsPerSource(n int) Option {
	return func(s *serverConfig) error {
		if n < 1 {
			return fmt.Errorf("server: WithMaxSubscriptionsPerSource: %d, want at least 1", n)
		}
		s.maxSubscriptionsPerSource = n
		return nil
	}
}

// WithMaxMonitoredItemsPerSource sets how many monitored items the
// subscriptions of one source (WithMaxSubscriptionsPerSource) may have
// together. CreateMonitoredItems answers Bad_TooManyMonitoredItems for the
// items beyond it (LimitMonitoredItemSourceRefused); a subscription of another
// source whose items do not fit is not transferred
// (Bad_TooManySubscriptions).
//
// The default is a quarter of WithMaxMonitoredItems, 25000 of the default
// 100000, or WithMaxMonitoredItemsPerSession if that is more, up to half of
// WithMaxMonitoredItems; a server with WithMaxMonitoredItems below 8 has no
// share. WithMaxMonitoredItems or more lifts it. A value below 1 is an error.
func WithMaxMonitoredItemsPerSource(n int) Option {
	return func(s *serverConfig) error {
		if n < 1 {
			return fmt.Errorf("server: WithMaxMonitoredItemsPerSource: %d, want at least 1", n)
		}
		s.maxMonitoredItemsPerSource = n
		return nil
	}
}

// WithMaxContinuationPointBytesPerSource sets about how many bytes of memory
// the Browse and Query continuation points of the sessions of one source
// (WithMaxSessionsPerSource) may hold together. A new point that does not fit
// is refused as WithMaxContinuationPointBytes describes
// (LimitContinuationPointSourceRefused).
//
// The default is a quarter of WithMaxContinuationPointBytes, 32 MiB of the
// default 128 MiB, or what one session may hold (twice
// WithMaxContinuationPointBytesPerSession) if that is more, up to half of
// WithMaxContinuationPointBytes. WithMaxContinuationPointBytes or more lifts
// it. A value below 1 is an error.
func WithMaxContinuationPointBytesPerSource(n int) Option {
	return func(s *serverConfig) error {
		if n < 1 {
			return fmt.Errorf("server: WithMaxContinuationPointBytesPerSource: %d, want at least 1", n)
		}
		s.maxContinuationPointBytesPerSource = n
		return nil
	}
}

// WithMaxQueuedBytesPerSource sets about how many bytes of WithMaxQueuedBytes
// the subscriptions of one source (WithMaxSubscriptionsPerSource) may hold
// together, beside the part that each subscription may always use. Beyond it
// the server treats that source as it treats all when WithMaxQueuedBytes is
// used up: its queues overflow, its CreateSubscription and CreateMonitoredItems
// are Bad_OutOfMemory (LimitAdmissionSourceRefused), its
// NotificationMessages are smaller, and a subscription of another source is
// not transferred to it. Messages kept for Republish are kept as before.
//
// The default is a quarter of WithMaxQueuedBytes, 768 MiB of the default
// 3 GiB, or what the queues of one session may hold (80 bytes for each field
// of WithMaxQueuedPerSession) if that is more, up to half of
// WithMaxQueuedBytes. WithMaxQueuedBytes or more lifts it. A value below 1 is
// an error.
func WithMaxQueuedBytesPerSource(n int64) Option {
	return func(s *serverConfig) error {
		if n < 1 {
			return fmt.Errorf("server: WithMaxQueuedBytesPerSource: %d, want at least 1", n)
		}
		s.maxQueuedBytesPerSource = n
		return nil
	}
}

// subscriptionsPerSourceLimit is the limit of WithMaxSubscriptionsPerSource.
func (s *serverConfig) subscriptionsPerSourceLimit() int {
	total := int64(s.subscriptionLimit())
	return int(shareOr(int64(s.maxSubscriptionsPerSource), workShare(total, int64(s.subscriptionsPerSessionLimit())), total))
}

// monitoredItemsPerSourceLimit is the limit of WithMaxMonitoredItemsPerSource.
func (s *serverConfig) monitoredItemsPerSourceLimit() int {
	total := int64(s.monitoredItemLimit())
	return int(shareOr(int64(s.maxMonitoredItemsPerSource), workShare(total, int64(s.monitoredItemsPerSessionLimit())), total))
}

// continuationPointBytesPerSource is the limit of
// WithMaxContinuationPointBytesPerSource.
func (s *serverConfig) continuationPointBytesPerSource() int64 {
	total := s.continuationPointBytes()
	return shareOr(int64(s.maxContinuationPointBytesPerSource), workShare(total, 2*s.continuationPointBytesPerSession()), total)
}

// queuedBytesPerSource is the limit of WithMaxQueuedBytesPerSource.
func (s *serverConfig) queuedBytesPerSource() int64 {
	total := s.queuedBytesLimit()
	return shareOr(s.maxQueuedBytesPerSource, workShare(total, s.queueBudget()*poolBytesPerField), total)
}

// fileHandlesPerSource is the share of a source of the max handles of a file:
// n of FileConfig.MaxHandlesPerSource, a quarter of max by default.
func fileHandlesPerSource(n, max int) int {
	return int(shareOr(int64(n), workShare(int64(max), 0), int64(max)))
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

// sourceOf is the source of the client that created sess, which what the
// session has counts for.
func sourceOf(sess *session) string {
	if sess == nil {
		return ""
	}
	return sess.source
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
