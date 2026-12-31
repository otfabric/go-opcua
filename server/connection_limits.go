// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uacp"
	"github.com/otfabric/go-opcua/uasc"
)

// defaultMaxConnections is the default of WithMaxConnections.
const defaultMaxConnections = 1000

// WithMaxConnections limits the connections the server keeps, of each of
// three kinds: the SecureChannels of opc.tcp, opc.wss and reverse connections
// together, the connections of opc.https, and those of opcua+uajson.
//
// At the limit a new connection takes the place of the one that has been
// unused longest and is not needed: "To protect against misbehaving Clients
// and denial of service attacks, the Server shall close the oldest unused
// SecureChannel that has no Session assigned before reaching the maximum
// number of supported SecureChannels" (OPC 10000-4 §5.6.2.1); on opc.https and
// opcua+uajson a connection without a request. Without one the new connection
// is refused, on opc.tcp and opc.wss with Bad_TcpServerTooBusy.
//
// The default is 1000. Zero or a negative value selects the default. A limit
// below that of the sessions (WithMaxSessions) keeps clients out that could
// have one.
func WithMaxConnections(n int) Option {
	return func(s *serverConfig) error {
		s.maxConnections = n
		return nil
	}
}

// connectionLimit is the limit of WithMaxConnections.
func (s *serverConfig) connectionLimit() int {
	if s.maxConnections <= 0 {
		return defaultMaxConnections
	}
	return s.maxConnections
}

// assignedChannels returns the channels that have a session.
func (sb *sessionBroker) assignedChannels() map[*uasc.SecureChannel]bool {
	sb.mu.Lock()
	defer sb.mu.Unlock()
	m := make(map[*uasc.SecureChannel]bool, len(sb.s))
	for _, s := range sb.s {
		m[s.channel.Load()] = true
	}
	return m
}

// makeRoomLocked makes room for one more channel than the broker has, of a
// connection from source opened at now. It returns the writer of the channel
// that goes and its SecureChannelId, nil if there was room, and false if no
// channel can go; ofSource reports that the share of the source was the
// limit.
//
// A source with as many channels as its share (sourceShare) makes room from
// its own channels only. At maxChannels the channel that goes is one of the
// source, or one of another source that has been open for channelReclaimAge,
// so that the connections of one source cannot close those of others as they
// open. Only a channel without a session goes, the one unused longest. The
// caller holds c.mu.
func (c *channelBroker) makeRoomLocked(assigned map[*uasc.SecureChannel]bool, source string, now time.Time) (victim *channelWriter, victimID uint32, room, ofSource bool) {
	if c.sourceShare > 0 {
		n := 0
		for _, sc := range c.s {
			if w := c.writers[sc]; w != nil && w.source == source {
				n++
			}
		}
		if n >= c.sourceShare {
			victim, victimID = c.unusedLocked(assigned, func(w *channelWriter) bool { return w.source == source })
			if victim == nil {
				return nil, 0, false, true
			}
			delete(c.s, victimID)
			return victim, victimID, true, false
		}
	}
	if c.maxChannels <= 0 || len(c.s) < c.maxChannels {
		return nil, 0, true, false
	}
	victim, victimID = c.unusedLocked(assigned, func(w *channelWriter) bool {
		return w.source == source || now.Sub(w.opened) >= channelReclaimAge
	})
	if victim == nil {
		return nil, 0, false, false
	}
	// Its goroutine does the rest when the connection has ended.
	delete(c.s, victimID)
	return victim, victimID, true, false
}

// unusedLocked returns the writer of the channel without a session that may
// go and has been unused longest, and its SecureChannelId; nil for none. The
// caller holds c.mu.
func (c *channelBroker) unusedLocked(assigned map[*uasc.SecureChannel]bool, may func(*channelWriter) bool) (*channelWriter, uint32) {
	var victim *channelWriter
	var victimID uint32
	for id, sc := range c.s {
		w := c.writers[sc]
		if !assigned[sc] && w != nil && may(w) && (victim == nil || w.used.Load() < victim.used.Load()) {
			victim, victimID = w, id
		}
	}
	return victim, victimID
}

const (
	// refusedTimeout is how long a refused connection stays for the client to read
	// why, and maxRefusing how many do at the same time.
	refusedTimeout = time.Second
	maxRefusing    = 64
)

// refuseBusy refuses conn with Bad_TcpServerTooBusy. The client can be about to send
// what opens the channel: closing a connection that has received something nobody read
// resets it, and the client may not get the Error message then. So what comes is read,
// and thrown away, until the client has closed the connection or the time is over.
func (c *channelBroker) refuseBusy(ctx context.Context, conn *uacp.Conn) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(refusedTimeout))
	conn.SendError(ua.StatusBadTCPServerTooBusy)
	defer c.refusing.Add(-1)
	if c.refusing.Add(1) > maxRefusing {
		return
	}
	defer context.AfterFunc(ctx, func() { _ = conn.Close() })()
	for {
		if _, err := conn.Receive(); err != nil {
			return
		}
	}
}

// channelUses counts the uses of all channels: their order, which a clock does
// not give for two within one of its ticks.
var channelUses atomic.Int64

// touch notes that the channel of w is used now.
func (w *channelWriter) touch() { w.used.Store(channelUses.Add(1)) }

// httpConns keeps the connections of an HTTP server: it bounds them, and closes
// those whose TLS client certificate is not accepted any longer.
type httpConns struct {
	max int
	// share is how many connections one source may have
	// (WithMaxConnectionsPerSource), 0 for no share.
	share int
	check func([]*x509.Certificate) error
	// limits counts the connections refused and closed at max.
	limits *limitCounters
	// clock times refusedDrainTimeout: the system clock, another in tests.
	clock Clock

	mu    sync.Mutex
	conns map[net.Conn]httpConn
}

type httpConn struct {
	shaken  bool // the TLS handshake is done
	active  bool // has a request
	refused bool // is closed after its request
	since   time.Time
	// source is the source of the connection (auditSource), opened when it
	// came.
	source string
	opened time.Time
}

func newHTTPConns(limit, share int, check func([]*x509.Certificate) error) *httpConns {
	return &httpConns{max: limit, share: share, check: check, clock: systemClock{}, conns: make(map[net.Conn]httpConn)}
}

// state is the ConnState hook of the HTTP server.
func (h *httpConns) state(c net.Conn, state http.ConnState) {
	hit := numLimits
	defer func() { // after h.mu
		if hit != numLimits {
			h.limits.hit(hit, transportHTTPS, 1)
		}
	}()
	// The connection is asked and closed without h.mu.
	var source string
	if state == http.StateNew {
		source = auditSource(c.RemoteAddr())
	}
	var shut []net.Conn
	defer func() { closeConns(shut) }()
	h.mu.Lock()
	defer h.mu.Unlock()
	hc, known := h.conns[c]
	switch state {
	case http.StateNew:
		now := time.Now()
		// As makeRoomLocked of the channels: a source at its share makes
		// room from its own connections, and at max a connection of another
		// source goes only once it has been open for channelReclaimAge.
		full, refused, may := false, limConnectionRefused, func(hc httpConn) bool {
			return hc.source == source || now.Sub(hc.opened) >= channelReclaimAge
		}
		if h.share > 0 && h.ofSourceLocked(source) >= h.share {
			full, refused, may = true, limConnectionSourceRefused, func(hc httpConn) bool { return hc.source == source }
		} else if len(h.conns) >= h.max {
			full = true
		}
		if full {
			victim := h.unusedLocked(may)
			hit = limConnectionEvicted
			if victim == nil {
				victim, hit = c, refused
			}
			shut = append(shut, h.dropLocked(victim))
			if victim == c {
				break
			}
		}
		h.conns[c] = httpConn{since: now, source: source, opened: now}
	case http.StateActive, http.StateIdle:
		if !known {
			break
		}
		if hc.refused && state == http.StateIdle {
			shut = append(shut, h.dropLocked(c))
			break
		}
		h.conns[c] = httpConn{shaken: true, active: state == http.StateActive, refused: hc.refused, since: time.Now(), source: hc.source, opened: hc.opened}
	default: // closed, or no longer of the HTTP server
		delete(h.conns, c)
	}
}

// count returns the number of connections.
func (h *httpConns) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.conns)
}

// recheck validates the TLS client certificates again and closes the connections
// that are not accepted any longer, those with a request once it is answered or
// refusedDrainTimeout has passed.
func (h *httpConns) recheck() {
	h.mu.Lock()
	conns := make([]*tls.Conn, 0, len(h.conns))
	for c, hc := range h.conns {
		if tc, ok := c.(*tls.Conn); ok && hc.shaken { // without, its state is not known
			conns = append(conns, tc)
		}
	}
	h.mu.Unlock()
	for _, c := range conns {
		if h.check(c.ConnectionState().PeerCertificates) != nil {
			h.refuse(c)
		}
	}
}

// refuse closes c, after its request if it has one.
func (h *httpConns) refuse(c net.Conn) {
	var shut []net.Conn
	drain := false
	defer func() { // after h.mu
		closeConns(shut)
		if drain {
			h.clock.AfterFunc(refusedDrainTimeout, func() { h.close(c) })
		}
	}()
	h.mu.Lock()
	defer h.mu.Unlock()
	hc, known := h.conns[c]
	switch {
	case !known:
	case hc.active:
		hc.refused = true
		h.conns[c] = hc
		drain = true
	default:
		shut = append(shut, h.dropLocked(c))
	}
}

func (h *httpConns) close(c net.Conn) {
	h.mu.Lock()
	_, known := h.conns[c]
	delete(h.conns, c)
	h.mu.Unlock()
	if known {
		closeConns([]net.Conn{c})
	}
}

// dropLocked forgets c and returns it, for the caller to close once it
// released h.mu (closeConns). The caller holds h.mu.
func (h *httpConns) dropLocked(c net.Conn) net.Conn {
	delete(h.conns, c)
	return c
}

// closeConns closes conns without the closing message of TLS, for which it
// would have to wait. It is called without h.mu.
func closeConns(conns []net.Conn) {
	for _, c := range conns {
		if tc, ok := c.(*tls.Conn); ok {
			c = tc.NetConn()
		}
		_ = c.Close()
	}
}

// ofSourceLocked returns how many connections source has. The caller holds
// h.mu.
func (h *httpConns) ofSourceLocked(source string) int {
	n := 0
	for _, hc := range h.conns {
		if hc.source == source {
			n++
		}
	}
	return n
}

// unusedLocked returns the connection without a request for the longest time
// that may go, nil if there is none. The caller holds h.mu.
func (h *httpConns) unusedLocked(may func(httpConn) bool) net.Conn {
	var oldest net.Conn
	for c, hc := range h.conns {
		if !hc.active && may(hc) && (oldest == nil || hc.since.Before(h.conns[oldest].since)) {
			oldest = c
		}
	}
	return oldest
}
