// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"sync"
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

// makeRoomLocked makes room for one more channel than the broker has. It
// returns the writer of the channel that goes, nil if there was room, and
// false if no channel can go. The caller holds c.mu.
func (c *channelBroker) makeRoomLocked(assigned map[*uasc.SecureChannel]bool) (*channelWriter, bool) {
	if c.maxChannels <= 0 || len(c.s) < c.maxChannels {
		return nil, true
	}
	var victim *channelWriter
	var victimID uint32
	for id, sc := range c.s {
		w := c.writers[sc]
		if !assigned[sc] && w != nil && (victim == nil || w.used.Load() < victim.used.Load()) {
			victim, victimID = w, id
		}
	}
	if victim == nil {
		return nil, false
	}
	// Its goroutine does the rest when the connection has ended.
	delete(c.s, victimID)
	c.logger.Warn("closing the oldest unused channel without a session: too many channels", "secure_channel_id", victimID, "max_connections", c.maxChannels)
	return victim, true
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

// used notes that the channel of w is used now.
func (w *channelWriter) touch() { w.used.Store(int64(time.Since(monoEpoch))) }

// httpConns keeps the connections of an HTTP server: it bounds them, and closes
// those whose TLS client certificate is not accepted any longer.
type httpConns struct {
	max   int
	check func([]*x509.Certificate) error
	// limits counts the connections refused and closed at max.
	limits *limitCounters

	mu    sync.Mutex
	conns map[net.Conn]httpConn
}

type httpConn struct {
	shaken  bool // the TLS handshake is done
	active  bool // has a request
	refused bool // is closed after its request
	since   time.Time
}

func newHTTPConns(limit int, check func([]*x509.Certificate) error) *httpConns {
	return &httpConns{max: limit, check: check, conns: make(map[net.Conn]httpConn)}
}

// state is the ConnState hook of the HTTP server.
func (h *httpConns) state(c net.Conn, state http.ConnState) {
	hit := numLimits
	defer func() { // after h.mu
		if hit != numLimits {
			h.limits.hit(hit, transportHTTPS, 1)
		}
	}()
	h.mu.Lock()
	defer h.mu.Unlock()
	hc, known := h.conns[c]
	switch state {
	case http.StateNew:
		if len(h.conns) >= h.max {
			victim := h.unusedLocked()
			hit = limConnectionEvicted
			if victim == nil {
				victim, hit = c, limConnectionRefused
			}
			h.closeLocked(victim)
			if victim == c {
				break
			}
		}
		h.conns[c] = httpConn{since: time.Now()}
	case http.StateActive, http.StateIdle:
		if !known {
			break
		}
		if hc.refused && state == http.StateIdle {
			h.closeLocked(c)
			break
		}
		h.conns[c] = httpConn{shaken: true, active: state == http.StateActive, refused: hc.refused, since: time.Now()}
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
	h.mu.Lock()
	defer h.mu.Unlock()
	hc, known := h.conns[c]
	switch {
	case !known:
	case hc.active:
		hc.refused = true
		h.conns[c] = hc
		time.AfterFunc(refusedDrainTimeout, func() { h.close(c) })
	default:
		h.closeLocked(c)
	}
}

func (h *httpConns) close(c net.Conn) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, known := h.conns[c]; known {
		h.closeLocked(c)
	}
}

// closeLocked closes c without the closing message of TLS, for which it would
// have to wait. The caller holds h.mu.
func (h *httpConns) closeLocked(c net.Conn) {
	delete(h.conns, c)
	if tc, ok := c.(*tls.Conn); ok {
		c = tc.NetConn()
	}
	_ = c.Close()
}

// unusedLocked returns the connection without a request for the longest time,
// nil if there is none. The caller holds h.mu.
func (h *httpConns) unusedLocked() net.Conn {
	var oldest net.Conn
	for c, hc := range h.conns {
		if !hc.active && (oldest == nil || hc.since.Before(h.conns[oldest].since)) {
			oldest = c
		}
	}
	return oldest
}
