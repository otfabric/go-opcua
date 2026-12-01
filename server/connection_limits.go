// SPDX-License-Identifier: MIT

package server

import (
	"context"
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

// httpConns bounds the connections of an HTTP server.
type httpConns struct {
	max int

	mu    sync.Mutex
	conns map[net.Conn]httpConn
}

type httpConn struct {
	active bool // has a request
	since  time.Time
}

// state is the ConnState hook of the HTTP server.
func (h *httpConns) state(c net.Conn, state http.ConnState) {
	h.mu.Lock()
	defer h.mu.Unlock()
	switch state {
	case http.StateNew:
		if len(h.conns) >= h.max {
			victim := h.unusedLocked()
			if victim == nil {
				victim = c
			}
			delete(h.conns, victim)
			// Not here: closing a TLS connection sends a message.
			go func() { _ = victim.Close() }()
			if victim == c {
				return
			}
		}
		h.conns[c] = httpConn{since: time.Now()}
	case http.StateActive, http.StateIdle:
		if _, ok := h.conns[c]; ok {
			h.conns[c] = httpConn{active: state == http.StateActive, since: time.Now()}
		}
	default: // closed, or no longer of the HTTP server
		delete(h.conns, c)
	}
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
