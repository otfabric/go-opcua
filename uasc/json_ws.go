// SPDX-License-Identifier: MIT

package uasc

import (
	"context"
	"encoding/json"
	stderrors "errors"
	"fmt"
	"log/slog"
	"strconv"
	"sync"
	"time"

	"github.com/otfabric/go-opcua/internal/callback"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/internal/receipt"
	"github.com/otfabric/go-opcua/internal/websocket"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uacp"
)

// NewWebSocketJSONChannel returns a client channel to an opc.wss endpoint
// with the transport profile wss-uajson (Part 6 §7.5.2). There is no secure
// conversation: every request is a JSON message sent over a TLS secured
// WebSocket with the sub-protocol opcua+uajson, which dialer opens with its
// TLSConfig.
//
// The channel has one WebSocket, opened by the first request, and it stands
// for the channel as the TCP connection of a secure conversation does: a
// session activated on the channel stays on that WebSocket. Several requests
// may wait for their responses on it at the same time, so a Publish request
// that waits for a notification holds up no other request at a server that
// serves the requests of a WebSocket concurrently. Each response names its
// request with the RequestHandle of its ResponseHeader (Part 4 §7.33). A
// server that serves the requests of a WebSocket one after the other answers
// a request sent behind a waiting Publish only after that Publish.
//
// Up to 64 requests wait for their responses at the same time; the others
// wait for one of them to end. A request given up, by its context or its
// timeout, keeps its RequestHandle until its response comes, so that the
// response cannot be taken for that of a later request with the same
// handle. When the WebSocket ends, the requests waiting on it fail as on a
// closed TCP connection, errCh receives the loss, and the channel takes no
// other request: the client recovers with a new channel and activates the
// session on it. The requests that were waiting are not sent again.
//
// cfg must have the security policy None and the mode None: unlike HTTPS a
// WebSocket cannot name a policy for the session signatures. errCh receives
// the errors that ask for recovery, as for NewHTTPSChannel.
func NewWebSocketJSONChannel(endpoint string, dialer *uacp.Dialer, cfg *Config, errCh chan<- error) (*SecureChannel, error) {
	if err := checkDirectConfig(cfg, errCh); err != nil {
		return nil, err
	}
	if cfg.SecurityPolicyURI != ua.SecurityPolicyURINone {
		return nil, fmt.Errorf("%w: %s over opcua+uajson, which only has None", errors.ErrUnsupportedSecurityPolicy, cfg.SecurityPolicyURI)
	}
	if _, err := uacp.ParseWebSocketEndpoint(endpoint); err != nil {
		return nil, err
	}
	if dialer == nil {
		dialer = &uacp.Dialer{}
	}
	t := &directTransport{
		json: true,
		ws: newWSMux(func(ctx context.Context) (uacp.MessageConn, error) {
			return dialer.DialWebSocketJSON(ctx, endpoint)
		}, callback.NewLogger(cfg.Logger)),
	}
	return newDirectChannel(endpoint, cfg, errCh, t), nil
}

// IsWebSocketJSON reports whether the channel is a wss-uajson channel
// (NewWebSocketJSONChannel).
func (s *SecureChannel) IsWebSocketJSON() bool { return s.direct != nil && s.direct.ws != nil }

// errDialAgain tells the requests waiting for an opening that the request
// that made it was given up: the next one tries again.
var errDialAgain = stderrors.New("opening given up")

// errAllAbandoned ends a WebSocket whose request slots all wait for the
// responses to requests that were given up.
var errAllAbandoned = stderrors.New("every request slot waits for the response to a request given up")

// wsMux is the WebSocket of a wss-uajson channel and the requests waiting
// for their responses on it.
//
// Goroutines: the reader and the writer of the WebSocket, started when it
// is opened and joined by close. The writer writes the calls of pending in
// order; the reader hands each response to the call its RequestHandle names.
// Everything else is guarded by mu.
type wsMux struct {
	dial   func(ctx context.Context) (uacp.MessageConn, error)
	logger *callback.Logger

	// ended is closed when the WebSocket ends or the channel is closed.
	ended chan struct{}
	// wake tells the writer that pending has calls.
	wake chan struct{}

	mu        sync.Mutex
	conn      uacp.MessageConn
	dialing   *wsDial
	err       error              // why the WebSocket ended; set with ended
	calls     map[uint32]*wsCall // by RequestHandle, waiting or given up: one slot each
	abandoned int                // calls given up after they were written
	pending   []*wsCall          // calls to be written
	// changed is closed and replaced when a call leaves calls or the
	// WebSocket ends: what a request waiting for a slot or its handle
	// waits for.
	changed chan struct{}
	wg      sync.WaitGroup // reader and writer

	// waitOpen, waitSlot and waitHandle are called when a request waits for
	// the opening of another, for a free slot, or for its handle; nil
	// outside tests.
	waitOpen, waitSlot, waitHandle func()
}

// wsDial is an opening of the WebSocket that requests wait for.
type wsDial struct {
	done chan struct{}
	err  error
}

// wsCall is a request on the WebSocket.
type wsCall struct {
	handle  uint32
	body    []byte
	writeBy time.Time
	resp    chan []byte // receives the response; buffered

	// guarded by wsMux.mu
	written   bool
	abandoned bool
}

func newWSMux(dial func(ctx context.Context) (uacp.MessageConn, error), logger *callback.Logger) *wsMux {
	if logger == nil {
		logger = callback.NewLogger(slog.New(slog.DiscardHandler))
	}
	return &wsMux{
		dial:    dial,
		logger:  logger,
		ended:   make(chan struct{}),
		wake:    make(chan struct{}, 1),
		calls:   make(map[uint32]*wsCall),
		changed: make(chan struct{}),
	}
}

// open returns once the WebSocket is open: it opens it, or waits for the
// request that does. A failed opening fails the requests waiting for it,
// unless the request that made it was given up: they try again then. The
// next request tries again too. Once the WebSocket was open it is not
// opened again.
func (m *wsMux) open(ctx context.Context) error {
	m.mu.Lock()
	for m.err == nil && m.conn == nil && m.dialing != nil {
		d := m.dialing
		m.mu.Unlock()
		if m.waitOpen != nil {
			m.waitOpen()
		}
		select {
		case <-d.done:
		case <-ctx.Done():
			return ctx.Err()
		}
		if d.err != errDialAgain {
			return d.err
		}
		m.mu.Lock()
	}
	switch {
	case m.err != nil:
		err := m.err
		m.mu.Unlock()
		return err
	case m.conn != nil:
		m.mu.Unlock()
		return nil
	}
	d := &wsDial{done: make(chan struct{})}
	m.dialing = d
	m.mu.Unlock()

	c, err := m.dial(ctx)

	m.mu.Lock()
	defer m.mu.Unlock()
	defer close(d.done)
	m.dialing = nil
	switch {
	case err != nil && ctx.Err() != nil:
		d.err = errDialAgain
		return ctx.Err()
	case err != nil:
		d.err = &lostError{err}
		return d.err
	case m.err != nil: // closed while dialing
		_ = c.Close()
		d.err = m.err
		return d.err
	}
	m.conn = c
	m.wg.Add(2)
	go m.read(c)
	go m.write(c)
	return nil
}

// register adds a request with handle to the calls and queues it for the
// writer. It waits for a free slot and until no other call has the handle.
func (m *wsMux) register(ctx context.Context, handle uint32, body []byte, writeBy time.Time) (*wsCall, error) {
	m.mu.Lock()
	for {
		if m.err != nil {
			err := m.err
			m.mu.Unlock()
			return nil, err
		}
		_, busy := m.calls[handle]
		full := len(m.calls) >= maxWebSocketRequests
		if !busy && !full {
			break
		}
		if full && m.abandoned == len(m.calls) {
			// No response will free a slot.
			m.failLocked(&lostError{errAllAbandoned})
			continue
		}
		hook := m.waitSlot
		if busy {
			hook = m.waitHandle
		}
		changed := m.changed
		m.mu.Unlock()
		if hook != nil {
			hook()
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		m.mu.Lock()
	}
	c := &wsCall{handle: handle, body: body, writeBy: writeBy, resp: make(chan []byte, 1)}
	m.calls[handle] = c
	m.pending = append(m.pending, c)
	m.mu.Unlock()
	select {
	case m.wake <- struct{}{}:
	default: // the writer has been woken already
	}
	return c, nil
}

// removeLocked takes c, which is in calls, out of them and frees its slot
// and handle. The caller holds m.mu.
func (m *wsMux) removeLocked(c *wsCall) {
	delete(m.calls, c.handle)
	if c.abandoned {
		m.abandoned--
	}
	m.changedLocked()
}

// changedLocked wakes the requests waiting for a slot or a handle. The
// caller holds m.mu.
func (m *wsMux) changedLocked() {
	close(m.changed)
	m.changed = make(chan struct{})
}

// abandon gives c up: its response is no longer waited for. A request that
// was written keeps its handle until the response comes; one that was not is
// not written.
func (m *wsMux) abandon(c *wsCall) {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch {
	case m.calls[c.handle] != c: // answered or ended meanwhile
	case !c.written:
		m.removeLocked(c)
	case !c.abandoned:
		c.abandoned = true
		m.abandoned++
	}
}

// fail ends the WebSocket with err.
func (m *wsMux) fail(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.failLocked(err)
}

// failLocked ends the WebSocket with err; the calls waiting on it fail. The
// writer closes the WebSocket when it sees ended. The caller holds m.mu.
func (m *wsMux) failLocked(err error) {
	if m.err != nil {
		return
	}
	m.err = err
	close(m.ended)
	clear(m.calls)
	m.abandoned = 0
	m.pending = nil
	m.changedLocked()
}

// close ends the WebSocket for the closed channel and waits for its reader
// and writer. It closes the WebSocket itself, as a write may be stuck.
func (m *wsMux) close() {
	m.mu.Lock()
	m.failLocked(errors.ErrSecureChannelClosed)
	c := m.conn
	m.mu.Unlock()
	if c != nil {
		_ = c.Close()
	}
	m.wg.Wait()
}

// next returns the next call to write, and false once the WebSocket ended.
// A call given up before it was written is left out.
func (m *wsMux) next() (*wsCall, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for {
		for len(m.pending) > 0 && m.err == nil {
			c := m.pending[0]
			m.pending = m.pending[1:]
			if m.calls[c.handle] == c {
				c.written = true
				return c, true
			}
		}
		if m.err != nil {
			return nil, false
		}
		m.mu.Unlock()
		select {
		case <-m.wake:
		case <-m.ended:
		}
		m.mu.Lock()
	}
}

// write writes the queued requests one after the other. It closes the
// WebSocket when it ends, which ends the reader too.
func (m *wsMux) write(conn uacp.MessageConn) {
	defer m.wg.Done()
	defer func() { _ = conn.Close() }()
	for {
		c, ok := m.next()
		if !ok {
			return
		}
		_ = conn.SetWriteDeadline(c.writeBy)
		if err := conn.WriteMessage(c.body); err != nil {
			m.fail(&lostError{err})
			return
		}
	}
}

// read hands each response to the request it answers.
func (m *wsMux) read(conn uacp.MessageConn) {
	defer m.wg.Done()
	for {
		b, err := conn.ReadMessage(MaxWebSocketJSONMessageSize)
		if err != nil {
			if stderrors.Is(err, websocket.ErrMessageTooLarge) {
				err = fmt.Errorf("%w: response larger than %d bytes", errors.ErrMessageTooLarge, MaxWebSocketJSONMessageSize)
			}
			m.fail(&lostError{err})
			return
		}
		m.dispatch(b)
	}
}

// dispatch hands the message b to the request its RequestHandle names. A
// response without a handle, or with the handle 0, can only be attributed
// while one request waits; with more, the client cannot tell which of them
// will not be answered, and the WebSocket ends. It logs after m.mu, which
// the handler of the logger is not called under.
func (m *wsMux) dispatch(b []byte) {
	handle, named := responseHandle(b)
	switch m.deliver(b, handle, named) {
	case dropped:
		m.logger.Warn("wss: response to no waiting request dropped", "request_handle", handle)
	case late:
		m.logger.Debug("wss: response to a request given up dropped", "request_handle", handle)
	}
}

// What deliver did with a response.
const (
	delivered = iota
	dropped   // to no waiting request
	late      // to a request given up
	ended     // the WebSocket ended or ends
)

// deliver is dispatch under m.mu.
func (m *wsMux) deliver(b []byte, handle uint32, named bool) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	var c *wsCall
	switch {
	case m.err != nil:
		return ended
	case named && handle != 0:
		c = m.calls[handle]
	case len(m.calls) == 1:
		for _, only := range m.calls {
			c = only
		}
	case len(m.calls) > 1:
		m.failLocked(&lostError{fmt.Errorf("%w: response without a RequestHandle while %d requests wait", ua.StatusBadUnknownResponse, len(m.calls))})
		return ended
	}
	if c == nil || !c.written {
		return dropped
	}
	m.removeLocked(c)
	if c.abandoned {
		return late
	}
	c.resp <- b
	return delivered
}

// exchange sends the encoded request with handle and returns the message that
// answers it. A write that does not complete by writeBy ends the WebSocket;
// zero is webSocketWriteTimeout from now.
func (m *wsMux) exchange(ctx context.Context, handle uint32, body []byte, writeBy time.Time) ([]byte, error) {
	if err := m.open(ctx); err != nil {
		return nil, err
	}
	if writeBy.IsZero() {
		writeBy = time.Now().Add(webSocketWriteTimeout)
	}
	c, err := m.register(ctx, handle, body, writeBy)
	if err != nil {
		return nil, err
	}
	b, err := m.wait(ctx, c)
	// Once wait returned, a call that was not written is not written any more.
	m.mu.Lock()
	written := c.written
	m.mu.Unlock()
	if written {
		receipt.From(ctx).MarkSent()
	}
	return b, err
}

// wait waits for the response to c. A response delivered as the WebSocket
// ended or the context ended is returned.
func (m *wsMux) wait(ctx context.Context, c *wsCall) ([]byte, error) {
	select {
	case b := <-c.resp:
		return b, nil
	case <-ctx.Done():
	case <-m.ended:
	}
	select {
	case b := <-c.resp:
		return b, nil
	default:
	}
	if ctx.Err() != nil {
		m.abandon(c)
		return nil, ctx.Err()
	}
	return nil, m.endErr()
}

// endErr returns why the WebSocket ended.
func (m *wsMux) endErr() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.err
}

// responseHandle returns the RequestHandle of the ResponseHeader of the JSON
// message b, read from the members Decode reads it from: those of the
// message itself (OPC UA 1.05), or those of its Body (the 1.04 form, with a
// TypeId and no UaTypeId). A message without a ResponseHeader, or whose
// header has no RequestHandle, has the handle 0, which the compact form
// leaves out. named is false when b is not such a message, or holds the
// message in an encoding other than JSON. The request the message is handed
// to decodes it in full and checks the handle again.
func responseHandle(b []byte) (handle uint32, named bool) {
	var fields map[string]json.RawMessage
	if json.Unmarshal(b, &fields) != nil || fields == nil {
		return 0, false
	}
	keyEnc := "UaEncoding"
	if _, inPlace := fields["UaTypeId"]; !inPlace {
		if _, ok := fields["TypeId"]; !ok {
			return 0, false
		}
		keyEnc = "Encoding"
	}
	if enc, ok := fields[keyEnc]; ok && !jsonZero(enc) {
		return 0, false
	}
	if keyEnc == "Encoding" {
		body := fields["Body"]
		fields = nil
		if json.Unmarshal(body, &fields) != nil || fields == nil {
			return 0, false
		}
	}
	raw, ok := fields["ResponseHeader"]
	if !ok || jsonNull(raw) {
		return 0, true
	}
	var hdr map[string]json.RawMessage
	if json.Unmarshal(raw, &hdr) != nil {
		return 0, false
	}
	raw, ok = hdr["RequestHandle"]
	if !ok || jsonNull(raw) {
		return 0, true
	}
	h, err := strconv.ParseUint(string(raw), 10, 32)
	if err != nil {
		return 0, false
	}
	return uint32(h), true
}

// jsonNull reports whether the JSON value raw is null.
func jsonNull(raw json.RawMessage) bool { return string(raw) == "null" }

// jsonZero reports whether the JSON value raw is null or the number 0.
func jsonZero(raw json.RawMessage) bool { return jsonNull(raw) || string(raw) == "0" }

// exchangeWebSocket sends an encoded request with handle on the WebSocket of
// the channel and returns the message that answers it. The write of the
// request must complete within its timeout, or by the deadline of ctx.
func (s *SecureChannel) exchangeWebSocket(ctx context.Context, handle uint32, body []byte, timeout time.Duration) ([]byte, error) {
	var writeBy time.Time
	if timeout > 0 {
		writeBy = time.Now().Add(timeout + timeoutLeniency)
	}
	if dl, ok := ctx.Deadline(); ok && (writeBy.IsZero() || dl.Before(writeBy)) {
		writeBy = dl
	}
	b, err := s.direct.ws.exchange(ctx, handle, body, writeBy)
	if err == nil {
		s.log.Debug("wss recv", "request_handle", handle, "bytes", len(b))
	}
	return b, err
}
