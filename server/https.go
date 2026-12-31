// SPDX-License-Identifier: MIT

package server

import (
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	stderrors "errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/otfabric/go-opcua/internal/callback"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/internal/channelsec"
	"github.com/otfabric/go-opcua/internal/decodemem"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uacp"
	"github.com/otfabric/go-opcua/uasc"
)

// The HTTPS transport (Part 6 §7.4), with UA Binary (§7.4.4) and, with
// EnableUAJSON, UA JSON (§7.4.5). Every request is an HTTP POST and is
// answered in the HTTP response. There is no secure conversation: "All
// HTTPS communications via a URL shall be treated as a single SecureChannel
// that is shared by multiple Clients" (§7.4.1). The server therefore keeps
// one virtual SecureChannel per security policy that it offers over HTTPS.
// It has the policy, the mode and the application instance certificate the
// session services need for the nonce signatures, and a response writer that
// hands each response to the request waiting for it. The requests go through
// the same request handler as those of opc.tcp. A Publish request is held
// until a subscription answers it, which makes it a long poll. The
// WebSockets with the sub-protocol opcua+uajson (wss_json.go) have no secure
// conversation either and use virtual SecureChannels the same way.
const (
	// httpsMaxRequestSize limits the body of an HTTPS request.
	httpsMaxRequestSize = uacp.DefaultMaxMessageSize

	// httpsReadTimeout bounds reading the headers and, separately, the body
	// of a request: a peer that sends them slowly (slowloris) is dropped.
	httpsReadTimeout = 10 * time.Second

	// httpsIdleTimeout is how long an idle keep-alive connection is kept.
	httpsIdleTimeout = 2 * time.Minute

	// httpsMaxHeaderBytes limits the request headers.
	httpsMaxHeaderBytes = 64 << 10

	// httpsMaxReaders is how many requests may be read and decoded at the same
	// time, and httpsMaxReadersOf how many of one address: they are not counted
	// as in flight yet.
	httpsMaxReaders   = 512
	httpsMaxReadersOf = 64
)

// virtualChannel is the virtual SecureChannel of one security policy.
type virtualChannel struct {
	sc *uasc.SecureChannel
	w  *channelWriter

	// perClient is how many requests of one client may be in flight.
	perClient int

	// lim bounds the requests in flight of the server
	// (WithMaxRequestsInFlight); each client is a holder of its own. Nil:
	// no bound.
	lim *inflightLimiter

	mu     sync.Mutex
	nextID uint32 // the request id given last

	// waiting are the requests by their id: nil for one whose client has gone
	// while the server has it, and that nothing has answered yet.
	waiting map[uint32]chan ua.Response
	shares  map[requestClient]*clientShare
	held    map[uint32]heldRequest // by the request id that holds a slot

	// sessions are the slots of the requests of sessions, others those of all
	// the rest: neither takes from the other.
	sessions, others requestPool
}

const (
	// virtualChannelClients is how many sessions of a virtual channel may have
	// all the requests in flight that each of them may have
	// (WithMaxPendingResponses), before others wait for them.
	virtualChannelClients = 16

	// virtualChannelOthers is the same for the addresses that requests
	// without a session come from.
	virtualChannelOthers = 4

	// virtualChannelBacklog is how many requests of a client, and how many of
	// all sessions or all other clients, may be in flight or wait for that, as
	// a multiple of how many may be in flight. More are refused.
	virtualChannelBacklog = 2
)

// requestClient is what the requests in flight of a client are counted by: the
// session, or the address of a client without one.
type requestClient struct {
	session bool
	name    string
}

// requestPool bounds the requests in flight of the clients of one kind.
type requestPool struct {
	slots chan struct{}
	users int // requests that wait for a slot or hold one; guarded by virtualChannel.mu
}

// clientShare bounds the requests one client of a virtual channel has in
// flight: the channel is shared by all of them.
type clientShare struct {
	client requestClient
	pool   *requestPool
	slots  chan struct{}
	users  int // requests that wait for a slot or hold one; guarded by virtualChannel.mu
	// holder is what the client has in flight of the server's requests.
	holder inflightHolder
}

// heldRequest is a request that holds a slot of its client, and the bytes it
// holds of those of the server in flight.
type heldRequest struct {
	share *clientShare
	claim inflightClaim
	// load is the memory of the request, given back with its slot.
	load *addressLoad
}

var (
	// errTooManyRequests refuses a request beyond the backlog of its client or
	// of the clients of its kind.
	errTooManyRequests = stderrors.New("server: too many requests wait to be served")

	// errRequestEnded is returned for a request that ended before its turn.
	errRequestEnded = stderrors.New("server: request ended before its turn")
)

func newVirtualChannel(sc *uasc.SecureChannel, logger *callback.Logger, timeout time.Duration, maxPending int) *virtualChannel {
	if maxPending <= 0 {
		maxPending = defaultMaxPendingResponses
	}
	c := &virtualChannel{
		sc:        sc,
		w:         newChannelWriter(sc, nil, logger, timeout, maxPending*(virtualChannelClients+virtualChannelOthers)),
		perClient: maxPending,
		waiting:   make(map[uint32]chan ua.Response),
		shares:    make(map[requestClient]*clientShare),
		held:      make(map[uint32]heldRequest),
		sessions:  requestPool{slots: make(chan struct{}, maxPending*virtualChannelClients)},
		others:    requestPool{slots: make(chan struct{}, maxPending*virtualChannelOthers)},
	}
	c.w.deliver = c.deliver
	c.w.waiting = c.isWaiting
	c.w.parked = c.releaseShare
	return c
}

// acquire takes an in-flight slot for a request of client, of those of the
// client first, then of those of the clients of its kind and then a place
// among the requests in flight of the server, and gives the request its id. size
// are the bytes that count for the client: 0 for a request with an addressLoad. It returns errTooManyRequests if too many wait for one, and
// errRequestEnded if ctx ended first. transport names the connection for
// LimitRequestBackpressure.
func (c *virtualChannel) acquire(ctx context.Context, client requestClient, size, audits int64, transport string) (uint32, error) {
	pool := &c.others
	if client.session {
		pool = &c.sessions
	}
	c.mu.Lock()
	sh := c.shares[client]
	if pool.users >= virtualChannelBacklog*cap(pool.slots) || sh != nil && sh.users >= virtualChannelBacklog*c.perClient {
		c.mu.Unlock()
		return 0, errTooManyRequests
	}
	if sh == nil {
		sh = &clientShare{client: client, pool: pool, slots: make(chan struct{}, c.perClient)}
		c.shares[client] = sh
	}
	sh.users++
	pool.users++
	c.mu.Unlock()

	// Waiting senders of a channel are served in their order.
	select {
	case sh.slots <- struct{}{}:
	case <-ctx.Done():
		c.mu.Lock()
		c.unuse(sh)
		c.mu.Unlock()
		return 0, errRequestEnded
	}
	select {
	case pool.slots <- struct{}{}:
	case <-ctx.Done():
		c.mu.Lock()
		<-sh.slots
		c.unuse(sh)
		c.mu.Unlock()
		return 0, errRequestEnded
	}
	claim := requestClaim(size, audits)
	if size == 0 {
		claim.loads = 0
	}
	if c.lim != nil && !c.lim.take(ctx, nil, &sh.holder, claim, transport) {
		c.mu.Lock()
		<-pool.slots
		<-sh.slots
		c.unuse(sh)
		c.mu.Unlock()
		return 0, errRequestEnded
	}
	c.mu.Lock()
	reqID := c.newIDLocked()
	c.held[reqID] = heldRequest{share: sh, claim: claim}
	c.mu.Unlock()
	if !c.w.acquire(ctx) {
		c.releaseShare(reqID)
		return 0, errRequestEnded
	}
	return reqID, nil
}

// newIDLocked returns a request id that no request has. The caller holds c.mu.
func (c *virtualChannel) newIDLocked() uint32 {
	for {
		c.nextID++
		_, waits := c.waiting[c.nextID]
		_, held := c.held[c.nextID]
		if c.nextID != 0 && !waits && !held {
			return c.nextID
		}
	}
}

// unuse drops a share that no request uses. The caller holds c.mu.
func (c *virtualChannel) unuse(sh *clientShare) {
	sh.pool.users--
	if sh.users--; sh.users == 0 {
		delete(c.shares, sh.client)
	}
}

// releaseShare returns the slot of its client that request reqID holds, if it
// holds one.
func (c *virtualChannel) releaseShare(reqID uint32) {
	c.mu.Lock()
	defer c.mu.Unlock()
	h, ok := c.held[reqID]
	if !ok {
		return
	}
	delete(c.held, reqID)
	<-h.share.slots
	<-h.share.pool.slots
	c.unuse(h.share)
	if c.lim != nil {
		c.lim.end(&h.share.holder, h.claim)
	}
	h.load.release()
}

// carry has request reqID, which acquire returned, give load back when it is
// no longer in flight.
func (c *virtualChannel) carry(reqID uint32, load *addressLoad) {
	c.mu.Lock()
	defer c.mu.Unlock()
	h := c.held[reqID]
	h.load = load
	c.held[reqID] = h
}

// deliver hands resp to the request reqID if it still waits for it. It never
// blocks; the response of a request whose client has gone is dropped.
func (c *virtualChannel) deliver(reqID uint32, resp ua.Response) {
	c.releaseShare(reqID)
	c.mu.Lock()
	ch := c.waiting[reqID]
	delete(c.waiting, reqID)
	c.mu.Unlock()
	if ch != nil {
		ch <- resp // buffered, one response per request
	}
}

func (c *virtualChannel) wait(reqID uint32) chan ua.Response {
	ch := make(chan ua.Response, 1)
	c.mu.Lock()
	c.waiting[reqID] = ch
	c.mu.Unlock()
	return ch
}

// isWaiting reports whether request reqID still waits for its response. The
// caller drops one that does not, so its id is free from then on.
func (c *virtualChannel) isWaiting(reqID uint32) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.waiting[reqID] != nil {
		return true
	}
	delete(c.waiting, reqID)
	return false
}

// abandon notes that the client of request reqID has gone. No other request
// gets its id until the server has answered or dropped it: it would get the
// response.
func (c *virtualChannel) abandon(reqID uint32) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.waiting[reqID]; ok {
		c.waiting[reqID] = nil
	}
}

// forget ends request reqID, which the server never got.
func (c *virtualChannel) forget(reqID uint32) {
	c.releaseShare(reqID)
	c.mu.Lock()
	delete(c.waiting, reqID)
	c.mu.Unlock()
	c.w.release()
}

// virtualChannels are the virtual SecureChannels of a transport without
// secure conversation, one per security policy.
type virtualChannels struct {
	srv      *Server
	channels map[string]*virtualChannel // by security policy URI
	// transport is opc.https or opcua+uajson, for ResourceMetrics.
	transport string

	// ctx ends with stop; it ends the requests that wait in the server.
	ctx    context.Context
	cancel context.CancelFunc
}

// newVirtualChannels creates the virtual channels of the security policies
// in modes, each with the mode given for it, and starts their writers. They
// carry what comes over TLS that this server terminates.
func newVirtualChannels(s *Server, modes map[string]ua.MessageSecurityMode) *virtualChannels {
	v := &virtualChannels{srv: s, channels: make(map[string]*virtualChannel)}
	v.ctx, v.cancel = context.WithCancel(context.Background())
	for policy, mode := range modes {
		sc := uasc.NewCryptoChannel(s.cfg.virtualConfig(policy, mode))
		c := newVirtualChannel(sc, s.cfg.logger, s.cfg.responseWriteTimeout, s.cfg.maxPendingResponses)
		if s.secq != nil && s.cfg.securityOptions.Responses {
			c.w.sent = s.securityResponseSent
		}
		c.lim = s.inflight
		v.channels[policy] = c
		s.overTLS.Store(sc, channelsec.Security{
			Mode: mode, TransportConfidentiality: true, TransportIntegrity: true,
			ApplicationAuthenticationRequired: policy != ua.SecurityPolicyURINone,
			EncryptionEnabled:                 s.cfg.securityEnabled(policy, ua.MessageSecurityModeSignAndEncrypt),
		})
		s.cb.addWriter(sc, c.w)
		go c.w.run()
	}
	return v
}

// virtualConfig is the configuration of a channel without secure conversation,
// with the application instance certificate in use now.
func (s *serverConfig) virtualConfig(policy string, mode ua.MessageSecurityMode) *uasc.Config {
	cfg := &uasc.Config{SecurityPolicyURI: policy, SecurityMode: mode, Logger: s.logger.Slog()}
	if cert, key, ok := s.identityFor(policy); ok {
		cfg.Certificate, cfg.LocalPrivateKey = s.withIssuers(cert), key
	}
	return cfg
}

// has reports whether sc is one of the virtual channels.
func (v *virtualChannels) has(sc *uasc.SecureChannel) bool {
	if v == nil || sc == nil {
		return false
	}
	for _, c := range v.channels {
		if c.sc == sc {
			return true
		}
	}
	return false
}

// isVirtualChannel reports whether sc is a virtual channel of opc.https or
// of opcua+uajson.
func (s *Server) isVirtualChannel(sc *uasc.SecureChannel) bool {
	return (s.hs != nil && s.hs.vc.has(sc)) || (s.wj != nil && s.wj.vc.has(sc))
}

// stop ends the requests that wait for their response.
func (v *virtualChannels) stop() { v.cancel() }

// close stops the channels' writers. The requests must have ended.
func (v *virtualChannels) close() {
	v.cancel()
	for _, c := range v.channels {
		v.srv.cb.removeWriter(c.sc)
		v.srv.overTLS.Delete(c.sc)
		c.w.close()
		<-c.w.exited
	}
}

// clientOf returns what the requests in flight of a client on channel sc are
// counted by. A session is one of its own once it is activated, and only for the
// requests on its channel.
func (v *virtualChannels) clientOf(sc *uasc.SecureChannel, req ua.Request, remote string) requestClient {
	if hdr := req.Header(); hdr != nil && hdr.AuthenticationToken != nil {
		if sess := v.srv.sb.peek(hdr.AuthenticationToken); sess != nil && sess.activated.Load() && sess.boundTo(sc) {
			return requestClient{session: true, name: hdr.AuthenticationToken.String()}
		}
	}
	return requestClient{name: hostOf(remote)}
}

// hostOf returns the host of a remote address.
func hostOf(remote string) string {
	if host, _, err := net.SplitHostPort(remote); err == nil {
		return host
	}
	return remote
}

// serve has req of the client at address remote served on the virtual channel
// of policy and returns its response, or nil if ctx or the channels ended
// first. load is the memory req holds (receiveDirectRequest), which serve gives
// back when the request is no longer in flight.
func (v *virtualChannels) serve(ctx context.Context, policy, remote string, req ua.Request, load *addressLoad) ua.Response {
	defer func() { load.release() }()
	// The clients of a virtual channel are told apart by their address.
	ctx = withRequestRemote(ctx, remote)
	if policy == "" {
		// Without the header the server assumes None (Part 6 §7.4.1).
		policy = ua.SecurityPolicyURINone
	}
	c := v.channels[policy]
	if c == nil {
		return &ua.ServiceFault{ResponseHeader: responseHeader(requestHandle(req), ua.StatusBadSecurityPolicyRejected)}
	}
	if hdr := req.Header(); hdr != nil {
		v.srv.sb.touchToken(hdr.AuthenticationToken, c.sc)
	}

	// A select between a ready send and a done context picks either, so an
	// ended request is caught here before it can be served.
	if ctx.Err() != nil || v.ctx.Err() != nil {
		return nil
	}
	// Take an in-flight slot like a request on a secure conversation; it
	// is released when the response has been handed over, also when the
	// client has gone: until then the request occupies the server.
	reqID, err := c.acquire(ctx, v.clientOf(c.sc, req, remote), 0, c.lim.reservation(req), v.transport)
	if stderrors.Is(err, errTooManyRequests) {
		v.srv.cfg.logger.Warn("request refused: too many wait to be served", "remote_addr", remote)
		v.srv.limitHit(limRequestRefused, v.transport, 1)
		return &ua.ServiceFault{ResponseHeader: responseHeader(requestHandle(req), ua.StatusBadResourceUnavailable)}
	}
	if err != nil {
		return nil
	}
	c.carry(reqID, load)
	load = nil
	resp := c.wait(reqID)

	select {
	case v.srv.cb.msgChan <- inbound{reqID: reqID, req: req, sc: c.sc, w: c.w}:
	case <-ctx.Done():
		c.forget(reqID)
		return nil
	case <-v.ctx.Done():
		c.forget(reqID)
		return nil
	}
	select {
	case r := <-resp:
		return r
	case <-ctx.Done():
	case <-v.ctx.Done():
	}
	c.abandon(reqID)
	return nil
}

// httpsServer serves the HTTPS endpoints of a Server.
type httpsServer struct {
	srv *Server
	ln  net.Listener
	hs  *http.Server

	// vc are the virtual channels, created by start.
	vc *virtualChannels

	mu       sync.Mutex
	started  bool
	closed   bool
	handlers sync.WaitGroup // requests being served
	reading  map[string]int // requests being read and decoded, by address
	readers  int            // the sum of reading
	served   chan struct{}  // closed when Serve has returned

	conns *httpConns

	// readTimeout bounds reading the body of a request.
	readTimeout time.Duration
}

// newHTTPSServer listens on addr and prepares the virtual channels. Serving
// starts with start.
func newHTTPSServer(ctx context.Context, s *Server, addr string, tlsConfig *tls.Config) (*httpsServer, error) {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	h := &httpsServer{
		srv:    s,
		ln:     deadPeerListener{ln},
		served: make(chan struct{}),

		readTimeout: httpsReadTimeout,
		conns:       newHTTPConns(s.cfg.connectionLimit(), s.cfg.connectionSourceShare(), s.push.checkTLSPeer),
	}
	h.conns.limits = s.limits
	h.hs = &http.Server{
		Handler:           h,
		TLSConfig:         tlsConfig,
		ReadHeaderTimeout: httpsReadTimeout,
		IdleTimeout:       httpsIdleTimeout,
		MaxHeaderBytes:    httpsMaxHeaderBytes,
		ConnState:         h.conns.state,
		ErrorLog:          slog.NewLogLogger(s.cfg.logger.Handler(), slog.LevelDebug),
	}
	return h, nil
}

// httpsModes returns the security mode of the virtual channel of each
// security policy offered over HTTPS: "The SecurityMode is set to Sign unless
// the SecurityPolicy is None; in this case the SecurityMode shall be set to
// None" (Part 6 §7.4.1). It offers a policy that needs no secure conversation
// and is enabled with that mode: one enabled with SignAndEncrypt alone does not
// become one with Sign. That is the policy of this library, not a requirement
// of OPC UA.
func (s *Server) httpsModes() map[string]ua.MessageSecurityMode {
	modes := make(map[string]ua.MessageSecurityMode)
	for _, sec := range s.cfg.enabledSec {
		want := ua.MessageSecurityModeSign
		if sec.secPolicy == ua.SecurityPolicyURINone {
			want = ua.MessageSecurityModeNone
		}
		if sec.secMode == want && uasc.HTTPSPolicySupported(sec.secPolicy) {
			modes[sec.secPolicy] = want
		}
	}
	if len(s.cfg.enabledSec) == 0 {
		modes[ua.SecurityPolicyURINone] = ua.MessageSecurityModeNone
	}
	return modes
}

// checkHTTPSModes refuses to serve opc.https without a security policy to
// offer, and logs the policies that it leaves out because they are enabled with
// SignAndEncrypt alone (httpsModes). The listener is the one on addr.
func (s *Server) checkHTTPSModes(addr string) error {
	modes := s.httpsModes()
	var omitted []string
	for _, sec := range s.cfg.enabledSec {
		if _, ok := modes[sec.secPolicy]; !ok && sec.secMode == ua.MessageSecurityModeSignAndEncrypt && uasc.HTTPSPolicySupported(sec.secPolicy) {
			omitted = append(omitted, sec.secPolicy)
		}
	}
	urls := strings.Join(s.cfg.https.endpoints, ", ")
	if urls == "" {
		urls = addr // ListenHTTPSOn without HTTPSEndPoint
	}
	if len(modes) == 0 {
		return fmt.Errorf("%w: no SecurityPolicy to offer on the opc.https endpoint (HTTPSEndPoint, ListenHTTPSOn) %s: its SecurityMode is Sign (OPC 10000-6 §7.4.1), and none of the enabled policies has Sign and can be used without a secure conversation. Add EnableSecurity(policy, ua.MessageSecurityModeSign), or use opc.tcp or opc.wss (WebSocketEndPoint) in its place",
			errors.ErrInvalidSecurityConfig, urls)
	}
	for _, policy := range omitted {
		s.cfg.logger.Warn("opc.https does not offer a security policy that is enabled with SignAndEncrypt alone: its SecurityMode there is Sign. Add EnableSecurity with Sign to offer it",
			"policy", policy, "urls", urls)
	}
	return nil
}

// start creates the virtual channels and starts serving.
func (h *httpsServer) start() {
	s := h.srv
	h.mu.Lock()
	h.vc = newVirtualChannels(s, s.httpsModes())
	h.vc.transport = transportHTTPS
	h.started = true
	h.mu.Unlock()
	go func() {
		defer close(h.served)
		err := h.hs.ServeTLS(h.ln, "", "")
		if err != nil && !stderrors.Is(err, http.ErrServerClosed) {
			s.cfg.logger.Warn("https: serving stopped", "error", err)
		}
	}()
}

// close stops serving: the listener and the connections are closed, the
// requests that wait are ended and waited for.
func (h *httpsServer) close() {
	h.mu.Lock()
	h.closed = true
	started := h.started
	h.mu.Unlock()
	if started {
		h.vc.stop()
	}
	_ = h.hs.Close()
	if started {
		<-h.served
	} else {
		_ = h.ln.Close()
	}
	h.handlers.Wait()
	if started {
		h.vc.close()
	}
}

// enter registers a request being served; it reports false once the server
// is closing.
func (h *httpsServer) enter() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return false
	}
	h.handlers.Add(1)
	return true
}

// startReading registers a request of address host that is being read. It
// reports false if too many are.
func (h *httpsServer) startReading(host string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.readers >= httpsMaxReaders || h.reading[host] >= httpsMaxReadersOf {
		return false
	}
	if h.reading == nil {
		h.reading = make(map[string]int)
	}
	h.reading[host]++
	h.readers++
	return true
}

// endReading is the end of startReading.
func (h *httpsServer) endReading(host string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.readers--
	if h.reading[host]--; h.reading[host] == 0 {
		delete(h.reading, host)
	}
}

// ServeHTTP serves one request: a POST with a UA Binary body (Part 6
// §7.4.4) or, with EnableUAJSON, a JSON message (§7.4.5).
func (h *httpsServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// For the answers given here too; a response gets a deadline of its own.
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Now().Add(h.readTimeout + h.writeTimeout()))
	if !h.enter() {
		http.Error(w, "server shutting down", http.StatusServiceUnavailable)
		return
	}
	defer h.handlers.Done()
	defer func() {
		if p := recover(); p != nil {
			logPanic(h.srv.cfg.logger, "serving an HTTPS request", p)
		}
	}()

	// net/http reads what is left of the body of a request that is refused
	// here, so the bound applies from the start.
	_ = rc.SetReadDeadline(time.Now().Add(h.readTimeout))

	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "OPC UA requests are HTTP POST requests", http.StatusMethodNotAllowed)
		return
	}
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	var isJSON bool
	switch {
	case err != nil:
	case mt == uasc.HTTPSContentType || mt == uasc.HTTPSContentTypeLegacy:
	case h.srv.cfg.uajson && (mt == uasc.HTTPSJSONContentType || mt == uasc.HTTPSJSONContentTypeLegacy):
		isJSON = true
	default:
		err = stderrors.New("unsupported")
	}
	if err != nil {
		want := uasc.HTTPSContentType
		if h.srv.cfg.uajson {
			want += " or " + uasc.HTTPSJSONContentType
		}
		http.Error(w, "Content-Type must be "+want, http.StatusUnsupportedMediaType)
		return
	}

	req, fault, load, status := h.read(w, r, isJSON)
	defer func() { load.release() }()
	if status != http.StatusOK {
		if status == http.StatusServiceUnavailable {
			w.Header().Set("Retry-After", "1")
		}
		http.Error(w, http.StatusText(status), status)
		return
	}
	// The trust list may have changed since the handshake.
	if r.TLS != nil && h.srv.push.checkTLSPeer(r.TLS.PeerCertificates) != nil {
		w.Header().Set("Connection", "close")
		http.Error(w, "the TLS client certificate is not trusted", http.StatusForbidden)
		return
	}
	// The response of a Publish request may take a while: the request has
	// been read, and the end of the connection must not be mistaken for a
	// slow body (net/http would cancel the request).
	_ = rc.SetReadDeadline(time.Time{})

	_ = rc.SetWriteDeadline(time.Time{})

	resp := fault
	if req != nil {
		held := load
		load = nil
		resp = h.vc.serve(r.Context(), r.Header.Get(uasc.HTTPSSecurityPolicyHeader), r.RemoteAddr, req, held)
	}
	_ = rc.SetWriteDeadline(time.Now().Add(h.writeTimeout()))
	if resp == nil {
		// The client went away, or the server is closing.
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	b, err := h.srv.encodeDirectResponse(resp, isJSON)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	if isJSON {
		// The media type of the request: application/json, or
		// application/opcua+uajson for a client that sent that.
		w.Header().Set("Content-Type", mt)
	} else {
		w.Header().Set("Content-Type", uasc.HTTPSContentType)
	}
	// The body echoes strings a client wrote (browse names, values); a
	// browser must not sniff it as HTML.
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	_, _ = w.Write(b)
}

// writeTimeout is how long writing a response may take.
func (h *httpsServer) writeTimeout() time.Duration {
	if t := h.srv.cfg.responseWriteTimeout; t > 0 {
		return t
	}
	return defaultResponseWriteTimeout
}

// read reads and decodes a request, and returns it with the memory it holds. It
// returns the HTTP status of one that cannot be read, or for which there was no
// memory in time, and the fault of one that cannot be decoded.
func (h *httpsServer) read(w http.ResponseWriter, r *http.Request, isJSON bool) (ua.Request, ua.Response, *addressLoad, int) {
	host := hostOf(r.RemoteAddr)
	if !h.startReading(host) {
		h.srv.limitHit(limRequestRefused, transportHTTPS, 1)
		return nil, nil, nil, http.StatusServiceUnavailable
	}
	defer h.endReading(host)
	body, status := readHTTPSBody(w, r, isJSON)
	if status == http.StatusRequestEntityTooLarge {
		h.srv.limitHit(limRequestRefused, transportHTTPS, 1)
	}
	if status != http.StatusOK {
		return nil, nil, nil, status
	}
	req, fault, load := h.srv.receiveDirectRequest(r.Context(), host, transportHTTPS, body, isJSON)
	if req == nil && fault == nil {
		return nil, nil, nil, http.StatusServiceUnavailable
	}
	return req, fault, load, http.StatusOK
}

// readHTTPSBody reads the body of a request, at most httpsMaxRequestSize
// bytes. A JSON message may be gzip compressed (Part 6 §7.4.5); the limit
// applies to it decompressed. It returns the HTTP status of a body that
// cannot be read.
func readHTTPSBody(w http.ResponseWriter, r *http.Request, isJSON bool) ([]byte, int) {
	var in io.Reader = http.MaxBytesReader(w, r.Body, httpsMaxRequestSize)
	switch enc := r.Header.Get("Content-Encoding"); {
	case enc == "" || strings.EqualFold(enc, "identity"):
	case isJSON && strings.EqualFold(enc, "gzip"):
		zr, err := gzip.NewReader(in)
		if err != nil {
			return nil, http.StatusBadRequest
		}
		in = io.LimitReader(zr, httpsMaxRequestSize+1)
	default:
		return nil, http.StatusUnsupportedMediaType
	}
	body, err := io.ReadAll(in)
	var tooLarge *http.MaxBytesError
	switch {
	case stderrors.As(err, &tooLarge) || len(body) > httpsMaxRequestSize:
		return nil, http.StatusRequestEntityTooLarge
	case err != nil:
		return nil, http.StatusBadRequest
	}
	return body, http.StatusOK
}

// publishAbandoned reports whether a parked Publish request can no longer be
// answered because the HTTP request that carried it has ended.
func (s *Server) publishAbandoned(pr PubReq) bool {
	w := s.channelWriter(pr.Channel)
	return w != nil && w.waiting != nil && !w.waiting(pr.ID)
}

// requestHandleOf returns the request handle a response carries.
func requestHandleOf(resp ua.Response) uint32 {
	if hdr := resp.Header(); hdr != nil {
		return hdr.RequestHandle
	}
	return 0
}

// jsonCodec is the codec of the JSON messages, with the DataTypes and encodings
// of the address space.
func (s *Server) jsonCodec() *uasc.JSONCodec {
	return &uasc.JSONCodec{Namespaces: s.namespaceURIs(), Encodings: dataTypeEncodings{s}}
}

// jsonDecodes holds a token for each JSON request being decoded. A JSON document
// takes many times its size in memory while it is decoded.
var jsonDecodes = make(chan struct{}, max(2, runtime.GOMAXPROCS(0)))

// receiveDirectRequest decodes the request of a transport without secure
// conversation from address once there is room for the memory that takes
// (WithMaxRequestBytesInFlight), and returns it with that memory, or the fault
// that answers it. It returns neither if ctx ended first.
func (s *Server) receiveDirectRequest(ctx context.Context, address, transport string, body []byte, isJSON bool) (ua.Request, ua.Response, *addressLoad) {
	size := int64(decodemem.Bound(len(body)))
	if isJSON {
		size = jsonMemory(body)
	}
	for {
		req, fault, load, took := s.decodeWithin(ctx, address, transport, body, isJSON, size)
		if req == nil || took <= size {
			return req, fault, load
		}
		// It took more than nearly all of its length do: it is dropped, and
		// decoded again once there is room for that.
		load.release()
		size = took
	}
}

// decodeWithin is receiveDirectRequest for a request that takes size bytes. took
// is what it takes, which may be more.
func (s *Server) decodeWithin(ctx context.Context, address, transport string, body []byte, isJSON bool, size int64) (req ua.Request, fault ua.Response, load *addressLoad, took int64) {
	held := s.inflight.reserve(ctx, address, size, transport)
	if held == nil {
		return nil, nil, nil, 0
	}
	defer func() {
		// Without a request, also when the decoder panics.
		if load == nil {
			held.release()
		}
	}()
	req, fault, took = s.decodeDirectRequest(ctx, body, isJSON)
	if req == nil {
		return nil, fault, nil, 0
	}
	held.resize(min(took, size))
	return req, nil, held, took
}

// jsonValueMemory is what each value of a JSON document counts for: an array
// element that is an empty object takes up to about 330 bytes once it is
// decoded, and counts twice, with its comma.
const jsonValueMemory = 256

// jsonMemory returns about how many bytes of memory the request in the JSON
// document body takes once it is decoded: those of the document, which bound
// its strings, and jsonValueMemory for each of its objects, arrays and
// separators; no more than the decoder allows, which is 16 bytes for each byte
// of the document, or 16 MiB.
func jsonMemory(body []byte) int64 {
	var values int64
	quoted := false
	for i := 0; i < len(body); i++ {
		switch b := body[i]; {
		case b == '"':
			quoted = !quoted
		case quoted && b == '\\':
			i++
		case !quoted && (b == ',' || b == '{' || b == '['):
			values++
		}
	}
	n := int64(len(body))
	return n + min(values*jsonValueMemory, max(16*n, 16<<20))
}

// decodeDirectRequest decodes the request of a transport without secure
// conversation, in UA Binary or as a JSON message. A body that is not a
// request is answered with the ServiceFault it returns instead.
// It returns neither if ctx ended first. size is about the memory the request
// holds: what ua.DecodeServiceMemory counts for UA Binary, jsonMemory for JSON.
func (s *Server) decodeDirectRequest(ctx context.Context, body []byte, isJSON bool) (req ua.Request, fault ua.Response, size int64) {
	var (
		v      any
		err    error
		memory int
	)
	if isJSON {
		memory = int(jsonMemory(body))
		// Decoding only computes: more at the same time would take more
		// memory and no less time.
		select {
		case jsonDecodes <- struct{}{}:
		case <-ctx.Done():
			return nil, nil, 0
		}
		v, err = func() (any, error) {
			defer func() { <-jsonDecodes }()
			return s.jsonCodec().Decode(body)
		}()
	} else {
		_, v, memory, err = ua.DecodeServiceMemory(body)
	}
	if err != nil {
		status := ua.StatusBadDecodingError
		if stderrors.Is(err, ua.StatusBadServiceUnsupported) {
			status = ua.StatusBadServiceUnsupported
		}
		s.cfg.logger.Debug("cannot decode a request", "json", isJSON, "error", err)
		handle := uint32(0)
		if isJSON {
			handle = jsonRequestHandle(body)
		}
		return nil, &ua.ServiceFault{ResponseHeader: responseHeader(handle, status)}, 0
	}
	req, ok := v.(ua.Request)
	if !ok {
		return nil, &ua.ServiceFault{ResponseHeader: responseHeader(0, ua.StatusBadServiceUnsupported)}, 0
	}
	return req, nil, int64(memory)
}

// jsonRequestHandle returns the RequestHandle of a JSON message that cannot
// be decoded as a whole, 0 if it has none, so that the fault answering it
// can be correlated (Part 4 §7.33: the handle is returned in the response).
func jsonRequestHandle(body []byte) uint32 {
	type header struct {
		RequestHeader struct{ RequestHandle uint32 }
	}
	var m struct {
		header
		Body header // the 1.04 form
	}
	if json.Unmarshal(body, &m) != nil {
		return 0
	}
	if m.RequestHeader.RequestHandle != 0 {
		return m.RequestHeader.RequestHandle
	}
	return m.Body.RequestHeader.RequestHandle
}

// encodeDirectResponse encodes the response of a transport without secure
// conversation. A response that cannot be encoded is replaced by a
// ServiceFault with BadEncodingError.
func (s *Server) encodeDirectResponse(resp ua.Response, isJSON bool) ([]byte, error) {
	encode := func(v ua.Response) ([]byte, error) {
		if isJSON {
			return s.jsonCodec().Encode(v)
		}
		return uasc.EncodeServiceMessage(v)
	}
	b, err := encode(resp)
	if err != nil {
		s.cfg.logger.Warn("cannot encode a response", "type", fmt.Sprintf("%T", resp), "json", isJSON, "error", err)
		b, err = encode(&ua.ServiceFault{ResponseHeader: responseHeader(requestHandleOf(resp), ua.StatusBadEncodingError)})
	}
	return b, err
}

// namespaceURIs returns the NamespaceArray of the server.
func (s *Server) namespaceURIs() []string { return s.NamespaceURIs() }

// deadPeerListener sets the dead-peer detection of uacp on the connections it
// accepts (uacp.DetectDeadPeer).
type deadPeerListener struct{ net.Listener }

func (l deadPeerListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		uacp.DetectDeadPeer(c)
	}
	return c, err
}
