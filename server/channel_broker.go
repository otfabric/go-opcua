// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"crypto"
	"crypto/rsa"
	"fmt"
	"io"
	"log/slog"
	"maps"
	mrand "math/rand"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uacp"
	"github.com/otfabric/go-opcua/uasc"
)

// inbound is a request together with the channel it arrived on and the
// writer of its response.
type inbound struct {
	reqID uint32
	req   ua.Request
	sc    *uasc.SecureChannel
	// secureChannelID is the SecureChannelId of sc. It is taken when the
	// request arrives: by the time it is handled the channel may have
	// closed and left the broker.
	secureChannelID uint32
	w               *channelWriter
}

// secureChannelIDKey is the context key of the SecureChannelId of the
// request being handled (requestChannelID).
type secureChannelIDKey struct{}

// requestChannelID returns the SecureChannelId of the request ctx belongs
// to, 0 for a virtual channel (opc.https) or no request.
func requestChannelID(ctx context.Context) uint32 {
	id, _ := ctx.Value(secureChannelIDKey{}).(uint32)
	return id
}

type channelBroker struct {
	endpoints   map[string]*ua.EndpointDescription
	endpointURL string

	wg sync.WaitGroup

	// mu protects concurrent modification of s, secureChannelID, and secureTokenID
	mu sync.RWMutex
	// s is a slice of all SecureChannels watched by the channelBroker
	s map[uint32]*uasc.SecureChannel

	// closed is set by Close. A connection that is registered afterwards is
	// dropped at once: nobody would ever close it.
	closed bool

	// Next Secure Channel ID to issue to a client
	secureChannelID uint32

	// Next Token ID to issue to a client
	secureTokenID uint32

	// writers holds the response writer of every registered channel.
	writers map[*uasc.SecureChannel]*channelWriter

	// writeTimeout and maxPending configure the channel writers, see
	// WithResponseWriteTimeout and WithMaxPendingResponses.
	writeTimeout time.Duration
	maxPending   int
	// inflight bounds the requests in flight of all channels
	// (WithMaxRequestsInFlight); nil: no bound.
	inflight *inflightLimiter

	// limits counts the connections refused and closed at maxChannels.
	limits *limitCounters

	// msgChan is the common channel that all messages from all channels
	// get funneled into for handling
	msgChan chan inbound
	logger  *slog.Logger

	// checkClient validates the client certificates of OpenSecureChannel;
	// nil accepts them.
	checkClient func(der []byte) certCheck

	// eccSignLegacyKeyLength is copied onto each new SecureChannel Config
	// (ECCSignLegacyKeyLength).
	eccSignLegacyKeyLength bool

	// localIdentity selects the application instance certificate and key of
	// a new channel from the security policy the client opens it with. Nil
	// means every channel uses the certificate passed to RegisterConn.
	localIdentity func(securityPolicyURI string) ([]byte, crypto.Signer, error)

	// maxChannels is how many channels the broker keeps (0: no limit), and
	// assigned returns those that have a session.
	maxChannels int
	assigned    func() map[*uasc.SecureChannel]bool

	// refusing is how many refused connections wait for their client to read why.
	refusing atomic.Int32
	// reporting is how many refused OpenSecureChannel requests are being
	// audited and reported to the RejectionObserver (maxRefusalsReported).
	reporting atomic.Int32

	// checkTLSPeer validates the TLS client certificate of a connection.
	checkTLSPeer func(*uacp.Conn) error

	// onRequest is called with the header of every request as it arrives,
	// before it waits for the request handler (session activity).
	onRequest func(sc *uasc.SecureChannel, hdr *ua.RequestHeader)

	// channelOpened is told about every OpenSecureChannel request of a
	// channel, its result and that of the validation of the client
	// certificate, channelClosed about the end of a channel that was opened
	// (session_audit.go).
	channelOpened func(sc *uasc.SecureChannel, id uint32, req *ua.OpenSecureChannelRequest, status ua.StatusCode, check certCheck)
	channelClosed func(id uint32)
	// channelSecurity and channelEndedSecurity report the same to the
	// SecurityObserver with the id of the connection; nil without one.
	channelSecurity      func(conn uint32, sc *uasc.SecureChannel, id uint32, req *ua.OpenSecureChannelRequest, status ua.StatusCode)
	channelEndedSecurity func(conn, id uint32)
	// responseSent is the sent of the channelWriters; nil without a
	// SecurityObserver that asked for the responses.
	responseSent func(sc *uasc.SecureChannel, reqID uint32, resp ua.Response, err error)

	// admit paces the asymmetric work of OpenSecureChannel
	// (WithHandshakeRate, Server.admitHandshake); nil admits all.
	admit func(ctx context.Context, renewal bool, remote net.Addr, transport string, wait time.Duration) bool
	// paceRefused paces the OpenSecureChannel requests without asymmetric
	// work that are refused (Server.paceRefusedOpen); nil paces none.
	paceRefused func(ctx context.Context, remote net.Addr, transport string) bool
}

// channelOpen reports whether the broker still serves the secure channel id.
func (c *channelBroker) channelOpen(id uint32) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.s[id] != nil
}

// channelID returns the SecureChannelId of sc; 0 for a channel the broker
// does not serve.
func (c *channelBroker) channelID(sc *uasc.SecureChannel) uint32 {
	c.mu.Lock()
	defer c.mu.Unlock()
	for id, ch := range c.s {
		if ch == sc {
			return id
		}
	}
	return 0
}

func newChannelBroker(l *slog.Logger, endpointURL string, checkClient func(der []byte) certCheck) *channelBroker {
	rng := mrand.New(mrand.NewSource(time.Now().UnixNano()))
	return &channelBroker{
		endpoints:       make(map[string]*ua.EndpointDescription),
		endpointURL:     endpointURL,
		s:               make(map[uint32]*uasc.SecureChannel),
		writers:         make(map[*uasc.SecureChannel]*channelWriter),
		msgChan:         make(chan inbound),
		secureChannelID: uint32(rng.Int31()),
		secureTokenID:   uint32(rng.Int31()),
		logger:          l,
		checkClient:     checkClient,
	}
}

// newServerChannelBroker returns the channel broker of a server with its
// SecureChannel settings.
func newServerChannelBroker(cfg *serverConfig, endpointURL string) *channelBroker {
	var check func([]byte) certCheck
	if cfg.clientCertificateValidator != nil {
		check = cfg.checkClientCertificate
	}
	cb := newChannelBroker(cfg.logger, endpointURL, check)
	cb.eccSignLegacyKeyLength = cfg.eccSignLegacyKeyLength
	return cb
}

// sequenceNumberSeed returns the sequence number a new server channel starts
// from. The channel increments it before the first chunk, and with the
// legacy (RSA) security policies the first SequenceNumber must be below 1024
// (Part 6 §6.7.2.4), so the seed is 0..1022 and the first number 1..1023.
// The ECC policies ignore it and start at 0. intn is math/rand's Int31n.
func sequenceNumberSeed(intn func(int32) int32) uint32 {
	return uint32(intn(1023))
}

// RegisterConn connects a new UACP connection to the channel broker's list
// of connections and starts waiting for data on it.  Data is pushed onto the broker's
// Response channel
// Blocks until the context is done, the connection closes, or a critical error.
func (c *channelBroker) RegisterConn(ctx context.Context, conn *uacp.Conn, localCert []byte, localKey *rsa.PrivateKey) error {
	cfg := defaultChannelConfig()
	cfg.Certificate = localCert
	cfg.LocalKey = localKey
	cfg.LocalIdentity = c.localIdentity
	cfg.Logger = c.logger
	// The validator runs on the goroutine that reads the channel, for every
	// OpenSecureChannel request. A renewal it refuses ends the channel
	// (Part 4 §6.1.7): the requests that still wait for the handler are
	// dropped with the writer.
	var w *channelWriter
	var check certCheck
	if validate := c.checkClient; validate != nil {
		cfg.ClientCertificateValidator = func(der []byte) error {
			w.opening.Store(true)
			// A validator of the application that panics or ends the
			// goroutine (runtime.Goexit) refuses the certificate: uasc
			// tells the client and the hook (Bad_InternalError).
			returned := false
			defer func() {
				if !returned {
					check = certCheck{err: ua.StatusBadInternalError}
					w.refused.Store(true)
				}
			}()
			check = validate(der)
			returned = true
			if check.err == nil {
				w.opening.Store(false)
				return nil
			}
			c.logger.Warn("client certificate rejected", "channel_id", conn.ID(), "error", check.err)
			w.refused.Store(true)
			return check.status()
		}
	}
	cfg.ECCSignLegacyKeyLength = c.eccSignLegacyKeyLength
	if c.admit != nil {
		cfg.OpenSecureChannelAdmission = c.openAdmission(ctx, conn.RemoteAddr(), time.Now())
	}

	c.mu.Lock()
	c.secureChannelID++
	c.secureTokenID++
	secureChannelID := c.secureChannelID
	secureTokenID := c.secureTokenID
	sequenceNumber := sequenceNumberSeed(mrand.Int31n)
	c.mu.Unlock()

	// The hook runs on the goroutine that reads the channel, after sc is set.
	var sc *uasc.SecureChannel
	var opened bool
	if hook := c.channelOpened; hook != nil {
		cfg.OpenSecureChannelHook = func(req *ua.OpenSecureChannelRequest, status ua.StatusCode) {
			if status == ua.StatusOK {
				opened = true
			}
			if report := c.channelSecurity; report != nil {
				report(conn.ID(), sc, secureChannelID, req, status)
			}
			if isBad(status) {
				if c.refusedUnpaced(ctx, conn.RemoteAddr(), sc, req) || !c.reportRefusal(ctx, conn.RemoteAddr()) {
					check = certCheck{}
					return
				}
				defer c.reporting.Add(-1)
			}
			hook(sc, secureChannelID, req, status, check)
			check = certCheck{}
		}
	}

	errch := make(chan error, 1)
	sc, err := uasc.NewServerSecureChannel(
		c.endpointURL,
		conn,
		cfg,
		errch,
		secureChannelID,
		sequenceNumber,
		secureTokenID,
	)
	if err != nil {
		c.logger.Error("error creating secure channel for new connection", "error", err)
		return err
	}

	w = newChannelWriter(sc, conn, c.logger, c.writeTimeout, c.maxPending)
	w.sent = c.responseSent
	w.transport = transportOf(ctx)
	if c.inflight != nil {
		w.inflight = &inflightRequests{lim: c.inflight}
	}

	var assigned map[*uasc.SecureChannel]bool
	if c.assigned != nil {
		assigned = c.assigned()
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		_ = conn.Close()
		return io.EOF
	}
	victim, victimID, room := c.makeRoomLocked(assigned)
	if !room {
		c.mu.Unlock()
		c.logger.Warn("connection refused: too many channels", "remote_addr", conn.RemoteAddr(), "max_connections", c.maxChannels)
		c.limits.hit(limConnectionRefused, transportOf(ctx), 1)
		c.refuseBusy(ctx, conn)
		return ua.StatusBadTCPServerTooBusy
	}
	if victim != nil {
		victim.close()
	}
	c.s[secureChannelID] = sc
	c.writers[sc] = w
	total := len(c.s)
	// Add under the lock that Close holds while it collects the channels, so
	// that Close waits for exactly the channels it has seen.
	c.wg.Add(1)
	c.mu.Unlock()
	// The logger is application code: it is not called with c.mu held.
	if victim != nil {
		c.logger.Warn("closing the oldest unused channel without a session: too many channels", "secure_channel_id", victimID, "max_connections", c.maxChannels)
	}
	c.logger.Info("registered new channel", "secure_channel_id", secureChannelID, "total_channels", total)
	// The channel ends here whatever ends it, also application code on this
	// goroutine (a validator, an observer) that ends it (runtime.Goexit).
	if report := c.channelEndedSecurity; report != nil {
		// After channelEnded: the channel is gone.
		defer func() {
			if opened {
				report(conn.ID(), secureChannelID)
			}
		}()
	}
	defer c.channelEnded(sc, w, secureChannelID, &opened)
	if victim != nil {
		c.limits.hit(limConnectionEvicted, victim.transport, 1)
	}

	go w.run()

	// The trust list may have changed since the handshake.
	if c.checkTLSPeer != nil {
		if err := c.checkTLSPeer(conn); err != nil {
			c.logger.Warn("the trust list no longer accepts the TLS client certificate", "remote_addr", conn.RemoteAddr(), "error", err)
			w.close()
		}
	}
	c.receive(ctx, sc, w, secureChannelID)
	return ctx.Err()
}

// channelEnded forgets a channel of RegisterConn that ended. opened reports
// whether it was opened.
func (c *channelBroker) channelEnded(sc *uasc.SecureChannel, w *channelWriter, secureChannelID uint32, opened *bool) {
	defer c.wg.Done()
	sc.ReleaseTokens()

	c.mu.Lock()
	delete(c.s, secureChannelID)
	delete(c.writers, sc)
	c.mu.Unlock()

	// The channel is finished, whatever the reason: release the TCP
	// connection and stop the channel's writer and timers. Without this the
	// socket of every client that disconnected (or sent garbage) stays open
	// until the server shuts down. The connection is closed first so that a
	// response still being written to an unresponsive peer cannot hold up
	// the close.
	w.close()
	<-w.exited
	_ = sc.Close()
	if *opened && c.channelClosed != nil {
		c.channelClosed(secureChannelID)
	}
}

// refusedUnpaced paces a refused request to open the channel sc that took no
// token of WithHandshakeRate for asymmetric work: one with the security
// policy None (or none yet), whatever RequestType it claims, a renewal of a
// channel opened with None too. It waits for a token, as a new connection
// does, before the refusal is audited and reported to the RejectionObserver,
// so that a peer cannot have them made faster than the rate, whatever it
// sends. It reports true if no token came in time: the refusal is then
// counted as LimitHandshakeRefused and not audited or reported one by one.
func (c *channelBroker) refusedUnpaced(ctx context.Context, remote net.Addr, sc *uasc.SecureChannel, req *ua.OpenSecureChannelRequest) bool {
	if c.paceRefused == nil || req == nil {
		return false
	}
	if sc != nil {
		if policy := sc.SecurityPolicyURI(); policy != "" && policy != ua.SecurityPolicyURINone {
			return false
		}
	}
	return !c.paceRefused(ctx, remote, transportOf(ctx))
}

// maxRefusalsReported is how many refused OpenSecureChannel requests are
// audited and reported to the RejectionObserver at the same time.
const maxRefusalsReported = 64

// reportRefusal reports whether a refused OpenSecureChannel request is
// audited and reported to the RejectionObserver one by one. The audit event
// goes to the event history and the observer to application code, which can
// be slow: a refusal that finds maxRefusalsReported others being reported is
// counted as LimitHandshakeRefused instead, so that refusals cannot pile up
// in front of the audit events of other clients, or hold a goroutine each,
// faster than they are reported. When it reports true the caller releases
// c.reporting.
func (c *channelBroker) reportRefusal(ctx context.Context, remote net.Addr) bool {
	if c.reporting.Add(1) <= maxRefusalsReported {
		return true
	}
	c.reporting.Add(-1)
	c.logger.Debug("refused OpenSecureChannel not audited: too many refusals are being reported", "remote_addr", remote, "max", maxRefusalsReported)
	c.limits.hit(limHandshakeRefused, transportOf(ctx), 1)
	return false
}

// openAdmission returns the OpenSecureChannelAdmission of a channel to
// remote, registered at the given time. A new channel has as long to wait
// for its token as it has to send its OpenSecureChannel request: the open
// deadline of uacp, from registered. A renewal waits as long, from the
// request, and then goes ahead.
func (c *channelBroker) openAdmission(ctx context.Context, remote net.Addr, registered time.Time) func(renewal bool) error {
	transport := transportOf(ctx)
	return func(renewal bool) error {
		wait := handshakeWait
		if !renewal {
			wait -= time.Since(registered)
		}
		if !c.admit(ctx, renewal, remote, transport, wait) {
			return ua.StatusBadTCPServerTooBusy
		}
		return nil
	}
}

// receive reads the requests of one channel and hands them to the request
// handler until the channel ends.
//
// The requests of all channels are handled by one goroutine, which can be
// busy for a while (an ActivateSession on a Brainpool policy, a large Browse
// on a loaded machine). The channel is not stalled behind it: the requests
// it has read wait for the handler in a queue of their own, fed in order to
// the handler by forward, and receive goes on reading. That matters for the
// OpenSecureChannel requests, which are answered right here: a renewal that
// the client sent in time must not sit unread in the socket behind requests
// that wait for the handler while the lifetime of the token it renews runs
// out (Part 4 §5.6.2.1). The in-flight slots still bound what a channel may
// queue, so a client that does not read its responses is held off by TCP
// back pressure as before.
func (c *channelBroker) receive(ctx context.Context, sc *uasc.SecureChannel, w *channelWriter, secureChannelID uint32) {
	queue := make(chan inbound, cap(w.slots))
	forwarded := make(chan struct{})
	go c.forward(ctx, w, queue, forwarded)
	// Whatever ends the channel, the requests read before the end are still
	// handled (a CloseSession before the CloseSecureChannel, say) before the
	// channel is torn down; forward stops early only when the writer or the
	// server is gone.
	defer func() {
		close(queue)
		<-forwarded
		// The requests forward did not hand on end here.
		for in := range queue {
			w.unread(in.reqID)
		}
	}()

	// A panic while decoding a message cannot be attributed to a request
	// (it has not been decoded) and leaves the stream in an unknown state.
	// It ends this channel, not the process.
	defer func() {
		if r := recover(); r != nil {
			logPanic(c.logger, "receiving on a secure channel", r, "secure_channel_id", secureChannelID)
		}
	}()

	for {
		select {
		case <-ctx.Done():
			// The server is shutting down: an expected end of the channel.
			c.logger.Info("context done, closing secure channel", "secure_channel_id", secureChannelID)
			return
		case <-w.done:
			return
		default:
		}

		msg := sc.Receive(ctx)
		if msg.Err == io.EOF {
			// The client sent CloseSecureChannel (Part 4 §5.6.3) or closed
			// the connection: the normal end of a channel, logged at the
			// level its opening is. Protocol errors, decode failures and
			// timeouts take the paths below and stay Warn / Error.
			c.logger.Info("secure channel closed", "secure_channel_id", secureChannelID)
			return
		}
		if msg.Err != nil {
			c.logger.Info("secure channel message error", "secure_channel_id", secureChannelID, "request_id", msg.RequestID, "error", msg.Err)
			// A per-request decoding/processing error must not tear down the
			// whole channel. When the failure can be correlated to a request
			// (RequestID != 0), return a ServiceFault so the caller fails
			// fast instead of blocking until its timeout, then keep serving.
			// Only unrecoverable/connection-level errors (RequestID == 0)
			// close the channel.
			if msg.RequestID != 0 {
				c.logger.Warn("request error, returning service fault",
					"secure_channel_id", secureChannelID, "request_id", msg.RequestID, "error", msg.Err)
				fault := &ua.ServiceFault{ResponseHeader: faultHeader(msg.Err)}
				if !w.acquire(ctx) {
					return
				}
				if !w.inflight.admit(ctx, w.done, msg.RequestID, 0, w.transport) {
					w.release()
					return
				}
				if err := w.send(msg.RequestID, fault); err != nil {
					c.logger.Error("error sending service fault", "secure_channel_id", secureChannelID, "error", err)
					return
				}
				continue
			}
			c.logger.Error("secure channel error", "secure_channel_id", secureChannelID, "error", msg.Err)
			if w.refused.Load() {
				w.close()
			}
			return
		}
		if msg.Request() == nil {
			// OpenSecureChannel is answered inside Receive, and a server has
			// no use for anything that is not a request.
			if resp := msg.Response(); resp != nil {
				c.logger.Error("server received a response", "secure_channel_id", secureChannelID, "type", fmt.Sprintf("%T", resp))
			}
			continue
		}

		if w.refused.Load() {
			c.logger.Debug("dropping a request of a client whose certificate is not accepted", "secure_channel_id", secureChannelID, "request_id", msg.RequestID)
			continue
		}

		w.touch()
		if c.onRequest != nil {
			if hdr := msg.Request().Header(); hdr != nil {
				c.onRequest(sc, hdr)
			}
		}

		// Take an in-flight slot before queueing the request. This is what
		// applies back pressure to a client that sends requests faster than
		// it reads the responses, and it keeps the queue from filling up: it
		// has room for every slot.
		if !w.acquire(ctx) {
			return
		}
		// Then a place among the requests in flight of all channels
		// (WithMaxRequestsInFlight): the channel is not read meanwhile.
		if !w.inflight.admit(ctx, w.done, msg.RequestID, int64(msg.Memory()), w.transport) {
			w.release()
			return
		}
		queue <- inbound{reqID: msg.RequestID, req: msg.Request(), sc: sc, secureChannelID: secureChannelID, w: w}
	}
}

// refusedDrainTimeout bounds how long a channel whose client certificate a
// new trust list does not accept is kept for the responses in flight.
const refusedDrainTimeout = 5 * time.Second

// recheckChannels closes the open channels whose client certificate validate
// does not accept, after a change of the trust list: "Once the Method
// response is returned the Server shall force existing SecureChannels
// affected by the changes to renegotiate and use the new Server Certificate
// and/or TrustLists. Servers may close SecureChannels without discarding any
// Sessions or Subscriptions" (OPC 10000-12 §7.10.9). The requests the server
// has received, ApplyChanges among them, are answered first, and no new ones
// are taken. A channel whose OpenSecureChannel request is being refused sends
// the Error message (Part 6 §7.1.5) first.
//
// A channel that is being opened with the list before is not missed: it is
// registered, with its certificate, before the validator is asked. The
// certificates are validated without the lock of the broker.
//
// audit is told the result of each validation.
func (c *channelBroker) recheckChannels(validate func([]byte) certCheck, audit func(cert []byte, check certCheck) []byte) {
	type result struct {
		cert  []byte
		check certCheck
	}
	var results []result
	defer func() {
		for _, r := range results {
			audit(r.cert, r.check)
		}
	}()
	c.mu.Lock()
	channels := maps.Clone(c.s)
	if c.closed {
		channels = nil
	}
	c.mu.Unlock()
	ids := slices.Sorted(maps.Keys(channels))
	// A validator that ends the goroutine (runtime.Goexit) leaves channels
	// not validated: they are closed, as their clients' next
	// OpenSecureChannel is validated.
	next := 0
	defer func() {
		for _, id := range ids[next:] {
			c.refuseChannel(id, channels[id], ua.StatusBadInternalError)
		}
	}()
	for _, id := range ids {
		sc := channels[id]
		cert := sc.RemoteCertificate()
		if len(cert) == 0 {
			next++
			continue
		}
		check := c.validateAgain(validate, cert)
		next++
		results = append(results, result{cert, check})
		if check.err != nil {
			c.refuseChannel(id, sc, check.err)
		}
	}
}

// validateAgain validates the certificate of an open channel. A validator
// that panics refuses it (Bad_InternalError).
func (c *channelBroker) validateAgain(validate func([]byte) certCheck, cert []byte) (check certCheck) {
	defer func() {
		if r := recover(); r != nil {
			logPanic(c.logger, "validating the client certificate of a secure channel", r)
			check = certCheck{err: ua.StatusBadInternalError}
		}
	}()
	return validate(cert)
}

// refuseChannel closes a channel whose client certificate is not accepted,
// unless it has ended.
func (c *channelBroker) refuseChannel(id uint32, sc *uasc.SecureChannel, reason error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.s[id] != sc {
		return
	}
	c.logger.Warn("the trust list no longer accepts the client certificate, closing the secure channel", "secure_channel_id", id, "error", reason)
	w := c.writers[sc]
	w.refused.Store(true)
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		w.drain(refusedDrainTimeout)
		_ = sc.Close()
		w.close()
	}()
}

// recheckTLS closes the channels on opc.wss whose TLS client certificate is not
// accepted any longer, as recheckChannels does.
func (c *channelBroker) recheckTLS() {
	c.mu.Lock()
	channels := make(map[uint32]*channelWriter, len(c.s))
	for id, sc := range c.s {
		channels[id] = c.writers[sc]
	}
	c.mu.Unlock()
	for id, w := range channels {
		if err := c.checkTLSPeer(w.conn); err != nil {
			c.refuseChannel(id, w.sc, err)
		}
	}
}

// spawn runs f on a goroutine that Close waits for.
func (c *channelBroker) spawn(f func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		f()
	}()
}

// forward hands the requests receive queued for a channel to the request
// handler, in the order they were read, until the queue is closed and empty
// or the channel's writer or ctx ends. It closes done when it returns.
func (c *channelBroker) forward(ctx context.Context, w *channelWriter, queue <-chan inbound, done chan<- struct{}) {
	defer close(done)
	for in := range queue {
		select {
		case <-ctx.Done():
			w.unread(in.reqID)
			return
		case <-w.done:
			w.unread(in.reqID)
			return
		case c.msgChan <- in:
		}
	}
}

// channelCount returns the number of SecureChannels the broker keeps, those
// that WithMaxConnections bounds.
func (c *channelBroker) channelCount() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.s)
}

// addWriter registers the response writer of a channel that has no
// connection of its own (the virtual channels of HTTPS).
func (c *channelBroker) addWriter(sc *uasc.SecureChannel, w *channelWriter) {
	c.mu.Lock()
	c.writers[sc] = w
	c.mu.Unlock()
}

// removeWriter unregisters a writer registered with addWriter.
func (c *channelBroker) removeWriter(sc *uasc.SecureChannel) {
	c.mu.Lock()
	delete(c.writers, sc)
	c.mu.Unlock()
}

// writer returns the response writer of a registered channel, or nil.
func (c *channelBroker) writer(sc *uasc.SecureChannel) *channelWriter {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.writers[sc]
}

// faultHeader builds a ResponseHeader for a ServiceFault returned in response
// to a request-scoped error. If the error is a ua.StatusCode it is used
// directly; otherwise the fault reports a generic decoding error.
func faultHeader(err error) *ua.ResponseHeader {
	status := ua.StatusBadDecodingError
	if sc, ok := err.(ua.StatusCode); ok {
		status = sc
	}
	return &ua.ResponseHeader{
		Timestamp:          time.Now(),
		ServiceResult:      status,
		ServiceDiagnostics: &ua.DiagnosticInfo{},
		StringTable:        []string{},
		AdditionalHeader:   ua.NewExtensionObject(nil),
	}
}

const brokerCloseTimeout = 10 * time.Second

// Close gracefully closes all secure channels.
// The provided context controls the deadline for waiting on in-flight
// goroutines. If ctx is nil or has no deadline, a default timeout is used.
func (c *channelBroker) Close(ctx context.Context) error {
	var err error
	c.mu.Lock()
	c.closed = true
	channels := make([]*uasc.SecureChannel, 0, len(c.s))
	for _, s := range c.s {
		channels = append(channels, s)
	}
	c.mu.Unlock()
	// Closing writes to the connection, so do it without holding the lock.
	// One that does not take it must not hold up the others.
	var closing sync.WaitGroup
	for _, s := range channels {
		closing.Go(func() { _ = s.Close() })
	}
	closing.Wait()

	// Wait for all goroutines to finish or context to expire.
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.wg.Wait()
	}()

	if ctx == nil {
		ctx = context.Background()
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, brokerCloseTimeout)
		defer cancel()
	}

	select {
	case <-done:
	case <-ctx.Done():
		c.logger.Error("CloseAll: timed out waiting for channels to exit")
	}

	return err
}

// reopen accepts connections again, for a server that is started again.
func (c *channelBroker) reopen() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = false
}

func (c *channelBroker) ReadMessage(ctx context.Context) (inbound, bool) {
	select {
	case <-ctx.Done():
		return inbound{}, false
	case in := <-c.msgChan:
		return in, true
	}
}
