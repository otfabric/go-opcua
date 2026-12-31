// SPDX-License-Identifier: MIT

package uasc

import (
	"bytes"
	"context"
	"crypto"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"

	"github.com/otfabric/go-opcua/internal/callback"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/decodemem"
	"github.com/otfabric/go-opcua/internal/receipt"
	"github.com/otfabric/go-opcua/internal/reqhandle"
	"github.com/otfabric/go-opcua/internal/trustlist"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uacp"
	"github.com/otfabric/go-opcua/uapolicy"
)

const (
	timeoutLeniency = 250 * time.Millisecond
	MaxTimeout      = math.MaxUint32 * time.Millisecond
)

type channelKind int

const (
	client channelKind = iota
	server
)

// ResponseHandler handles the response of a service request and
// is used by the client.
type ResponseHandler func(ua.Response) error

// MessageBody is the content of a secure channel message sent
// between a client and a server and represents a service
// request or response.
type MessageBody struct {
	RequestID       uint32
	SecureChannelID uint32
	Err             error

	body any
	// memory is about the memory body holds (ua.DecodeServiceMemory).
	memory int
}

func (b MessageBody) Request() ua.Request {
	if x, ok := b.body.(ua.Request); ok {
		return x
	}
	return nil
}

// Memory returns about how many bytes of memory the decoded service object
// of the message holds, as ua.DecodeServiceMemory counts them; 0 for a
// message without one.
func (b MessageBody) Memory() int { return b.memory }

func (b MessageBody) Response() ua.Response {
	if x, ok := b.body.(ua.Response); ok {
		return x
	}
	return nil
}

type SecureChannel struct {
	// log is the logger of cfg.Logger.
	log *callback.Logger

	endpointURL string

	// c is the uacp connection
	c *uacp.Conn

	// cfg is the configuration for the secure channel.
	cfg *Config

	// time returns the current time. When not set it defaults to time.Now().
	time func() time.Time

	// closing is channel used to indicate to go routines that the secure channel is closing
	closing      chan struct{}
	disconnected chan struct{}

	// refused is the error of an Error message of the peer before the channel was
	// open, nil without one.
	refused atomic.Pointer[error]

	// startDispatcher ensures only one dispatcher is running
	startDispatcher sync.Once

	// requestID is a "global" counter shared between multiple channels and tokens
	requestID   uint32
	requestIDMu sync.Mutex

	// instances maps secure channel IDs to a list to channel states
	instances      map[uint32][]*channelInstance
	activeInstance *channelInstance
	instancesMu    sync.Mutex

	// successor is the token a server channel issued in a renewal and does
	// not send with yet, nil without one, and successorUsed records that the
	// client has sent with it (secure_channel_renew.go). Both are guarded by
	// instancesMu.
	successor     *channelInstance
	successorUsed bool

	// renewed is closed when the token of a client channel is replaced: its
	// scheduled renewal ends (guarded by instancesMu).
	renewed chan struct{}

	// maxLifetime is the longest SecurityToken lifetime (ms) a server channel
	// grants; captured from the configured lifetime on the first open.
	maxLifetime uint32

	// renewing is set on a server channel while a renewal that was received
	// in full is being processed, and expiryDeferred holds the token whose
	// lifetime ran out meanwhile; see scheduleServerTokenExpiry. Both are
	// guarded by instancesMu.
	renewing       bool
	expiryDeferred *channelInstance

	// sendGate keeps requests and token renewal apart (send_gate.go).
	sendGate sendGate

	// signing is set while a custom signer runs (signAsymmetric).
	signing atomic.Bool

	// openWaitCh is closed by the open() call that sent request openWaitID
	// when it returns. The dispatcher waits for it after forwarding the
	// OpenSecureChannelResponse to that request, so that no new messages
	// are read while the channel's crypto state is being updated. It is
	// nil while no open() is waiting for a response.
	//
	// The wait belongs to one request: an open() that ended without a
	// response (timeout, cancellation) must not release the dispatcher
	// early when the response of a later open() arrives.
	openWaitMu sync.Mutex
	openWaitID uint32
	openWaitCh chan struct{}

	// handlers maps request ids to the requests waiting for their response
	handlers   map[uint32]pendingRequest
	handlersMu sync.Mutex

	// chunks maintains a temporary list of chunks for a given request ID
	chunks   map[uint32][]*MessageChunk
	chunksMu sync.Mutex
	// chunkBytes is the number of body bytes in chunks for a request ID, so
	// that a message larger than MaxMessageSize is refused while its chunks
	// arrive rather than after all of them have been buffered. It is
	// guarded by chunksMu.
	chunkBytes map[uint32]int
	// chunksTotal is the sum of chunkBytes: the body bytes of all partial
	// messages buffered on the channel. It is guarded by chunksMu.
	chunksTotal int64
	// chunksAborted holds the request IDs whose collection was given up
	// (too many chunks or bytes): their remaining chunks are dropped up to
	// and including the final one, rather than collected again and merged
	// into a message of their own. It is guarded by chunksMu.
	chunksAborted map[uint32]struct{}

	// openingInstance is a temporary var that allows the dispatcher know how to handle a open channel request
	// note: we only allow a single "open" request in flight at any point in time. The mutex is held for the entire
	// duration of the "open" request.
	//
	// On a client open() sets and clears it while the dispatcher looks at
	// it for every OpenSecureChannel message it receives, solicited or
	// not: both go through opening() and setOpening().
	openingInstance   *channelInstance
	openingMu         sync.Mutex
	openingInstanceMu sync.Mutex

	// opener is nil before the first chunk of a server channel. Only the
	// receive loop uses it.
	opener *channelOpener

	// errorCh receive dispatcher errors
	errch chan<- error

	// required for the server channel

	// // secureChannelID is a unique identifier for the SecureChannel assigned by the Server.
	// // If a Server receives a SecureChannelId which it does not recognize it shall return an
	// // appropriate transport layer error.
	// //
	// // When a Server starts the first SecureChannelId used should be a value that is likely to
	// // be unique after each restart. This ensures that a Server restart does not cause
	// // previously connected Clients to accidentally ‘reuse’ SecureChannels that did not belong
	// // to them.
	// secureChannelID uint32

	// // sequenceNumber is a monotonically increasing sequence number assigned by the sender to each
	// // MessageChunk sent over the SecureChannel.
	// sequenceNumber uint32

	// // securityTokenID is a unique identifier for the SecureChannel SecurityToken used to secure the Message.
	// // This identifier is returned by the Server in an OpenSecureChannel response Message.
	// // If a Server receives a TokenId which it does not recognize it shall return an appropriate
	// // transport layer error.
	// securityTokenID uint32

	// kind indicates whether this is a server or a client channel.
	kind channelKind

	// serverCert and serverThumbprint are the RemoteCertificate and the
	// Thumbprint of cfg when a client channel was made. A reconnect changes
	// those of cfg when the server has a new certificate, for the next
	// channel; this one keeps its own.
	serverCert       []byte
	serverThumbprint []byte

	// peerCert is the certificate a client opened this (server) channel
	// with. It is kept apart from cfg so that it can be read while the
	// channel is in use.
	peerCert atomic.Pointer[[]byte]

	// lastReceivedSequenceNumber is the sequence number of the chunk that
	// was received last. The policies with authenticated encryption need it
	// to open the next chunk.
	lastReceivedSequenceNumber atomic.Uint32

	// receivedAny is set once the first chunk has been received: from then
	// on the sequence numbers of a secured channel have to be contiguous.
	// Only the goroutine that reads the chunks uses it.
	receivedAny bool

	// binding and keyChain are the state of the SecureChannelEnhancements
	// of OPC UA 1.05.07 (see channel_binding.go). keyChain is the key
	// material the next renewal is chained to; only the goroutine that
	// handles OpenSecureChannel messages uses it.
	binding  channelBinding
	keyChain []byte

	closeOnce sync.Once

	// direct is the transport of a channel without UACP connection and
	// secure conversation: HTTPS (NewHTTPSChannel, NewHTTPSJSONChannel) or
	// WebSockets with JSON messages (NewWebSocketJSONChannel).
	direct *directTransport
}

func NewSecureChannel(endpoint string, c *uacp.Conn, cfg *Config, errCh chan<- error) (*SecureChannel, error) {
	return newSecureChannel(endpoint, c, cfg, client, errCh)
}

// NewCryptoChannel returns a SecureChannel that can exercise the session and
// user-token cryptographic helpers without an underlying UACP connection.
// It must not be used for Open/SendRequest.
func NewCryptoChannel(cfg *Config) *SecureChannel {
	if cfg == nil {
		panic("uasc: NewCryptoChannel: cfg is nil")
	}
	return &SecureChannel{cfg: cfg, log: callback.NewLogger(cfg.Logger)}
}

func NewServerSecureChannel(endpoint string, c *uacp.Conn, cfg *Config, errCh chan<- error, secureChannelID, sequenceNumber, securityTokenID uint32) (*SecureChannel, error) {
	s, err := newSecureChannel(endpoint, c, cfg, server, errCh)
	if err != nil {
		return nil, err
	}

	s.openingInstance = newChannelInstance(s)
	s.openingInstance.secureChannelID = secureChannelID
	s.openingInstance.sequenceNumber = sequenceNumber
	s.openingInstance.securityTokenID = securityTokenID

	return s, nil
}

func newSecureChannel(endpoint string, c *uacp.Conn, cfg *Config, kind channelKind, errCh chan<- error) (*SecureChannel, error) {
	if c == nil {
		return nil, errors.ErrNotConnected
	}

	if cfg == nil {
		return nil, fmt.Errorf("%w: no secure channel config", errors.ErrInvalidSecurityConfig)
	}

	if errCh == nil {
		return nil, fmt.Errorf("%w: no error channel", errors.ErrInvalidState)
	}

	switch {
	case cfg.SecurityPolicyURI == ua.SecurityPolicyURINone && cfg.SecurityMode != ua.MessageSecurityModeNone:
		return nil, fmt.Errorf("%w: policy '%s' cannot be used with '%s'", errors.ErrInvalidSecurityConfig, cfg.SecurityPolicyURI, cfg.SecurityMode)
	case cfg.SecurityPolicyURI != ua.SecurityPolicyURINone && (cfg.SecurityMode != ua.MessageSecurityModeSignAndEncrypt && cfg.SecurityMode != ua.MessageSecurityModeSign):
		return nil, fmt.Errorf("%w: policy '%s' can only be used with '%s' or '%s'", errors.ErrInvalidSecurityConfig, cfg.SecurityPolicyURI, ua.MessageSecurityModeSign, ua.MessageSecurityModeSignAndEncrypt)
	case cfg.SecurityPolicyURI != ua.SecurityPolicyURINone && cfg.localKey() == nil:
		return nil, fmt.Errorf("%w: policy '%s' requires a private key", errors.ErrInvalidSecurityConfig, cfg.SecurityPolicyURI)
	}
	// A client names its policy up front. Refuse one that is not implemented
	// here, by name: otherwise the first thing to fail is whatever the policy
	// needs and this library cannot do, such as parsing a server certificate
	// with a brainpool or Ed448 key ("x509: unsupported elliptic curve").
	if kind == client && !uapolicy.IsSupported(cfg.SecurityPolicyURI) {
		return nil, fmt.Errorf("%w: %s", errors.ErrUnsupportedSecurityPolicy, cfg.SecurityPolicyURI)
	}
	if kind == client {
		if err := cfg.checkPolicy(cfg.SecurityPolicyURI); err != nil {
			return nil, err
		}
	}

	s := &SecureChannel{
		endpointURL:  endpoint,
		c:            c,
		cfg:          cfg,
		log:          callback.NewLogger(cfg.Logger),
		requestID:    cfg.RequestIDSeed,
		kind:         kind,
		errch:        errCh,
		closing:      make(chan struct{}),
		disconnected: make(chan struct{}),
		instances:    make(map[uint32][]*channelInstance),
		chunks:       make(map[uint32][]*MessageChunk),
		handlers:     make(map[uint32]pendingRequest),
	}
	if kind == client {
		s.serverCert, s.serverThumbprint = cfg.RemoteCertificate, cfg.Thumbprint
	}

	return s, nil
}

// RemoteAddr returns the address of the peer, nil for a channel without a
// connection (an HTTPS or crypto-only channel).
func (s *SecureChannel) RemoteAddr() net.Addr {
	if s.c == nil {
		return nil
	}
	return s.c.RemoteAddr()
}

// IsWebSocket reports whether the connection of the channel is a WebSocket
// (opc.wss with opcua+uacp).
func (s *SecureChannel) IsWebSocket() bool { return s.c != nil && s.c.IsWebSocket() }

// SecurityMode returns the message security mode configured for this channel.
func (s *SecureChannel) SecurityMode() ua.MessageSecurityMode {
	return s.cfg.SecurityMode
}

// RemoteCertificate returns the DER encoded application instance certificate
// of the peer: on a server channel the certificate the client opened the
// channel with, on a client channel the configured server certificate. It is
// nil for a channel without security.
func (s *SecureChannel) RemoteCertificate() []byte {
	if p := s.peerCert.Load(); p != nil {
		return *p
	}
	switch {
	case s.kind == server && s.c != nil:
		return nil // not opened yet, or without security
	case s.serverCert != nil:
		return s.serverCert
	default:
		return s.cfg.RemoteCertificate
	}
}

// SecurityPolicyURI returns the security policy URI configured for this channel.
func (s *SecureChannel) SecurityPolicyURI() string {
	return s.cfg.SecurityPolicyURI
}

func (s *SecureChannel) getActiveChannelInstance() (*channelInstance, error) {
	s.instancesMu.Lock()
	defer s.instancesMu.Unlock()
	if s.activeInstance == nil {
		return nil, errors.ErrSecureChannelClosed
	}
	return s.activeInstance, nil
}

// deliver hands msg to the handler h. Its channel holds one message; an
// error delivered earlier without ending the request may still be there.
func (s *SecureChannel) deliver(h pendingRequest, msg *MessageBody) {
	select {
	case h.ch <- msg:
	default:
		s.log.Warn("unexpected state: channel write should always succeed", "channel_id", s.c.ID(), "request_id", msg.RequestID)
	}
}

// receiveFault, set by tests only, is called for each chunk received: it
// stands in for a fault on the receive goroutine.
var receiveFault atomic.Pointer[func(*SecureChannel)]

func (s *SecureChannel) dispatcher() {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	defer func() {
		close(s.disconnected)
	}()

	// A panic while receiving cannot be attributed to a request and leaves
	// the stream in an unknown state. It ends this channel, as it does on a
	// server (the channel broker recovers too), not the process.
	defer func() {
		if r := recover(); r != nil {
			s.log.Error("panic receiving on secure channel", "channel_id", s.c.ID(), "panic", r, "stack", string(debug.Stack()))
			msg := &MessageBody{Err: fmt.Errorf("uasc: panic receiving on secure channel: %v: %w", r, ua.StatusBadInternalError)}
			_ = s.c.Close()
			s.failHandlers(msg)
			select {
			case s.errch <- msg.Err:
			default:
			}
		}
	}()

	for {
		select {
		case <-s.closing:
			return
		default:
			msg := s.Receive(ctx)
			if msg.Err != nil && s.notifyMonitor(msg, s.pending(msg.RequestID).opts) {
				select {
				case <-s.closing:
					return
				default:
					select {
					case s.errch <- s.monitorError(msg):
					default:
					}
				}
			}

			if msg.Err == io.EOF {
				return
			}

			if msg.Err != nil {
				s.log.Debug("error", "channel_id", s.c.ID(), "request_id", msg.RequestID, "error", msg.Err)

				h, ok := s.popHandler(msg.RequestID)
				if !ok && msg.RequestID == 0 {
					// Connection-level error (e.g. OPC UA ERR message from the server)
					// carries no request ID. Broadcast it to all pending handlers so
					// callers receive the specific OPC UA status code rather than bare
					// io.EOF when the disconnected channel fires on the next loop.
					// A peer that refuses the connection can send it before the
					// client has a request to open the channel: see refusal.
					opening := s.activeInstanceOrNil() == nil
					if opening {
						s.refused.Store(&msg.Err)
					}
					s.failHandlers(msg)
					if opening {
						return
					}
				} else if ok {
					select {
					case h.ch <- msg:
					default:
					}
				}
				continue
			} else {
				s.log.Debug("received", "channel_id", s.c.ID(), "request_id", msg.RequestID, "type", fmt.Sprintf("%T", msg.body))
			}

			h, ok := s.popHandler(msg.RequestID)

			if !ok {
				s.log.Debug("no handler", "channel_id", s.c.ID(), "request_id", msg.RequestID, "type", fmt.Sprintf("%T", msg.body))
				continue
			}

			// Track whether the dispatcher needs to wait for open() to
			// finish updating the crypto state before reading the next message.
			isOpenResp := false
			if _, ok := msg.Response().(*ua.OpenSecureChannelResponse); ok {
				isOpenResp = true
			}

			s.log.Debug("sending to handler", "channel_id", s.c.ID(), "request_id", msg.RequestID, "type", fmt.Sprintf("%T", msg.body))
			h.opts.Notify(msg.Response())
			s.deliver(h, msg)

			if isOpenResp {
				// Wait for the open() that sent this request to finish
				// updating the channel's crypto state. If it is gone
				// already there is nothing to wait for.
				if done := s.openWait(msg.RequestID); done != nil {
					select {
					case <-done:
					case <-s.closing:
						return
					}
				}
			}
		}
	}
}

// notifyMonitor reports whether a failed message should be forwarded to the
// connection monitor (via errch) to drive reconnection.
//
// Connection- and transport-level failures (no decoded response body, e.g.
// io.EOF, decode errors, message-abort) are always forwarded. A message that
// carries a fully decoded response is an operation-level ServiceFault: it is
// returned to the waiting caller and must NOT tear down the channel, unless the
// fault indicates that the secure channel, session, or subscriptions must be
// recreated (which only the monitor can do) and the request, sent with opts,
// does not keep it to its caller.
func (s *SecureChannel) notifyMonitor(msg *MessageBody, opts receipt.Options) bool {
	if msg.Response() == nil {
		return true
	}
	return isReconnectTrigger(msg.Err) && !opts.Keeps(msg.Err)
}

// RequestFault is how the secure channel reports a service fault that asks
// for recovery (an invalid session or subscription) to its error channel:
// the fault, and the authentication token of the request it answers. A
// session fault is only news about the session the request was sent in; the
// receiver can tell a fault of a session it has left from one of the session
// it uses.
type RequestFault struct {
	Err error
	// AuthToken is the authentication token the request was sent with, nil
	// for a request outside a session.
	AuthToken *ua.NodeID
}

func (f *RequestFault) Error() string { return f.Err.Error() }
func (f *RequestFault) Unwrap() error { return f.Err }

// monitorError is the error the dispatcher reports for a failed msg: a
// service fault as a RequestFault, anything else as it is.
func (s *SecureChannel) monitorError(msg *MessageBody) error {
	if msg.Response() == nil {
		return msg.Err
	}
	return &RequestFault{Err: msg.Err, AuthToken: s.pending(msg.RequestID).authToken}
}

// isReconnectTrigger reports whether a service-level fault requires the secure
// channel, session, or subscriptions to be recreated. These are the status
// codes the client's connection monitor acts on; every other operation-level
// fault is delivered to the caller without disturbing the connection.
// BadNoSubscription is not one: only a Publish request gets it, and only the
// client's publish loop knows whether it is stale (a subscription was
// recreated while the request was under way).
func isReconnectTrigger(err error) bool {
	switch {
	case errors.Is(err, ua.StatusBadSecureChannelIDInvalid),
		errors.Is(err, ua.StatusBadSessionIDInvalid),
		errors.Is(err, ua.StatusBadSubscriptionIDInvalid),
		errors.Is(err, ua.StatusBadCertificateInvalid):
		return true
	default:
		return false
	}
}

// Receive receives message chunks from the secure channel, decodes and forwards
// them to the registered callback channel, if there is one. Otherwise,
// the message is dropped.
func (s *SecureChannel) Receive(ctx context.Context) *MessageBody {
	// A renewal that readChunk took up is done with when Receive returns,
	// whether it was answered or failed.
	defer s.endRenewalProcessing()
	for {
		select {
		case <-ctx.Done():
			return &MessageBody{Err: ctx.Err()}

		default:
			chunk, err := s.readChunk()
			if err == io.EOF {
				s.log.Debug("read chunk EOF", "channel_id", s.c.ID())
				return &MessageBody{Err: err}
			}

			if err != nil {
				return &MessageBody{Err: err}
			}

			hdr := chunk.Header
			reqID := chunk.RequestID

			msg := &MessageBody{
				RequestID:       reqID,
				SecureChannelID: chunk.SecureChannelID,
			}

			if f := receiveFault.Load(); f != nil {
				(*f)(s)
			}
			if s.debug() {
				s.log.Debug("recv", "channel_id", s.c.ID(), "request_id", reqID, "message_type", string(hdr.MessageType), "chunk_type", string([]byte{hdr.ChunkType}), "bytes", hdr.MessageSize)
			}

			s.chunksMu.Lock()

			if _, ok := s.chunksAborted[reqID]; ok {
				// The rest of a message that was refused: its error has
				// been reported. The final or abort chunk ends it.
				if hdr.ChunkType != ChunkTypeIntermediate {
					delete(s.chunksAborted, reqID)
				}
				s.chunksMu.Unlock()
				s.log.Debug("dropping chunk of a refused message", "channel_id", s.c.ID(), "request_id", reqID, "chunk_type", string([]byte{hdr.ChunkType}))
				continue
			}

			// The chunks of a message have its type. Those of two types
			// are secured with different keys.
			if open := s.chunks[reqID]; len(open) > 0 && open[0].MessageType != hdr.MessageType {
				return s.refuseMessage(fmt.Sprintf("%s chunk in a %s message", hdr.MessageType, open[0].MessageType))
			}

			switch hdr.ChunkType {
			case 'A':
				s.dropChunks(reqID)
				s.chunksMu.Unlock()

				msga := new(MessageAbort)
				if _, err := msga.Decode(chunk.Data); err != nil {
					s.log.Debug("invalid MSGA chunk", "channel_id", s.c.ID(), "request_id", reqID, "error", err)
					msg.Err = ua.StatusBadDecodingError
					return msg
				}

				return &MessageBody{RequestID: reqID, Err: ua.StatusCode(msga.ErrorCode)}

			case 'C':
				// MaxChunkCount and MaxMessageSize bound the whole message,
				// the size counting its unencrypted body (Part 6 §7.1.2.3,
				// §7.1.2.4). Zero means no limit. A message over either is
				// refused at the chunk that goes over it, and the chunks
				// still to come for it are dropped.
				//
				// The partial messages of the channel together are bounded
				// too: at most maxOpenMessages request IDs and
				// partialBytesLimit bytes. Going over either drops what is
				// buffered and closes the connection (the receiver closes
				// it on Bad_TcpMessageTooLarge, Part 6 §7.1.5).
				if _, open := s.chunks[reqID]; !open && len(s.chunks) >= maxOpenMessages {
					return s.partialOverflow(fmt.Sprintf("more than %d partial messages", maxOpenMessages))
				}
				if hdr.MessageType == "OPN" && len(s.chunks[reqID]) >= maxOpenChunks {
					return s.partialOverflow(fmt.Sprintf("more than %d chunks in an OpenSecureChannel message", maxOpenChunks))
				}
				s.chunks[reqID] = append(s.chunks[reqID], chunk.retained())
				if s.chunkBytes == nil {
					s.chunkBytes = make(map[uint32]int)
				}
				total := s.chunkBytes[reqID] + len(chunk.Data)
				s.chunkBytes[reqID] = total
				s.chunksTotal += int64(len(chunk.Data)) + chunkOverhead
				if n, limit := len(s.chunks[reqID]), s.c.MaxChunkCount(); limit > 0 && int64(n) > int64(limit) {
					s.abortChunks(reqID)
					s.chunksMu.Unlock()
					msg.Err = fmt.Errorf("%w: %d > %d", errors.ErrTooManyChunks, n, limit)
					return msg
				}
				if limit := s.c.MaxMessageSize(); limit > 0 && int64(total) > int64(limit) {
					s.abortChunks(reqID)
					s.chunksMu.Unlock()
					msg.Err = fmt.Errorf("%w: more than %d bytes", errors.ErrMessageTooLarge, limit)
					return msg
				}
				if limit := s.partialBytesLimit(); limit > 0 && s.chunksTotal > limit {
					return s.partialOverflow(fmt.Sprintf("more than %d bytes in partial messages", limit))
				}
				s.chunksMu.Unlock()
				continue
			}

			// merge chunks
			all := append(s.chunks[reqID], chunk)
			s.dropChunks(reqID)

			s.chunksMu.Unlock()

			b := mergeChunks(all)

			if limit := s.c.MaxMessageSize(); limit > 0 && int64(len(b)) > int64(limit) {
				msg.Err = fmt.Errorf("%w: %d > %d", errors.ErrMessageTooLarge, len(b), limit)
				return msg
			}

			// The client dispatcher only receives responses so extracting
			// the error from the ResponseHeader is correct here. Server-side
			// request error handling lives in the server (Server.serve).
			//
			// Since we are not decoding the ResponseHeader separately
			// we need to drop every message that has an error since we
			// cannot get to the RequestHandle in the ResponseHeader.
			// To fix this we must a) decode the ResponseHeader separately
			// and subsequently remove it and the TypeID from all service
			// structs and tests. We also need to add a deadline to all
			// handlers and check them periodically to time them out.
			body, memory, err := s.decodeAdmitted(hdr.MessageType, reqID, b)
			if err != nil {
				msg.Err = err
				return msg
			}

			msg.body, msg.memory = body, memory

			// An OPN message carries OpenSecureChannel (Part 6 §6.7.4):
			// its sender is not known before it is answered. The other
			// services travel in MSG messages.
			if reason := s.misplaced(hdr.MessageType, body); reason != "" {
				s.chunksMu.Lock()
				return s.refuseMessage(reason)
			}

			// Only server channels should process incoming
			// OpenSecureChannelRequests. A client receiving one is a
			// protocol error.
			if req, ok := msg.Request().(*ua.OpenSecureChannelRequest); ok {
				if s.kind != server {
					msg.Err = ua.StatusBadServiceUnsupported
					return msg
				}
				err := s.handleOpenSecureChannelRequest(reqID, req)
				if err != nil {
					s.log.Debug("handling failed", "channel_id", s.c.ID(), "request_id", reqID, "type", fmt.Sprintf("%T", req), "error", err)
					return &MessageBody{Err: err}
				}
				return &MessageBody{}
			}

			// If the service status is not OK then bubble
			// that error up to the caller.
			if resp := msg.Response(); resp != nil {
				if status := resp.Header().ServiceResult; status != ua.StatusOK {
					msg.Err = status
					return msg
				}
			}

			return msg
		}
	}
}

// decodeAdmitted decodes the message b once Config.DecodeAdmission has
// admitted the memory that takes. Few messages take more than decodemem.Bound (an
// array with many dimensions, structures without fields): such a message is
// dropped, admitted with what it takes, and decoded again.
func (s *SecureChannel) decodeAdmitted(messageType string, reqID uint32, b []byte) (any, int, error) {
	admit := s.cfg.DecodeAdmission
	if s.kind != server {
		admit = nil
	}
	for memory := decodemem.Bound(len(b)); ; {
		if admit != nil {
			if err := admit(messageType, reqID, b, memory); err != nil {
				return nil, 0, err
			}
		}
		_, body, took, err := ua.DecodeServiceMemory(b)
		if err != nil || admit == nil || took <= memory {
			return body, took, err
		}
		memory = took
	}
}

// opening returns the channel instance an OpenSecureChannel exchange is in
// progress for, or nil.
func (s *SecureChannel) opening() *channelInstance {
	s.openingInstanceMu.Lock()
	defer s.openingInstanceMu.Unlock()
	return s.openingInstance
}

func (s *SecureChannel) setOpening(instance *channelInstance) {
	s.openingInstanceMu.Lock()
	s.openingInstance = instance
	s.openingInstanceMu.Unlock()
}

// openWait returns the channel that is closed when the open() call that sent
// request reqID returns, or nil if that call is not waiting any more.
func (s *SecureChannel) openWait(reqID uint32) <-chan struct{} {
	s.openWaitMu.Lock()
	defer s.openWaitMu.Unlock()
	if s.openWaitCh == nil || s.openWaitID != reqID {
		return nil
	}
	return s.openWaitCh
}

// debug reports whether the channel logs at slog.LevelDebug, for the records of
// every message: their arguments cost memory also when they are not logged.
func (s *SecureChannel) debug() bool { return s.log.Enabled(context.Background(), slog.LevelDebug) }

func (s *SecureChannel) readChunk() (*MessageChunk, error) {
	// read a full message from the underlying conn.
	b, err := s.c.Receive()
	// Check for a uacp-level error (e.g. an ERR message from the server)
	// BEFORE the len(b)==0 guard. uacp.Receive returns (nil, *Error) for ERR
	// messages, so the nil slice would otherwise be misidentified as EOF.
	// do not wrap this error since it hides conn error
	var uacperr *uacp.Error
	if errors.As(err, &uacperr) {
		return nil, err
	}
	// A chunk the transport refused for its size is a protocol violation of
	// the peer, not the end of the stream: say so instead of reporting EOF.
	if errors.Is(err, errors.ErrMessageTooLarge) || errors.Is(err, errors.ErrMessageTooSmall) {
		return nil, fmt.Errorf("sechan: read chunk failed: %w", err)
	}
	if err == io.EOF || len(b) == 0 {
		return nil, io.EOF
	}
	if err != nil {
		return nil, fmt.Errorf("sechan: read header failed: %w", err)
	}

	const hdrlen = 12 // secure conversation header size
	// The transport layer only guarantees its own 8 byte header. A shorter
	// frame than the secure conversation header (a damaged size field, or a
	// hostile peer) must be rejected here: slicing it would panic and take
	// the whole process down.
	if len(b) < hdrlen {
		return nil, fmt.Errorf("sechan: chunk of %d bytes is shorter than its header: %w", len(b), ua.StatusBadDecodingError)
	}
	h := new(Header)
	if _, err := h.Decode(b[:hdrlen]); err != nil {
		return nil, fmt.Errorf("sechan: decode header failed: %w", err)
	}

	// decode the other headers
	m := new(MessageChunk)
	if _, err := m.Decode(b); err != nil {
		return nil, fmt.Errorf("sechan: decode chunk failed: %w", err)
	}

	var decryptWith *channelInstance

	switch m.MessageType {
	case "OPN":
		// Make sure we have a valid security header
		if m.AsymmetricSecurityHeader == nil {
			return nil, ua.StatusBadDecodingError // correct per Part 6 §6.7.2
		}

		opening := s.opening()
		if opening == nil {
			return nil, fmt.Errorf("%w: openingInstance is nil", errors.ErrInvalidState)
		}

		renewal := false
		if s.kind == server {
			renewing, err := s.beginServerRenewal(m)
			if err != nil {
				return nil, err
			}
			if renewing != nil {
				s.setOpening(renewing)
				opening = renewing
				renewal = true
				if m.ChunkType == ChunkTypeFinal {
					s.beginRenewalProcessing()
				}
			}
		}

		if s.kind == client {
			// A client knows which policy and server certificate it opened
			// the channel with; open() has prepared the opening instance
			// accordingly. The response must not rewrite that configuration:
			// it is shared by every later reconnect of the client, so a
			// single damaged (or forged) OpenSecureChannel response would
			// otherwise change the client's security settings for good and
			// could leave it unable to ever connect again.
			if m.SecurityPolicyURI != s.cfg.SecurityPolicyURI {
				return nil, ua.StatusBadSecurityPolicyRejected
			}
			// "The Client shall close the SecureChannel if the Certificate
			// used to sign the response is not the same as the Certificate
			// used to encrypt the request" (Part 6 §6.7.4). The signature
			// is verified with the key of the latter.
			if m.SecurityPolicyURI != ua.SecurityPolicyURINone && !bytes.Equal(leafDER(m.SenderCertificate), leafDER(s.serverCert)) {
				_ = s.c.Close()
				return nil, fmt.Errorf("sechan: the OpenSecureChannel response is signed with another certificate: %w", ua.StatusBadSecurityChecksFailed)
			}
			decryptWith = opening
			break
		}

		// A renewal keeps the policy and the certificates of the channel
		// (beginServerRenewal has verified that it asks for the same). The
		// channel is in use then: the session services read its policy and
		// peer certificate from other goroutines, so they are only stored
		// when the channel is opened.
		//
		// The security policy decides how the sequence numbers of the
		// channel run. A renewal continues the numbering of the channel.
		if !renewal {
			// Every chunk that opens the channel is from one sender: the
			// body of the message is not to come from another one than the
			// certificate that is validated for it.
			if first := s.opener; first == nil {
				s.opener = &channelOpener{policy: m.SecurityPolicyURI, certificate: bytes.Clone(m.SenderCertificate)}
			} else if first.policy != m.SecurityPolicyURI || !bytes.Equal(first.certificate, m.SenderCertificate) {
				s.c.SendError(ua.StatusBadSecurityChecksFailed)
				_ = s.c.Close()
				return nil, fmt.Errorf("sechan: the channel is opened with another policy or certificate than it was begun with: %w", ua.StatusBadSecurityChecksFailed)
			}
			s.cfg.SecurityPolicyURI = m.SecurityPolicyURI
			opening.zeroBasedSeq = !uapolicy.LegacySequenceNumbers(m.SecurityPolicyURI)
			opening.seqStarted = false
		}
		if m.SecurityPolicyURI != ua.SecurityPolicyURINone {
			// The asymmetric work of the chunk is paced by the server
			// (OpenSecureChannelAdmission) before it begins.
			if admit := s.cfg.OpenSecureChannelAdmission; admit != nil {
				if err := admit(renewal); err != nil {
					s.c.SendError(ua.StatusBadTCPServerTooBusy)
					return nil, err
				}
			}
			// A server with certificates of several key types answers with
			// the one that fits the policy the client asks for.
			if !renewal && s.cfg.LocalIdentity != nil {
				cert, key, err := s.cfg.LocalIdentity(m.SecurityPolicyURI)
				if err != nil {
					s.log.Warn("no application instance certificate for the security policy", "channel_id", s.c.ID(), "policy", m.SecurityPolicyURI, "error", err)
					s.c.SendError(ua.StatusBadSecurityPolicyRejected)
					return nil, ua.StatusBadSecurityPolicyRejected
				}
				s.cfg.Certificate = cert
				s.cfg.LocalPrivateKey = key
			}
			if !renewal {
				s.cfg.RemoteCertificate = m.SenderCertificate
				peer := m.SenderCertificate
				s.peerCert.Store(&peer)
				// Record the client's certificate thumbprint so the OPN response we
				// send back carries a correct ReceiverCertificateThumbprint. Strict
				// clients (UaExpert, Prosys) reject encrypted channels otherwise.
				s.cfg.Thumbprint = uapolicy.Thumbprint(m.SenderCertificate)
			}
			s.log.Debug("setting securityPolicy", "channel_id", s.c.ID(), "policy", m.SecurityPolicyURI)

			remoteKey, err := uapolicy.CertificatePublicKey(s.cfg.RemoteCertificate)
			if err != nil {
				return nil, err
			}
			// This is also where a certificate of the wrong key type for the
			// policy is turned away: an RSA certificate on an ECC policy, or
			// a curve the policy does not permit.
			algo, err := uapolicy.AsymmetricKeys(s.cfg.SecurityPolicyURI, s.cfg.localKey(), remoteKey)
			if err != nil {
				return nil, err
			}

			opening.algo = algo
		}

		decryptWith = opening
	case "CLO":
		return nil, io.EOF
	case "MSG":
		// noop
	default:
		return nil, fmt.Errorf("%w: %s", errors.ErrInvalidMessageType, m.MessageType)
	}

	// Decrypt the block and put data back into m.Data
	var securedWith *channelInstance
	m.Data, securedWith, err = s.verifyAndDecrypt(m, b, decryptWith)
	if err != nil {
		// "OpenSecureChannel returns Bad_CertificateInvalid in the case of a
		// new Server ApplicationInstanceCertificate" (Part 4 §6.7): the
		// client used an earlier one, and gets the new one with
		// GetEndpoints.
		if s.kind == server && decryptWith != nil && len(m.ReceiverCertificateThumbprint) > 0 &&
			!bytes.Equal(m.ReceiverCertificateThumbprint, uapolicy.Thumbprint(s.cfg.Certificate)) {
			s.c.SendError(ua.StatusBadCertificateInvalid)
			return nil, ua.StatusBadCertificateInvalid
		}
		return nil, err
	}

	// A message that was signed for another receiver is not for this one,
	// also where the policy does not encrypt it.
	if s.kind == server && m.AsymmetricSecurityHeader != nil && s.cfg.SecurityPolicyURI != ua.SecurityPolicyURINone &&
		len(m.ReceiverCertificateThumbprint) > 0 && !bytes.Equal(m.ReceiverCertificateThumbprint, uapolicy.Thumbprint(s.cfg.Certificate)) {
		s.c.SendError(ua.StatusBadCertificateInvalid)
		return nil, ua.StatusBadCertificateInvalid
	}

	n, err := m.SequenceHeader.Decode(m.Data)
	if err != nil {
		return nil, fmt.Errorf("sechan: decode sequence header failed: %w", err)
	}
	m.Data = m.Data[n:]
	if err := s.checkSequenceNumber(m.SequenceNumber); err != nil {
		return nil, err
	}
	s.receivedAny = true
	s.lastReceivedSequenceNumber.Store(m.SequenceNumber)
	s.tokenUsed(securedWith)

	return m, nil
}

// checkSequenceNumber verifies that a chunk which passed the security checks
// is the one that follows the chunk received before it (Part 6 §6.7.2.4).
//
// The signature of a chunk does not tell whether the chunk was seen before,
// whether one before it is missing, or whether it is out of order: without
// this check an attacker on the path can repeat a request and have it
// executed again, or take a chunk out of a multi-chunk message. The policies
// with authenticated encryption derive the nonce of a chunk from the
// sequence number expected for it, so they reject such a chunk already; for
// all other secured channels this is the check.
//
// A channel without security has no protection against any of this, and its
// sequence numbers are not verified: peers that do not keep them contiguous
// keep working.
func (s *SecureChannel) checkSequenceNumber(got uint32) error {
	if !s.receivedAny || s.cfg.SecurityMode == ua.MessageSecurityModeNone {
		return nil
	}
	last := s.lastReceivedSequenceNumber.Load()
	if got == last+1 {
		// For the ECC policies this includes the wrap from UInt32.MaxValue
		// to 0.
		return nil
	}
	// The original rules let the sender wrap anywhere in the last 1024
	// numbers, to a number below 1024.
	if uapolicy.LegacySequenceNumbers(s.cfg.SecurityPolicyURI) && last >= math.MaxUint32-1024 && got < 1024 {
		return nil
	}
	return fmt.Errorf("sechan: sequence number %d after %d: %w", got, last, ua.StatusBadSequenceNumberInvalid)
}

// verifyAndDecrypt verifies and optionally decrypts a message. if `instance` is given, then it will only use that
// state. Otherwise it will look up states by channel ID and try each.
// verifyAndDecrypt opens the chunk b with instance, or with the token of the
// channel that fits when that is nil, and returns the one it was opened with.
func (s *SecureChannel) verifyAndDecrypt(m *MessageChunk, b []byte, instance *channelInstance) ([]byte, *channelInstance, error) {
	if instance != nil {
		verified, err := instance.verifyAndDecrypt(m, b)
		return verified, instance, err
	}

	instances := s.getInstancesBySecureChannelID(m.SecureChannelID)
	if len(instances) == 0 {
		return nil, nil, fmt.Errorf("%w: SecureChannelID=%d", errors.ErrInvalidState, m.SecureChannelID)
	}

	var (
		err      error
		verified []byte
	)

	// Prefer the token named in the symmetric header; fall back to the other
	// known tokens (newest first) for peers that do not rotate TokenIds.
	if m.SymmetricSecurityHeader != nil {
		for i := len(instances) - 1; i >= 0; i-- {
			if instances[i].securityTokenID != m.TokenID {
				continue
			}
			if verified, err = instances[i].openMessage(m, b, len(instances) == 1); err == nil {
				return verified, instances[i], nil
			}
		}
	}

	for i := len(instances) - 1; i >= 0; i-- {
		if m.SymmetricSecurityHeader != nil && instances[i].securityTokenID == m.TokenID {
			continue
		}
		if verified, err = instances[i].openMessage(m, b, len(instances) == 1); err == nil {
			return verified, instances[i], nil
		}
		s.log.Debug("attempting older channel state", "channel_id", s.c.ID())
	}

	if err == nil {
		err = ua.StatusBadSecureChannelTokenUnknown
	}
	return nil, nil, err
}

func (s *SecureChannel) getInstancesBySecureChannelID(id uint32) []*channelInstance {
	s.instancesMu.Lock()
	defer s.instancesMu.Unlock()

	instances := s.instances[id]
	if len(instances) == 0 {
		return nil
	}

	// return a copy of the slice in case a renewal is triggered
	cpy := make([]*channelInstance, len(instances))
	copy(cpy, instances)

	return cpy
}

func (s *SecureChannel) LocalEndpoint() string {
	return s.endpointURL
}

func (s *SecureChannel) Open(ctx context.Context) error {
	if s.direct != nil {
		// HTTPS and opcua+uajson have no secure conversation to open
		// (Part 6 §7.4.1, §7.5.1).
		return nil
	}
	return s.open(ctx, nil, ua.SecurityTokenRequestTypeIssue)
}

func (s *SecureChannel) open(ctx context.Context, instance *channelInstance, requestType ua.SecurityTokenRequestType) error {
	s.log.Debug("opening secure channel")

	// The Config is the caller's and may have changed since NewSecureChannel.
	if err := s.cfg.checkPolicy(s.cfg.SecurityPolicyURI); err != nil {
		return err
	}

	// Tell the dispatcher that open() has finished processing the
	// OpenSecureChannelResponse, allowing it to resume reading messages.
	done := make(chan struct{})
	defer func() {
		s.openWaitMu.Lock()
		if s.openWaitCh == done {
			s.openWaitCh = nil
		}
		s.openWaitMu.Unlock()
		close(done)
	}()

	s.openingMu.Lock()
	defer s.openingMu.Unlock()

	if s.opening() != nil {
		return fmt.Errorf("%w: openingInstance must be nil when opening a new secure channel", errors.ErrInvalidState)
	}

	var (
		err       error
		localKey  crypto.PrivateKey
		remoteKey crypto.PublicKey
	)

	s.startDispatcher.Do(func() {
		go s.dispatcher()
	})

	// Set the encryption methods to Asymmetric with the appropriate
	// public keys.  OpenSecureChannel is always encrypted with the
	// asymmetric algorithms.
	// The default value of the encryption algorithm method is the
	// SecurityModeNone so no additional work is required for that case
	if s.cfg.SecurityMode != ua.MessageSecurityModeNone {
		localKey = s.cfg.localKey()
		var err error
		if remoteKey, err = uapolicy.CertificatePublicKey(s.serverCert); err != nil {
			return err
		}
	}

	algo, err := uapolicy.AsymmetricKeys(s.cfg.SecurityPolicyURI, localKey, remoteKey)
	if err != nil {
		return err
	}

	// The client's half of the key negotiation: a random nonce for the RSA
	// policies, a fresh ephemeral public key for the ECC ones. Renewals
	// negotiate from scratch.
	kx, err := uapolicy.NewKeyExchange(s.cfg.SecurityPolicyURI, uapolicy.RoleClient)
	if err != nil {
		return err
	}
	if !s.cfg.ECCSignLegacyKeyLength {
		kx.SetSecurityMode(s.cfg.SecurityMode)
	}

	opening := newChannelInstance(s)
	opening.zeroBasedSeq = !uapolicy.LegacySequenceNumbers(s.cfg.SecurityPolicyURI)

	if requestType == ua.SecurityTokenRequestTypeRenew {
		// Safe: renew() holds the write side of sendGate, so no request is
		// being sent, and it holds instance.Lock().
		// Snapshot the current sequence number and bump the source so
		// the value is never reused if the old instance is briefly active
		// during the OpenSecureChannel round-trip.
		opening.sequenceNumber = instance.sequenceNumber
		opening.seqStarted = instance.seqStarted
		instance.sequenceNumber++
		opening.secureChannelID = instance.secureChannelID
	}
	opening.algo = algo
	opening.SetMaximumBodySize(int(s.c.SendBufSize()))
	s.setOpening(opening)

	// trigger cleanup after we are all done
	defer func() {
		if opening.state != channelActive {
			s.log.Warn("failed to open a new secure channel", "channel_id", s.c.ID())
		}
		s.setOpening(nil)
	}()

	reqID := s.nextRequestID()
	s.openWaitMu.Lock()
	s.openWaitID, s.openWaitCh = reqID, done
	s.openWaitMu.Unlock()

	ctx = reqhandle.Without(ctx)
	hdr := s.requestHeader(reqID, nil, s.cfg.RequestTimeout, nil)
	hdr.RequestHandle = reqhandle.Of(ctx, reqID)
	req := &ua.OpenSecureChannelRequest{
		RequestHeader:         hdr,
		ClientProtocolVersion: 0,
		RequestType:           requestType,
		SecurityMode:          s.cfg.SecurityMode,
		ClientNonce:           kx.Nonce(),
		RequestedLifetime:     s.cfg.Lifetime,
	}

	opening.requestedAt = time.Now()
	return s.sendRequestWithTimeout(ctx, req, id.OpenSecureChannelRequestEncodingDefaultBinary, reqID, opening, nil, s.cfg.RequestTimeout, func(v ua.Response) error {
		s.log.Debug("handling OpenSecureChannelResponse")
		resp, ok := v.(*ua.OpenSecureChannelResponse)
		if !ok {
			return fmt.Errorf("%w: got %T", errors.ErrInvalidResponseType, v)
		}
		// A renewal is of the SecureChannel that it was requested for (Part 4
		// §5.6.2.2).
		if requestType == ua.SecurityTokenRequestTypeRenew && resp.SecurityToken.ChannelID != instance.secureChannelID {
			return fmt.Errorf("sechan: renewal of SecureChannel %d answered with %d: %w", instance.secureChannelID, resp.SecurityToken.ChannelID, ua.StatusBadSecureChannelIDInvalid)
		}
		return s.handleOpenSecureChannelResponse(resp, kx, opening)
	})
}

func (s *SecureChannel) handleOpenSecureChannelResponse(resp *ua.OpenSecureChannelResponse, kx *uapolicy.KeyExchange, instance *channelInstance) (err error) {
	s.log.Debug("handling OpenSecureChannelResponse")
	instance.state = channelActive
	instance.secureChannelID = resp.SecurityToken.ChannelID
	instance.securityTokenID = resp.SecurityToken.TokenID
	instance.createdAt = resp.SecurityToken.CreatedAt
	instance.revisedLifetime = time.Millisecond * time.Duration(resp.SecurityToken.RevisedLifetime)

	// allow the client to specify a lifetime that is smaller, and a server
	// not to say one: a token without lifetime would be renewed at once
	requested := time.Millisecond * time.Duration(s.cfg.Lifetime)
	if requested != 0 && (instance.revisedLifetime == 0 || requested < instance.revisedLifetime) {
		instance.revisedLifetime = requested
	}
	if instance.revisedLifetime == 0 {
		instance.revisedLifetime = unstatedLifetime
	}

	// For an ECC policy this validates the server's ephemeral public key and
	// runs the key agreement.
	// A renewal on a channel with SecureChannelEnhancements chains the new
	// keys to the ones in use.
	algo, keyChain, err := kx.SymmetricChained(resp.ServerNonce, s.keyChain)
	if err != nil {
		return fmt.Errorf("%w: %w", ua.StatusBadNonceInvalid, err)
	}
	instance.algo = algo
	s.keyChain = keyChain

	instance.SetMaximumBodySize(int(s.c.SendBufSize()))

	s.instancesMu.Lock()
	defer s.instancesMu.Unlock()

	s.installClientToken(instance)

	s.log.Debug("received security token", "channel_id", s.c.ID(), "secure_channel_id", instance.secureChannelID, "token_id", instance.securityTokenID, "created_at", instance.createdAt.Format(time.RFC3339), "lifetime", instance.revisedLifetime)

	// A client renews its token before it expires. Retiring superseded
	// tokens is set up by installClientToken above.
	if s.kind == client {
		if s.renewed != nil {
			close(s.renewed)
		}
		s.renewed = make(chan struct{})
		go s.scheduleRenewal(instance, s.renewed)
	}

	return
}

func (s *SecureChannel) handleOpenSecureChannelRequest(reqID uint32, svc ua.Request) (err error) {
	s.log.Info("handling OpenSecureChannelRequest")

	req, ok := svc.(*ua.OpenSecureChannelRequest)
	if !ok {
		s.log.Warn("expected OpenSecureChannelRequest", "got", fmt.Sprintf("%T", svc))
		return ua.StatusBadUnexpectedError
	}
	// The hook is told before the client can see the answer: a refusal
	// that is sent from here calls it first.
	hooked := false
	if hook := s.cfg.OpenSecureChannelHook; hook != nil {
		defer func() {
			if !hooked {
				hook(req, statusOf(err))
			}
		}()
	}

	// Part 6 §6.7.4: ClientProtocolVersion must match the version
	// negotiated during the HELLO/ACK handshake.
	if req.ClientProtocolVersion != s.c.Version() {
		return ua.StatusBadProtocolVersionUnsupported
	}

	// "The SecurityToken request type is not valid" (Part 4 §5.6.2.3).
	if req.RequestType != ua.SecurityTokenRequestTypeIssue && req.RequestType != ua.SecurityTokenRequestTypeRenew {
		s.c.SendError(ua.StatusBadRequestTypeInvalid)
		return ua.StatusBadRequestTypeInvalid
	}

	// Part 4 §5.6.2 says the AuthenticationToken of an OpenSecureChannel
	// request is null, but it carries no meaning for this service and
	// widely deployed stacks (open62541) send the session token along when
	// renewing. It is ignored rather than rejected: rejecting it tears down
	// the channel of an otherwise conformant client at its first renewal.

	revisedLifetime := s.reviseLifetime(req.RequestedLifetime)
	s.cfg.Lifetime = revisedLifetime
	// The security mode is chosen when the channel is opened and holds for
	// its whole life. A renewal that asks for another mode is refused: taking
	// it over would let whoever can send a renewal weaken (or change) the
	// protection of a channel that sessions are already bound to. Other
	// goroutines read the mode while they send responses, so it is written
	// only on the initial open, before the channel is in use.
	if err := s.acceptSecurityMode(req.SecurityMode); err != nil {
		s.log.Warn("OpenSecureChannel with another security mode than that of the channel, or an invalid one, refused",
			"channel_id", s.c.ID(), "requested", req.SecurityMode)
		s.c.SendError(ua.StatusBadSecurityModeRejected)
		return err
	}

	// Reject untrusted client application certificates (OPC UA application
	// authentication) before issuing a SecurityToken, the first one and
	// every renewed one: "ApplicationInstanceCertificates verification shall
	// be executed every time the SecurityToken is renewed for a
	// SecureChannel" (Part 4 §6.1.7).
	if s.cfg.ClientCertificateValidator != nil &&
		req.SecurityMode != ua.MessageSecurityModeNone &&
		len(s.cfg.RemoteCertificate) > 0 {
		if verr := s.validateClientCertificate(req, &hooked); verr != nil {
			sc := ua.StatusBadCertificateUntrusted
			if status, ok := verr.(ua.StatusCode); ok {
				sc = status
			}
			s.log.Warn("client certificate rejected at OpenSecureChannel", "error", verr)
			return s.refuseClientCertificate(req, sc, &hooked)
		}
	}

	// The mode counts from here on, with the certificate that was accepted.
	if s.activeInstanceOrNil() == nil {
		s.cfg.SecurityMode = req.SecurityMode
	}

	// I had to do the encryption setup in the chunk decoding logic because you have to
	// decrypt the thing before you even know you have an open message.
	// so this is redundant.
	var (
		localKey  crypto.PrivateKey
		remoteKey crypto.PublicKey
	)

	// Set the encryption methods to Asymmetric with the appropriate
	// public keys.  OpenSecureChannel is always encrypted with the
	// asymmetric algorithms.
	// The default value of the encryption algorithm method is the
	// SecurityModeNone so no additional work is required for that case
	if s.cfg.SecurityMode != ua.MessageSecurityModeNone {
		localKey = s.cfg.localKey()
		var err error
		if remoteKey, err = uapolicy.CertificatePublicKey(s.cfg.RemoteCertificate); err != nil {
			return err
		}
	}

	algo, err := uapolicy.AsymmetricKeys(s.cfg.SecurityPolicyURI, localKey, remoteKey)
	if err != nil {
		return err
	}

	// The server's half of the key negotiation. It is completed before the
	// response goes out: with an ECC policy the ClientNonce is an ephemeral
	// public key, and one that is not a valid point on the curve of the
	// policy must not get a SecurityToken.
	kx, err := uapolicy.NewKeyExchange(s.cfg.SecurityPolicyURI, uapolicy.RoleServer)
	if err != nil {
		return err
	}
	if !s.cfg.ECCSignLegacyKeyLength {
		kx.SetSecurityMode(s.cfg.SecurityMode)
	}
	symmetric, keyChain, err := kx.SymmetricChained(req.ClientNonce, s.keyChain)
	if err != nil {
		s.log.Warn("OpenSecureChannel rejected: invalid client nonce", "channel_id", s.c.ID(), "error", err)
		s.c.SendError(ua.StatusBadNonceInvalid)
		return ua.StatusBadNonceInvalid
	}

	instance := s.openingInstance
	instance.algo = algo
	// The server echoes the client's RequestHandle for correlation. Under
	// requestIDMu: Close draws a request id from another goroutine.
	instance.sc.requestIDMu.Lock()
	instance.sc.requestID = req.RequestHeader.RequestHandle
	instance.sc.requestIDMu.Unlock()

	// Renewal: issue a new token on the same channel. The send lock of the
	// token in use is held until the response is out, so that the sequence
	// numbers stay contiguous. The messages after the response are secured
	// with the token in use until the client has the new one (lockActive).
	var outgoing *channelInstance
	if active := s.activeInstanceOrNil(); active != nil && active != instance {
		outgoing = s.lockFrom(active)
		defer outgoing.Unlock()
		instance.securityTokenID = s.SecurityTokenID() + 1
		instance.sequenceNumber = outgoing.sequenceNumber
		instance.zeroBasedSeq = outgoing.zeroBasedSeq
		instance.seqStarted = outgoing.seqStarted
	}

	nonce := kx.Nonce()
	resp := &ua.OpenSecureChannelResponse{
		ResponseHeader: &ua.ResponseHeader{
			Timestamp:          s.timeNow(),
			RequestHandle:      req.RequestHeader.RequestHandle,
			ServiceDiagnostics: &ua.DiagnosticInfo{},
			StringTable:        []string{},
			AdditionalHeader:   ua.NewExtensionObject(nil),
		},
		ServerProtocolVersion: s.c.Version(),
		SecurityToken: &ua.ChannelSecurityToken{
			ChannelID:       instance.secureChannelID,
			TokenID:         instance.securityTokenID,
			CreatedAt:       s.timeNow(),
			RevisedLifetime: revisedLifetime,
		},
		ServerNonce: nonce,
	}

	// The outgoing token is locked: a client that does not read must not
	// hold it.
	ctx, cancel := context.WithTimeout(context.Background(), openResponseTimeout) // TODO(fs): thread request context from Receive path
	defer cancel()
	if err := s.sendResponseWithContext(ctx, instance, reqID, resp); err != nil {
		return err
	}

	instance.algo = symmetric
	s.keyChain = keyChain

	// Now that the symmetric algorithm is known, compute the maximum body size
	// per chunk from the negotiated send buffer so large responses (e.g. a
	// Browse of a big folder) are split into multiple chunks instead of
	// overflowing the client's receive buffer and dropping the connection.
	instance.SetMaximumBodySize(int(s.c.SendBufSize()))

	instance.state = channelActive // correct: per Part 6 §6.7.2, server considers channel open after sending response
	instance.createdAt = s.timeNow()
	instance.revisedLifetime = time.Duration(revisedLifetime) * time.Millisecond

	s.instancesMu.Lock()
	s.instances[instance.secureChannelID] = append(
		s.instances[instance.secureChannelID],
		instance,
	)
	if outgoing == nil {
		s.activeInstance = instance
	} else {
		// The numbers go on after that of the response.
		outgoing.sequenceNumber, outgoing.seqStarted = instance.sequenceNumber, instance.seqStarted
		s.successor, s.successorUsed = instance, false
	}
	s.retireServerTokens(instance.secureChannelID)
	s.scheduleServerTokenExpiry(instance)
	s.instancesMu.Unlock()

	return nil
}

// renewalDelay returns how long from now a client waits before it renews
// the token of instance.
//
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.6.2#5.6.2.1
// Clients should request a new SecurityToken after 75 % of its lifetime has
// elapsed. This should ensure that clients will receive the new SecurityToken
// before the old one actually expire.
//
// The lifetime runs from when the server created the token. The client
// cannot read the server's clock (CreatedAt), but it knows the token was
// created after it sent the request, so the 75 % are counted from then. The
// time the response took to arrive and be processed (the asymmetric
// cryptography of the expensive policies, a busy machine) is time the server
// has already counted against the token: counting from the response would
// renew that much later and leave the renewal less of the time the server
// allows it.
func renewalDelay(instance *channelInstance, now time.Time) time.Duration {
	const renewAfter = 0.75
	// Computed on the duration itself. Rounding the lifetime down to whole
	// seconds first turns every lifetime below 1.34s into "renew now", and
	// the renewed token is renewed immediately again, in a tight loop.
	when := time.Duration(float64(instance.revisedLifetime) * renewAfter)
	if !instance.requestedAt.IsZero() {
		when -= now.Sub(instance.requestedAt)
	}
	return max(when, 0)
}

// unstatedLifetime is the lifetime of a token for which neither the client nor
// the server gave one. OPC UA has no default; it is that of this library.
const unstatedLifetime = time.Hour

// minRenewalDelay is the shortest time after which a token is renewed, whatever
// lifetime the server gives it.
const minRenewalDelay = 50 * time.Millisecond

// scheduleRenewal renews instance when it is time, unless its token has been
// replaced before, which closes renewed.
func (s *SecureChannel) scheduleRenewal(instance *channelInstance, renewed <-chan struct{}) {
	when := max(renewalDelay(instance, time.Now()), minRenewalDelay)

	s.log.Debug("security token refresh scheduled", "channel_id", s.c.ID(), "refresh_at", time.Now().UTC().Add(when).Format(time.RFC3339), "timeout", when, "secure_channel_id", instance.secureChannelID, "token_id", instance.securityTokenID)

	t := time.NewTimer(when)
	defer t.Stop()

	select {
	case <-s.closing:
		return
	case <-renewed:
		return
	case <-t.C:
	}

	if err := s.renew(instance); err != nil {
		select {
		case <-s.closing:
			// closed meanwhile, or by renew, which has reported why
			return
		default:
		}
		// Do not block forever if nobody is listening any more (the owner
		// closed the channel, or already has an error pending).
		select {
		case s.errch <- fmt.Errorf("opcua: security token renewal failed: %w", err):
		case <-s.closing:
		}
	}
}

// checkServerCertificate has the RenewalCertificateValidator check the
// server certificate before a renewal. If it is refused the channel closes.
// A validator that panics or ends the goroutine (runtime.Goexit) refuses it.
func (s *SecureChannel) checkServerCertificate() (err error) {
	if s.cfg.RenewalCertificateValidator == nil || s.cfg.SecurityMode == ua.MessageSecurityModeNone {
		return nil
	}
	returned := false
	defer func() {
		if returned {
			return
		}
		cause := errors.ErrCallbackExited
		if r := recover(); r != nil {
			cause = fmt.Errorf("%w: %v", errors.ErrCallbackPanicked, r)
		}
		err = s.refuseRenewal(cause)
	}()
	verr := s.cfg.RenewalCertificateValidator(s.serverCert)
	returned = true
	if verr == nil {
		return nil
	}
	return s.refuseRenewal(verr)
}

// refuseRenewal closes the channel whose server certificate the
// RenewalCertificateValidator refused for err, and reports it.
func (s *SecureChannel) refuseRenewal(err error) error {
	err = fmt.Errorf("opcua: security token renewal refused: %w", err)
	select {
	case <-s.closing:
		return err // closed meanwhile, whoever did knows why
	default:
	}
	s.log.Warn("server certificate rejected at the renewal of the security token, closing the secure channel", "channel_id", s.c.ID(), "error", err)
	_ = s.Close()
	// The dispatcher of a channel that was closed reports no error. Whoever
	// reads the errors must learn of this one even when another one, which
	// may not matter, is pending; if nobody does it is dropped.
	t := time.NewTimer(s.cfg.RequestTimeout)
	defer t.Stop()
	select {
	case s.errch <- err:
	case <-t.C:
	}
	return err
}

func (s *SecureChannel) renew(instance *channelInstance) error {
	// Before any lock is taken: requests go on under the token in use.
	if err := s.checkServerCertificate(); err != nil {
		return err
	}

	// The write side of sendGate ensures that no one else renews at the same
	// time and that no request is in the middle of being sent.
	// Requests are written under a write deadline: they leave the gate.
	_ = s.sendGate.Lock(context.Background())
	defer s.sendGate.Unlock()

	// A token that was replaced in the meantime (Renew before its scheduled
	// renewal fired) is not renewed again: the renewal would open from the
	// superseded token's sequence number, one already used on the channel
	// (Part 6 §6.7.2.4), and the successor schedules a renewal of its own.
	if active := s.activeInstanceOrNil(); active != nil && active != instance {
		s.log.Debug("security token already renewed", "channel_id", s.c.ID(),
			"secure_channel_id", instance.secureChannelID, "token_id", instance.securityTokenID)
		return nil
	}

	instance.Lock()
	defer instance.Unlock()

	return s.open(context.Background(), instance, ua.SecurityTokenRequestTypeRenew)
}

func (s *SecureChannel) sendRequestWithTimeout(
	ctx context.Context,
	req ua.Request,
	typeID uint16,
	reqID uint32,
	instance *channelInstance,
	authToken *ua.NodeID,
	timeout time.Duration,
	h ResponseHandler) error {

	respRequired := h != nil

	ch, err := s.sendAsyncWithTimeout(ctx, req, typeID, reqID, instance, authToken, respRequired, timeout)
	if err != nil {
		return err
	}

	if !respRequired {
		return nil
	}

	return s.awaitResponse(ctx, reqID, ch, timeout, h)
}

// awaitResponse waits for the response to request reqID and passes it to h.
func (s *SecureChannel) awaitResponse(ctx context.Context, reqID uint32, ch <-chan *MessageBody, timeout time.Duration, h ResponseHandler) error {

	// `+ timeoutLeniency` to give the server a chance to respond to TimeoutHint
	timer := time.NewTimer(timeout + timeoutLeniency)
	defer timer.Stop()

	deliver := func(msg *MessageBody) error {
		if msg.Err != nil {
			if msg.Response() != nil {
				_ = h(msg.Response()) // ignore result because msg.Err takes precedence
			}
			return msg.Err
		}
		return h(msg.Response())
	}
	// A response that has already been dispatched wins over the other
	// outcomes. In particular, when the peer answers with an Error message and
	// closes the connection, the dispatcher hands the error to the handler and
	// then closes s.disconnected: both cases are ready at once and select
	// would pick either, turning the peer's status code into a bare io.EOF.
	delivered := func() (error, bool) {
		select {
		case msg := <-ch:
			return deliver(msg), true
		default:
			return nil, false
		}
	}

	select {
	case msg := <-ch:
		return deliver(msg)
	case <-ctx.Done():
		if err, ok := delivered(); ok {
			return err
		}
		s.popHandler(reqID)
		return ctx.Err()
	case <-s.disconnected:
		if err, ok := delivered(); ok {
			return err
		}
		s.popHandler(reqID)
		return s.refusal()
	case <-timer.C:
		if err, ok := delivered(); ok {
			return err
		}
		s.popHandler(reqID)
		return ua.StatusBadTimeout
	}
}

// refusal returns the error of a request on a channel that has ended: that of the
// Error message of the peer if it came before the channel was open, io.EOF otherwise.
func (s *SecureChannel) refusal() error {
	if err := s.refused.Load(); err != nil {
		return *err
	}
	return io.EOF
}

// pendingRequest is a request waiting for its response: the channel the
// response goes to, and the authentication token and the options the request
// was sent with.
type pendingRequest struct {
	ch        chan *MessageBody
	authToken *ua.NodeID
	opts      receipt.Options
}

// pending returns the request reqID, the zero value when none is waiting.
func (s *SecureChannel) pending(reqID uint32) pendingRequest {
	s.handlersMu.Lock()
	defer s.handlersMu.Unlock()
	return s.handlers[reqID]
}

func (s *SecureChannel) popHandler(reqID uint32) (pendingRequest, bool) {
	s.handlersMu.Lock()
	defer s.handlersMu.Unlock()

	h, ok := s.handlers[reqID]
	if ok {
		delete(s.handlers, reqID)
	}
	return h, ok
}

func (s *SecureChannel) Renew(ctx context.Context) error {
	if s.direct != nil {
		return nil // no security token to renew
	}
	instance, err := s.getActiveChannelInstance()
	if err != nil {
		return err
	}

	return s.renew(instance)
}

func (s *SecureChannel) SendRequest(ctx context.Context, req ua.Request, authToken *ua.NodeID, h ResponseHandler) error {
	// SendRequest sends the service request and calls h with the response.
	return s.SendRequestWithTimeout(ctx, req, authToken, s.cfg.RequestTimeout, h)
}

func (s *SecureChannel) SendRequestWithTimeout(ctx context.Context, req ua.Request, authToken *ua.NodeID, timeout time.Duration, h ResponseHandler) error {
	if s.direct != nil {
		return s.sendDirect(ctx, req, authToken, timeout, h)
	}
	// Only the transmission is done under the gate; waiting for the response
	// must not hold up a token renewal.
	reqID := s.nextRequestID()
	typeID, err := s.prepareRequest(ctx, req, reqID, authToken, timeout)
	if err != nil {
		return err
	}
	if err := s.sendGate.RLock(ctx); err != nil {
		return err
	}
	// The request may have waited for a renewal: it is sent now.
	req.Header().Timestamp = s.timeNow()
	active, err := s.getActiveChannelInstance()
	if err != nil {
		s.sendGate.RUnlock()
		return err
	}
	ch, err := s.sendAsyncWithTimeout(ctx, req, typeID, reqID, active, authToken, h != nil, timeout)
	s.sendGate.RUnlock()
	if err != nil {
		return err
	}
	if h == nil {
		return nil
	}
	return s.awaitResponse(ctx, reqID, ch, timeout, h)
}

// prepareRequest gives req its RequestHeader, before any lock is taken
// (setRequestHeader), and returns its type id.
func (s *SecureChannel) prepareRequest(ctx context.Context, req ua.Request, reqID uint32, authToken *ua.NodeID, timeout time.Duration) (uint16, error) {
	typeID, err := s.setRequestHeader(req, reqID, authToken, timeout)
	if err != nil {
		return 0, err
	}
	req.Header().RequestHandle = reqhandle.Of(ctx, reqID)
	return typeID, nil
}

// sendAsyncWithTimeout sends req, whose RequestHeader is set
// (prepareRequest), of type typeID.
func (s *SecureChannel) sendAsyncWithTimeout(
	ctx context.Context,
	req ua.Request,
	typeID uint16,
	reqID uint32,
	instance *channelInstance,
	authToken *ua.NodeID,
	respRequired bool,
	timeout time.Duration,
) (<-chan *MessageBody, error) {

	instance.Lock()
	defer instance.Unlock()

	var resp chan *MessageBody

	if respRequired {
		// register the handler if a callback was passed
		resp = make(chan *MessageBody, 1)

		s.handlersMu.Lock()

		if _, ok := s.handlers[reqID]; ok {
			s.handlersMu.Unlock()
			return nil, fmt.Errorf("%w: request id %d", errors.ErrDuplicateHandler, reqID)
		}

		s.handlers[reqID] = pendingRequest{ch: resp, authToken: authToken, opts: receipt.From(ctx)}
		s.handlersMu.Unlock()
	}

	// A request that is not sent must not leave its handler behind, nor use
	// up the sequence numbers of the chunks that were never written: the
	// peer refuses every chunk of a secured channel that follows a gap.
	seq, seqStarted := instance.sequenceNumber, instance.seqStarted
	fail := func(err error) (<-chan *MessageBody, error) {
		instance.sequenceNumber, instance.seqStarted = seq, seqStarted
		if respRequired {
			s.popHandler(reqID)
		}
		return nil, err
	}

	m := instance.newMessage(req, typeID, reqID)

	// A request the server cannot take is not sent: the client aborts it
	// with Bad_RequestTooLarge (Part 6 §7.1.2.4).
	out, err := m.encode(instance.maxBodySize, s.c.PeerMaxMessageSize(), s.c.PeerMaxChunkCount())
	if err != nil {
		if errors.Is(err, errors.ErrMessageTooLarge) {
			err = fmt.Errorf("%w: %w", ua.StatusBadRequestTooLarge, err)
		}
		return fail(err)
	}
	defer out.release()

	// A request that waits long for its response, such as Publish, is sent
	// in the time of any other one.
	if s.cfg.RequestTimeout > 0 {
		timeout = min(timeout, s.cfg.RequestTimeout)
	}
	for i := range out.count {
		select {
		case <-ctx.Done():
			if i > 0 {
				_ = s.c.SetWriteDeadline(time.Now().Add(timeout))
				s.abortMessage(instance, m)
				_ = s.c.SetWriteDeadline(time.Time{})
				seq, seqStarted = instance.sequenceNumber, instance.seqStarted
			}
			return fail(ctx.Err())
		default:
		}
		chunk := out.chunk(i)
		if i > 0 { // fix sequence number on subsequent chunks
			number := instance.nextSequenceNumber()
			binary.LittleEndian.PutUint32(chunk[16:], uint32(number))
		}

		chunk, err = instance.signAndEncrypt(m, chunk)
		if err != nil {
			return fail(err)
		}

		// send the message
		var n int
		_ = s.c.SetWriteDeadline(time.Now().Add(timeout))
		n, err = s.c.Write(chunk)
		if i == out.count-1 && !s.incomplete(n, len(chunk), err) {
			receipt.From(ctx).MarkSent()
		}
		if err != nil {
			// A failed write may still have put (part of) the chunk on
			// the wire: its number is used up. Giving it back would make
			// the next chunk reuse it, which an AEAD policy cannot open.
			// The peer takes nothing after the part that is missing: the
			// connection ends, and the requests that wait to be sent with it.
			seq, seqStarted = instance.sequenceNumber, instance.seqStarted
			_ = s.c.Close()
			return fail(err)
		}
		_ = s.c.SetWriteDeadline(time.Time{})
		seq, seqStarted = instance.sequenceNumber, instance.seqStarted

		instance.bytesSent.Add(uint64(n))
		atomic.AddUint32(&instance.messagesSent, 1)

		if s.debug() {
			s.log.Debug("send", "channel_id", s.c.ID(), "request_id", reqID, "type", fmt.Sprintf("%T", req), "bytes", len(chunk))
		}
	}

	return resp, nil
}

// incomplete reports whether the write of a chunk of size bytes, which wrote n
// and failed with err, certainly left out a part of it, so that the peer has
// no complete message.
func (s *SecureChannel) incomplete(n, size int, err error) bool {
	var ne net.Error
	switch {
	case err == nil:
		return false
	case errors.Is(err, net.ErrClosed), errors.Is(err, io.ErrClosedPipe):
		return true
	case s.c.IsWebSocket(), errors.As(err, &ne) && ne.Timeout():
		// n says nothing about the frame of a WebSocket, nor on every
		// platform about a write that was interrupted.
		return false
	}
	return n < size
}

func (s *SecureChannel) SendResponseWithContext(ctx context.Context, reqID uint32, resp ua.Response) error {
	return s.sendResponseWithContext(ctx, nil, reqID, resp)
}

func (s *SecureChannel) SendMsgWithContext(ctx context.Context, instance *channelInstance, reqID uint32, resp any) error {
	typeID := ua.ServiceTypeID(resp)
	if typeID == 0 {
		return fmt.Errorf("%w: %T", errors.ErrUnknownService, resp)
	}

	// we need to get a lock on the sequence number so we are sure to send them in the correct order.
	if instance == nil {
		var err error
		if instance, err = s.lockActive(); err != nil {
			return err
		}
	} else {
		instance.Lock()
	}
	defer instance.Unlock()

	// encode the message. If it cannot be encoded nothing is sent, so give
	// the sequence number back: the numbers on the wire have to stay
	// contiguous.
	prevSeq, prevStarted := instance.sequenceNumber, instance.seqStarted
	m := instance.newMessage(resp, typeID, reqID)
	out, err := m.encode(math.MaxUint32, s.c.PeerMaxMessageSize(), s.c.PeerMaxChunkCount())
	if err != nil {
		if errors.Is(err, errors.ErrMessageTooLarge) && m.MessageType == MessageTypeMessage {
			return s.abortResponse(ctx, instance, m, resp, err)
		}
		instance.sequenceNumber, instance.seqStarted = prevSeq, prevStarted
		return err
	}
	defer out.release()

	// encrypt the message prior to sending it
	// if SecurityMode == None, this returns the byte stream untouched
	b, err := instance.signAndEncrypt(m, out.chunk(0))
	if err != nil {
		return err
	}

	// send the message
	n, err := s.c.Write(b)
	if err != nil {
		return err
	}

	// Go's net.Conn guarantees err != nil when n < len(b), so this is defense-in-depth.
	if len(b) != n {
		return fmt.Errorf("%w: %T len=%d sent=%d", errors.ErrMessageTooLarge, resp, len(b), n)
	}

	instance.bytesSent.Add(uint64(n))
	atomic.AddUint32(&instance.messagesSent, 1)

	if s.debug() {
		s.log.Debug("send", "channel_id", s.c.ID(), "request_id", reqID, "type", fmt.Sprintf("%T", resp), "bytes", len(b))
	}

	return nil
}

func (s *SecureChannel) sendResponseWithContext(ctx context.Context, instance *channelInstance, reqID uint32, resp ua.Response) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}

	typeID := ua.ServiceTypeID(resp)
	if typeID == 0 {
		return fmt.Errorf("%w: %T", errors.ErrUnknownService, resp)
	}

	// Without an explicit instance the response is secured with the active
	// token.
	if instance == nil {
		var err error
		if instance, err = s.lockActive(); err != nil {
			return err
		}
	} else {
		instance.Lock()
	}
	defer instance.Unlock()

	var err error

	// Encode the message into one or more chunks. maxBodySize is derived from
	// the negotiated send buffer (see SetMaximumBodySize), so large responses
	// such as a Browse of a folder with many nodes are split across multiple
	// chunks instead of overflowing the peer's receive buffer and dropping the
	// connection. Before the channel is fully negotiated (OPN exchange)
	// maxBodySize is 0; OPN responses are small and always a single chunk.
	maxBodySize := instance.maxBodySize
	if maxBodySize == 0 {
		maxBodySize = s.c.SendBufSize()
	}

	// newMessage consumes a sequence number. If the response cannot be
	// encoded nothing is sent, so give the number back: the sequence numbers
	// on the wire have to stay contiguous.
	prevSeq, prevStarted := instance.sequenceNumber, instance.seqStarted
	m := instance.newMessage(resp, typeID, reqID)
	out, err := m.encode(maxBodySize, s.c.PeerMaxMessageSize(), s.c.PeerMaxChunkCount())
	if err != nil {
		if errors.Is(err, errors.ErrMessageTooLarge) && m.MessageType == MessageTypeMessage {
			return s.abortResponse(ctx, instance, m, resp, err)
		}
		instance.sequenceNumber, instance.seqStarted = prevSeq, prevStarted
		s.log.Warn("error encoding msg", "error", err)
		return err
	}
	defer out.release()

	// Set a write deadline from the context if one is available.
	if deadline, ok := ctx.Deadline(); ok {
		_ = s.c.SetWriteDeadline(deadline)
		defer func() { _ = s.c.SetWriteDeadline(time.Time{}) }()
	}

	for i := range out.count {
		select {
		case <-ctx.Done():
			if i > 0 {
				_ = s.c.SetWriteDeadline(time.Now().Add(closeErrorTimeout))
				s.abortMessage(instance, m)
				_ = s.c.SetWriteDeadline(time.Time{})
			}
			return ctx.Err()
		default:
		}

		chunk := out.chunk(i)
		if i > 0 { // fix sequence number on subsequent chunks
			number := instance.nextSequenceNumber()
			binary.LittleEndian.PutUint32(chunk[16:], uint32(number))
		}

		// encrypt the chunk prior to sending it
		// if SecurityMode == None, this returns the byte stream untouched
		chunk, err = instance.signAndEncrypt(m, chunk)
		if err != nil {
			return err
		}

		// send the chunk
		n, err := s.c.Write(chunk)
		if err != nil {
			return err
		}

		// Go's net.Conn guarantees err != nil when n < len(b), so this is defense-in-depth.
		if len(chunk) != n {
			return fmt.Errorf("%w: %T len=%d sent=%d", errors.ErrMessageTooLarge, resp, len(chunk), n)
		}

		instance.bytesSent.Add(uint64(n))
		atomic.AddUint32(&instance.messagesSent, 1)

		if s.debug() {
			s.log.Debug("send", "channel_id", s.c.ID(), "request_id", reqID, "type", fmt.Sprintf("%T", resp), "bytes", len(chunk))
		}
	}

	return nil
}

func (s *SecureChannel) nextRequestID() uint32 {
	s.requestIDMu.Lock()
	defer s.requestIDMu.Unlock()

	s.requestID++
	if s.requestID == 0 {
		s.requestID = 1
	}

	return s.requestID
}

// Close closes an existing secure channel.
func (s *SecureChannel) Close() (err error) {
	// https://github.com/otfabric/go-opcua/pull/470
	// guard against double close until we found the root cause
	err = io.EOF
	s.closeOnce.Do(func() { err = s.close() })
	return
}

func (s *SecureChannel) close() error {
	if s.direct != nil {
		return s.closeDirect()
	}
	s.log.Debug("closing secure channel", "channel_id", s.c.ID())

	defer func() {
		close(s.closing)
		// no token of a closed channel needs to be retired any more
		s.ReleaseTokens()
		// Close the underlying UACP connection so that the secure channel
		// is the single owner of the connection lifecycle. This is safe
		// to call even if the connection is already closed (closeOnce).
		_ = s.c.Close()
	}()

	select {
	case <-s.disconnected:
		return io.EOF
	default:
	}

	// CloseSecureChannel is a request only a client sends (Part 6 §7.1.4).
	// A server ends the channel by closing the connection, after an Error
	// message that tells the client why (§7.1.5).
	if s.kind == server {
		s.sendCloseError()
		return io.EOF
	}

	// Best-effort: try to send CloseSecureChannelRequest but don't
	// fail the close if the connection is already dead. A token renewal in
	// progress holds the gate until the server answers or the request times
	// out; closing must not wait for that, so the request is skipped then.
	if s.sendGate.TryRLock() {
		// A server that does not read can hold a request that is sent.
		stop := time.AfterFunc(closeErrorTimeout, func() { _ = s.c.Close() })
		defer stop.Stop()
		if active, err := s.getActiveChannelInstance(); err == nil {
			reqID := s.nextRequestID()
			req := &ua.CloseSecureChannelRequest{RequestHeader: s.requestHeader(reqID, nil, s.cfg.RequestTimeout, nil)}
			_, _ = s.sendAsyncWithTimeout(context.Background(), req, id.CloseSecureChannelRequestEncodingDefaultBinary, reqID, active, nil, false, s.cfg.RequestTimeout)
		}
		s.sendGate.RUnlock()
	}

	return io.EOF
}

// closeErrorTimeout bounds the write of the Error message a server channel
// sends when it is closed, and of the CloseSecureChannel request of a client. A server channel's RequestTimeout is usually zero,
// so it cannot be used for this.
const closeErrorTimeout = 5 * time.Second

// openResponseTimeout bounds the write of an OpenSecureChannel response.
const openResponseTimeout = 10 * time.Second

// channelOpener is what the first chunk of the message that opens a server
// channel says of its sender.
type channelOpener struct {
	policy      string
	certificate []byte
}

// sendCloseError tells the client of an open server channel that the channel
// is being closed. It is best-effort: the connection may be dead already. The
// lock of the active instance keeps the Error message from landing between
// the chunks of a response that is being sent.
func (s *SecureChannel) sendCloseError() {
	active, err := s.getActiveChannelInstance()
	if err != nil {
		return
	}
	// Also ends the write of a response that holds the lock.
	_ = s.c.SetWriteDeadline(time.Now().Add(closeErrorTimeout))
	active.Lock()
	defer active.Unlock()
	_ = s.c.SetWriteDeadline(time.Now().Add(closeErrorTimeout))
	s.c.SendError(ua.StatusBadSecureChannelClosed)
	_ = s.c.SetWriteDeadline(time.Time{})
}

func (s *SecureChannel) timeNow() time.Time {
	if s.time != nil {
		return s.time()
	}
	return time.Now()
}

// failHandlers hands msg to every request waiting for a response and
// forgets them.
func (s *SecureChannel) failHandlers(msg *MessageBody) {
	s.handlersMu.Lock()
	pending := make(map[uint32]chan *MessageBody, len(s.handlers))
	for id, h := range s.handlers {
		pending[id] = h.ch
		delete(s.handlers, id)
	}
	s.handlersMu.Unlock()
	for _, hch := range pending {
		select {
		case hch <- msg:
		default:
		}
	}
}

// dropChunks forgets the chunks collected for reqID. The caller holds
// chunksMu.
func (s *SecureChannel) dropChunks(reqID uint32) {
	s.chunksTotal -= int64(s.chunkBytes[reqID]) + int64(len(s.chunks[reqID]))*chunkOverhead
	delete(s.chunks, reqID)
	delete(s.chunkBytes, reqID)
}

// maxOpenMessages is the number of messages whose chunks may be collected
// on one channel at the same time. A sender sends the chunks of a message
// one after the other; a few interleaved messages are accepted.
const maxOpenMessages = 16

// maxOpenChunks is the number of chunks of an OpenSecureChannel message that
// may be collected. One is enough for every body and "The SenderCertificate,
// including any chains, shall be small enough to fit into a single
// MessageChunk and leave room for at least one byte of body information"
// (Part 6 §6.7.2.3), so a message has more than one only with a certificate
// chain that fills its chunks.
const maxOpenChunks = 16

// chunkOverhead is what a collected chunk counts for besides its body, so
// that empty chunks are bounded too.
const chunkOverhead = 256

// retained returns what is kept of the chunk of a partial message: for an OPN a
// copy, so that the buffer it was received in, with its certificates, is not
// kept. That of another chunk has less than chunkOverhead besides the body.
func (m *MessageChunk) retained() *MessageChunk {
	if m.AsymmetricSecurityHeader == nil {
		return m
	}
	return &MessageChunk{
		MessageHeader: &MessageHeader{Header: m.Header, SequenceHeader: m.SequenceHeader},
		Data:          bytes.Clone(m.Data),
	}
}

// misplaced says why body may not travel to a server in a message of type
// messageType; it is empty if it may.
func (s *SecureChannel) misplaced(messageType string, body any) string {
	_, opens := body.(*ua.OpenSecureChannelRequest)
	if s.kind != server || opens == (messageType == "OPN") {
		return ""
	}
	return fmt.Sprintf("%T in a %s message", body, messageType)
}

// refuseMessage drops every partial message, closes the connection and returns
// the channel-level error for a message that is not one of the channel. The
// caller holds chunksMu, which refuseMessage releases.
func (s *SecureChannel) refuseMessage(reason string) *MessageBody {
	clear(s.chunks)
	clear(s.chunkBytes)
	s.chunksTotal = 0
	s.chunksMu.Unlock()
	s.log.Warn("closing connection: message refused", "channel_id", s.c.ID(), "reason", reason)
	_ = s.c.Close()
	return &MessageBody{Err: fmt.Errorf("%w: %s", ua.StatusBadTCPMessageTypeInvalid, reason)}
}

// partialBytesLimit returns the number of bytes the partial messages
// of the channel may hold together: twice the largest message the channel
// accepts (MaxMessageSize, or MaxChunkCount chunks of the receive buffer
// size when MaxMessageSize is unlimited). Zero means no limit.
func (s *SecureChannel) partialBytesLimit() int64 {
	per := int64(s.c.MaxMessageSize())
	if per == 0 {
		per = int64(s.c.MaxChunkCount()) * int64(s.c.ReceiveBufSize())
	}
	return 2 * per
}

// partialOverflow drops every partial message, closes the connection and
// returns the channel-level error for it. The caller holds chunksMu, which
// partialOverflow releases.
func (s *SecureChannel) partialOverflow(reason string) *MessageBody {
	clear(s.chunks)
	clear(s.chunkBytes)
	s.chunksTotal = 0
	s.chunksMu.Unlock()
	s.log.Warn("closing connection: too much buffered for partial messages", "channel_id", s.c.ID(), "reason", reason)
	_ = s.c.Close()
	return &MessageBody{Err: fmt.Errorf("%w: %s", ua.StatusBadTCPMessageTooLarge, reason)}
}

// abortResponse sends the abort chunk for a response the client cannot take
// (Part 6 §7.1.2.3: the server aborts it with Bad_ResponseTooLarge) and
// returns cause wrapped with that status. The abort uses the sequence
// number newMessage gave m. The caller holds the instance lock.
func (s *SecureChannel) abortResponse(ctx context.Context, instance *channelInstance, m *Message, resp any, cause error) error {
	err := fmt.Errorf("%w: %w", ua.StatusBadResponseTooLarge, cause)
	s.log.Warn("response too large for the client", "channel_id", s.c.ID(), "request_id", m.RequestID, "type", fmt.Sprintf("%T", resp), "error", cause)
	chunk, aerr := m.encodeAbort(ua.StatusBadResponseTooLarge, "response too large")
	if aerr == nil {
		chunk, aerr = instance.signAndEncrypt(m, chunk)
	}
	if aerr == nil {
		if deadline, ok := ctx.Deadline(); ok {
			_ = s.c.SetWriteDeadline(deadline)
			defer func() { _ = s.c.SetWriteDeadline(time.Time{}) }()
		}
		var n int
		if n, aerr = s.c.Write(chunk); aerr == nil {
			instance.bytesSent.Add(uint64(n))
			atomic.AddUint32(&instance.messagesSent, 1)
		}
	}
	if aerr != nil {
		return fmt.Errorf("%w (abort not sent: %w)", err, aerr)
	}
	return err
}

// abortMessage sends the abort chunk for m, of which chunks have been sent: the
// receiver "should discard the previous chunks" (Part 6 §6.7.3). Without it
// nothing can be sent after them, and the connection is closed. The caller holds
// the instance lock.
func (s *SecureChannel) abortMessage(instance *channelInstance, m *Message) {
	m.SequenceNumber = instance.nextSequenceNumber()
	chunk, err := m.encodeAbort(ua.StatusBadRequestInterrupted, "cancelled")
	if err == nil {
		chunk, err = instance.signAndEncrypt(m, chunk)
	}
	if err == nil {
		_, err = s.c.Write(chunk)
	}
	if err != nil {
		s.log.Warn("cannot abort a message, closing the connection", "channel_id", s.c.ID(), "request_id", m.RequestID, "error", err)
		_ = s.c.Close()
	}
}

// maxAbortedChunks bounds the number of refused messages whose remaining
// chunks are waited for. A peer that never sends their final chunks cannot
// make the set grow: one of the marks is forgotten to make room.
const maxAbortedChunks = 64

// abortChunks forgets the chunks collected for reqID and drops the ones still
// to come for it, up to its final chunk. The caller holds chunksMu.
func (s *SecureChannel) abortChunks(reqID uint32) {
	s.dropChunks(reqID)
	if s.chunksAborted == nil {
		s.chunksAborted = make(map[uint32]struct{})
	}
	if len(s.chunksAborted) >= maxAbortedChunks {
		for id := range s.chunksAborted {
			delete(s.chunksAborted, id)
			break
		}
	}
	s.chunksAborted[reqID] = struct{}{}
}

func mergeChunks(chunks []*MessageChunk) []byte {
	if len(chunks) == 0 {
		return nil
	}
	if len(chunks) == 1 {
		return chunks[0].Data
	}

	size := 0
	for _, c := range chunks {
		size += len(c.Data)
	}
	b := make([]byte, 0, size)
	var seqnr uint32
	for i, c := range chunks {
		if i > 0 && c.SequenceNumber == seqnr {
			continue // duplicate chunk
		}
		seqnr = c.SequenceNumber
		b = append(b, c.Data...)
	}
	return b
}

// validateClientCertificate asks the ClientCertificateValidator about the
// certificate of the OpenSecureChannel request req. A validator that panics
// refuses it with Bad_InternalError. One that ends the goroutine
// (runtime.Goexit) refuses it too: nothing after the call runs then, so the
// refusal is made here, before the goroutine ends.
func (s *SecureChannel) validateClientCertificate(req *ua.OpenSecureChannelRequest, hooked *bool) (err error) {
	returned := false
	defer func() {
		if returned {
			return
		}
		if r := recover(); r != nil {
			s.log.Error("the ClientCertificateValidator panicked: the OpenSecureChannel request is refused",
				"panic", fmt.Sprint(r), "stack", string(debug.Stack()))
			err = ua.StatusBadInternalError
			return
		}
		s.log.Error("the ClientCertificateValidator ended its goroutine (runtime.Goexit): the OpenSecureChannel request is refused")
		_ = s.refuseClientCertificate(req, ua.StatusBadInternalError, hooked)
	}()
	err = s.cfg.ClientCertificateValidator(s.cfg.RemoteCertificate)
	returned = true
	return err
}

// refuseClientCertificate refuses the OpenSecureChannel request req for its
// client certificate with sc: it tells the OpenSecureChannelHook, sends the
// Error message and closes the connection.
func (s *SecureChannel) refuseClientCertificate(req *ua.OpenSecureChannelRequest, sc ua.StatusCode, hooked *bool) error {
	// Part 6 §6.7.2/§7.1.5: a failed OpenSecureChannel is reported with a
	// transport-level Error message, after which the connection is closed.
	// For the first one no SecurityToken has been issued yet, so a
	// ServiceFault secured with the (not yet established) symmetric keys
	// could not be decoded by the client; a channel whose renewal is refused
	// ends as well, as applications "shall never communicate with another
	// application that they do not trust" (Part 4 §6.1.3).
	if hook := s.cfg.OpenSecureChannelHook; hook != nil {
		*hooked = true
		hook(req, sc)
	}
	// "If this check fails on the Server side, the error
	// Bad_SecurityChecksFailed shall be reported back to the Client" (Part 4
	// §6.1.3 Table 100); the hook and the log have the detail. A validator
	// that failed did not complete the check.
	sent := trustlist.ServiceStatus(sc)
	if sc == ua.StatusBadInternalError {
		sent = ua.StatusBadSecurityChecksFailed
	}
	s.c.SendError(sent)
	_ = s.c.Close()
	return sc
}

// statusOf returns the status an OpenSecureChannel request failed with: the
// status code of err, or Bad_SecurityChecksFailed for the errors without
// one, which come from the keys and certificates of the request.
func statusOf(err error) ua.StatusCode {
	if err == nil {
		return ua.StatusOK
	}
	var st ua.StatusCode
	if errors.As(err, &st) {
		return st
	}
	return ua.StatusBadSecurityChecksFailed
}
