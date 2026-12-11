// SPDX-License-Identifier: MIT

package opcua

import (
	"encoding/hex"
	"net"
	"sync/atomic"
	"time"

	"github.com/otfabric/go-opcua/internal/callback"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/internal/secobs"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uacp"
	"github.com/otfabric/go-opcua/uapolicy"
	"github.com/otfabric/go-opcua/uasc"
)

// ClientSecurityEventKind names what a [ClientSecurityEvent] reports.
type ClientSecurityEventKind string

// The kinds of [ClientSecurityEvent].
const (
	// SecurityEventCertificateAccepted: the client accepted the certificate
	// of the server, when a channel is opened, its SecurityToken renewed,
	// a session created or the trust list changed. Trusted tells whether it
	// was verified against the trust list; otherwise the
	// UntrustedCertificateHandler accepted it, or InsecureSkipVerify skipped
	// the verification.
	SecurityEventCertificateAccepted ClientSecurityEventKind = "certificate_accepted"
	// SecurityEventCertificateWarning: the client accepted the certificate of
	// the server with a warning, Reason says which: an error of the
	// validation that was suppressed (OPC 10000-4 §6.1.3: "Suppressed
	// validation errors are always reported"), whose StatusCode Status is, or
	// a cA flag TRUE accepted for backward interoperability (OPC 10000-6
	// §6.2.2 Table 50, see ServerCertificateCAFlag), with Status Good. It
	// comes before the SecurityEventCertificateAccepted of the certificate.
	SecurityEventCertificateWarning ClientSecurityEventKind = "certificate_warning"
	// SecurityEventCertificateRefused: the client refused the certificate of
	// the server; Status says why.
	SecurityEventCertificateRefused ClientSecurityEventKind = "certificate_refused"
	// SecurityEventChannelRefused: OpenSecureChannel failed; Status is what
	// the server answered, or why the client could not open the channel.
	SecurityEventChannelRefused ClientSecurityEventKind = "channel_refused"
	// SecurityEventSessionRefused: the server refused CreateSession.
	SecurityEventSessionRefused ClientSecurityEventKind = "session_refused"
	// SecurityEventActivateSessionRefused: the server refused ActivateSession,
	// for the user identity token or the session.
	SecurityEventActivateSessionRefused ClientSecurityEventKind = "activate_session_refused"
	// SecurityEventServiceRefused: the server answered another request with a
	// ServiceResult that refuses it for security reasons: access denied, the
	// session or secure channel not valid, a certificate or security check
	// failed. Results of single operations are not reported.
	SecurityEventServiceRefused ClientSecurityEventKind = "service_refused"
	// SecurityEventNotificationsLost: notification messages of a subscription
	// are lost: the server no longer has them for Republish
	// (Bad_MessageNotAvailable, Part 4 §5.14.6). FirstSequenceNumber and
	// LastSequenceNumber are the first and the last lost.
	SecurityEventNotificationsLost ClientSecurityEventKind = "notifications_lost"
	// SecurityEventReverseConnectRefused: the client refused a reverse
	// connection (ReverseHello) of a server: its ServerUri or EndpointUrl is
	// not the one expected, or its ServerUri is not that of the server
	// certificate. Only the listener the client opened itself
	// ([ReverseConnect]) reports the refusals of its ReverseHello messages.
	SecurityEventReverseConnectRefused ClientSecurityEventKind = "reverse_connect_refused"
)

// ClientSecurityKeys correlate the [ClientSecurityEvent]s of one client. A
// zero key is not known or does not apply.
type ClientSecurityKeys struct {
	// SecureChannelID is the SecureChannelId the server assigned to the
	// channel of the event: unique among the open channels of that server,
	// it may be used again after the channel ended.
	SecureChannelID uint32
	// TokenID is the SecurityToken of that channel (its generation): a
	// renewal gives a new one.
	TokenID uint32
	// Session identifies the session of the event for observation only:
	// unique among the sessions the clients of the process created since it
	// started, never reused, and unrelated to the SessionId and the
	// AuthenticationToken. It is not a credential.
	Session uint64
	// SubscriptionID is the subscription of the event: unique among the
	// subscriptions of its session on the server.
	SubscriptionID uint32
	// RequestHandle is the RequestHandle of the request of the event: the
	// client numbers its requests, so it is unique among the recent requests
	// of the client.
	RequestHandle uint32
}

// ClientSecurityEvent is a typed observation of what the client decided or
// was refused that matters for security. Every event is a copy the observer
// may keep.
type ClientSecurityEvent struct {
	Kind ClientSecurityEventKind
	Time time.Time
	Keys ClientSecurityKeys
	// Status is the outcome: StatusOK for what was accepted, the status of
	// the refusal otherwise.
	Status ua.StatusCode
	// Service is the service of the request that was refused.
	Service string
	// EndpointURL is the endpoint of the client.
	EndpointURL string
	// CertificateThumbprint is the SHA-1 thumbprint of the certificate of
	// the server (Part 6 §6.2.2), in hex, for a certificate event.
	CertificateThumbprint string
	// Trusted tells, for SecurityEventCertificateAccepted, whether the
	// certificate was verified against the trust list.
	Trusted bool
	// FirstSequenceNumber and LastSequenceNumber are the notification
	// messages lost, for SecurityEventNotificationsLost.
	FirstSequenceNumber uint32
	LastSequenceNumber  uint32
	// ServerURI is the ServerUri a reverse connection announced, unverified,
	// and RemoteAddr where it came from.
	ServerURI  string
	RemoteAddr net.Addr
	// Reason tells more where Status does not.
	Reason string
}

// ClientSecurityObserver receives the [ClientSecurityEvent]s of a client.
//
// Events are delivered on one goroutine of their own, in the order they
// happened, through a bounded queue: the client never waits for the
// observer. An event that finds the queue full is dropped and counted
// ([Client.SecurityEventsDropped]). The observer cannot change an outcome:
// it is told after the fact, a panic is recovered and logged, and one that
// ends its goroutine (runtime.Goexit) is logged and another goroutine
// delivers the next events. [Client.Close] delivers what is queued and stops
// the goroutine.
type ClientSecurityObserver interface {
	ObserveSecurity(ClientSecurityEvent)
}

// ClientSecurityObserverFunc is a function that is a
// [ClientSecurityObserver].
type ClientSecurityObserverFunc func(ClientSecurityEvent)

// ObserveSecurity calls f.
func (f ClientSecurityObserverFunc) ObserveSecurity(e ClientSecurityEvent) { f(e) }

// WithSecurityObserver sets the observer of the security events of the
// client (nil: none, the default) and the number of events that wait for it
// (0: 1024). Without one the client builds no events and allocates nothing
// for them.
func WithSecurityObserver(o ClientSecurityObserver, queueSize int) Option {
	return func(cfg *Config) error {
		cfg.securityObserver, cfg.securityQueueSize = o, queueSize
		return nil
	}
}

// SecurityEventsDropped is the number of security events that were not
// delivered because the queue of the ClientSecurityObserver was full or the
// client was closed. Every event of the client is a security fact: none is an
// ordinary observation that could take their room.
func (c *Client) SecurityEventsDropped() uint64 { return c.secq.Dropped() }

// LogRecordsDropped is the number of log records the lane of the logger
// (WithLogger) had no room for. The client never waits for the handler: it
// runs on a goroutine of its own.
func (c *Client) LogRecordsDropped() uint64 { return c.cfg.logger.Stats().Dropped }

// LogHandlerFailures is the number of calls of the handler of the logger
// (WithLogger) that panicked, ended their goroutine or returned an error.
// They are counted, never logged.
func (c *Client) LogHandlerFailures() uint64 {
	ls := c.cfg.logger.Stats()
	return ls.Panics + ls.Exits + ls.Failures
}

// clientSessionObsIDs gives the sessions their observation identifier.
var clientSessionObsIDs atomic.Uint64

// startSecurityObserver starts the queue of the observer, if any.
func (c *Client) startSecurityObserver() {
	if o := c.cfg.securityObserver; o != nil {
		c.secq = secobs.New(c.cfg.securityQueueSize, o.ObserveSecurity, callback.NewLogger(c.cfg.logger.Slog()), "the ClientSecurityObserver")
	}
}

// security pushes e with the endpoint of the client, stamped now. The
// caller checks c.secq.
func (c *Client) security(e ClientSecurityEvent) {
	e.Time = time.Now()
	e.EndpointURL = c.endpoint()
	c.secq.Push(e)
}

// channelKeys are the keys of the channel sc, none for nil.
func channelKeys(sc *uasc.SecureChannel) ClientSecurityKeys {
	if sc == nil {
		return ClientSecurityKeys{}
	}
	return ClientSecurityKeys{SecureChannelID: sc.SecureChannelID(), TokenID: sc.SecurityTokenID()}
}

// observeCertificate reports the check of the server certificate der.
func (c *Client) observeCertificate(der []byte, verified bool, err error) {
	if c.secq == nil {
		return
	}
	e := ClientSecurityEvent{Kind: SecurityEventCertificateAccepted, Trusted: verified, CertificateThumbprint: certificateThumbprint(der)}
	if err != nil {
		e.Kind, e.Status, e.Reason = SecurityEventCertificateRefused, refusalStatus(err), err.Error()
	}
	c.security(e)
}

// observeChannelRefused reports that the secure channel sc could not be
// opened.
func (c *Client) observeChannelRefused(sc *uasc.SecureChannel, err error) {
	if c.secq == nil {
		return
	}
	c.security(ClientSecurityEvent{
		Kind: SecurityEventChannelRefused, Service: "OpenSecureChannel", Status: refusalStatus(err), Reason: err.Error(),
		Keys: channelKeys(sc),
	})
}

// observeRefused reports a request of the session s (nil: none) on the
// channel sc that the server refused with the ResponseHeader hdr.
func (c *Client) observeRefused(kind ClientSecurityEventKind, service string, sc *uasc.SecureChannel, s *Session, hdr *ua.ResponseHeader) {
	if c.secq == nil || hdr == nil {
		return
	}
	e := ClientSecurityEvent{Kind: kind, Service: service, Status: hdr.ServiceResult, Keys: channelKeys(sc)}
	e.Keys.RequestHandle = hdr.RequestHandle
	if s != nil {
		e.Keys.Session = s.obsID
	}
	c.security(e)
}

// watchRefusals returns h, which also reports a ServiceResult of the
// response that refuses req for security reasons. It is used only with an
// observer.
func (c *Client) watchRefusals(req ua.Request, h func(ua.Response) error) func(ua.Response) error {
	return func(v ua.Response) error {
		if hdr := v.Header(); hdr != nil && securityRefusal(hdr.ServiceResult) {
			c.observeRefused(SecurityEventServiceRefused, serviceName(req), c.SecureChannel(), c.Session(), hdr)
		}
		return h(v)
	}
}

// observeLost reports that the notification messages first to last of the
// subscription id are lost.
func (c *Client) observeLost(id, first, last uint32, reason string) {
	if c.secq == nil {
		return
	}
	e := ClientSecurityEvent{
		Kind: SecurityEventNotificationsLost, Service: "Republish", Status: ua.StatusBadMessageNotAvailable,
		FirstSequenceNumber: first, LastSequenceNumber: last, Reason: reason,
	}
	e.Keys = channelKeys(c.SecureChannel())
	e.Keys.SubscriptionID = id
	if s := c.Session(); s != nil {
		e.Keys.Session = s.obsID
	}
	c.security(e)
}

// observeReverseRefused reports a reverse connection the client refused.
func (c *Client) observeReverseRefused(rhe *uacp.ReverseHello, remote net.Addr, err error) {
	if c.secq == nil {
		return
	}
	c.security(ClientSecurityEvent{
		Kind: SecurityEventReverseConnectRefused, Status: refusalStatus(err), Reason: err.Error(),
		ServerURI: rhe.ServerURI, RemoteAddr: remote,
	})
}

// securityRefusals are the ServiceResults that refuse a request for
// security reasons.
var securityRefusals = map[ua.StatusCode]bool{
	ua.StatusBadUserAccessDenied:                   true,
	ua.StatusBadIdentityTokenInvalid:               true,
	ua.StatusBadIdentityTokenRejected:              true,
	ua.StatusBadUserSignatureInvalid:               true,
	ua.StatusBadApplicationSignatureInvalid:        true,
	ua.StatusBadSecurityChecksFailed:               true,
	ua.StatusBadSecurityModeInsufficient:           true,
	ua.StatusBadSecurityPolicyRejected:             true,
	ua.StatusBadSessionIDInvalid:                   true,
	ua.StatusBadSessionClosed:                      true,
	ua.StatusBadSessionNotActivated:                true,
	ua.StatusBadSecureChannelIDInvalid:             true,
	ua.StatusBadNoValidCertificates:                true,
	ua.StatusBadCertificateInvalid:                 true,
	ua.StatusBadCertificateUntrusted:               true,
	ua.StatusBadCertificateRevoked:                 true,
	ua.StatusBadCertificateTimeInvalid:             true,
	ua.StatusBadCertificateUseNotAllowed:           true,
	ua.StatusBadCertificateHostNameInvalid:         true,
	ua.StatusBadCertificateURIInvalid:              true,
	ua.StatusBadCertificateIssuerRevoked:           true,
	ua.StatusBadCertificateRevocationUnknown:       true,
	ua.StatusBadCertificateIssuerRevocationUnknown: true,
	ua.StatusBadCertificateIssuerTimeInvalid:       true,
	ua.StatusBadCertificateIssuerUseNotAllowed:     true,
	ua.StatusBadCertificatePolicyCheckFailed:       true,
	ua.StatusBadRequestNotAllowed:                  true,
}

// securityRefusal reports whether st refuses a request for security reasons.
func securityRefusal(st ua.StatusCode) bool { return securityRefusals[st] }

// refusalStatus is the status of err: Bad_SecurityChecksFailed when it
// carries none.
func refusalStatus(err error) ua.StatusCode {
	var st ua.StatusCode
	if errors.As(err, &st) && st != ua.StatusOK {
		return st
	}
	return ua.StatusBadSecurityChecksFailed
}

// certificateThumbprint is the SHA-1 thumbprint of the leaf of der in hex
// (Part 6 §6.2.2), empty when there is no certificate.
func certificateThumbprint(der []byte) string {
	if len(der) == 0 {
		return ""
	}
	return hex.EncodeToString(uapolicy.Thumbprint(der))
}

// isBadStatus reports whether st is Bad.
func isBadStatus(st ua.StatusCode) bool { return st&0x80000000 != 0 }

// firstAvailableAfter returns the first of the sequence numbers available
// that comes after nextSeq, in serial number order (see retransmissionGap).
// It returns nextSeq+1 when there is none.
func firstAvailableAfter(available []uint32, nextSeq uint32) uint32 {
	first, best := nextSeq+1, uint32(0)
	for _, seq := range available {
		if d := seq - nextSeq; d != 0 && d < 1<<31 && (best == 0 || d < best) {
			first, best = seq, d
		}
	}
	return first
}
