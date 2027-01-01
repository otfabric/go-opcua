// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"net"
	"strings"
	"sync/atomic"
	"time"

	"github.com/otfabric/go-opcua/internal/secobs"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// SecurityEventKind names what a [SecurityEvent] reports.
type SecurityEventKind string

// The kinds of [SecurityEvent].
const (
	// SecurityConnectionAccepted: a client connection completed the transport
	// handshake (Hello/Acknowledge, opc.tcp, reverse and opc.wss).
	SecurityConnectionAccepted SecurityEventKind = "connection_accepted"
	// SecurityConnectionClosed: that connection ended.
	SecurityConnectionClosed SecurityEventKind = "connection_closed"
	// SecurityChannelOpened: an OpenSecureChannel Issue was answered.
	SecurityChannelOpened SecurityEventKind = "channel_opened"
	// SecurityChannelRenewed: an OpenSecureChannel Renew was answered; TokenID
	// is the new SecurityToken.
	SecurityChannelRenewed SecurityEventKind = "channel_renewed"
	// SecurityChannelRefused: an OpenSecureChannel was refused, Status says
	// why (the client is told Bad_SecurityChecksFailed for the certificate
	// errors of Part 4 §6.1.3 Table 100).
	SecurityChannelRefused SecurityEventKind = "channel_refused"
	// SecurityChannelClosed: a secure channel that was opened ended.
	SecurityChannelClosed SecurityEventKind = "channel_closed"
	// SecurityCertificateWarning: the application instance certificate of a
	// client, or a certificate of push management, was accepted with a
	// warning, Reason says which: an error of the validation that was
	// suppressed (OPC 10000-4 §6.1.3: "Suppressed validation errors are
	// always reported via auditing"), whose StatusCode Status is, or a cA flag
	// TRUE accepted for backward interoperability (OPC 10000-6 §6.2.2 Table
	// 50, see WithClientCertificateCAFlag), with Status Good. Detail has the
	// "certificate_thumbprint", the SHA-1 thumbprint of the certificate in
	// hex. It is reported for every validation of the certificate: at
	// OpenSecureChannel, at the renewal of its SecurityToken and at
	// CreateSession.
	SecurityCertificateWarning SecurityEventKind = "certificate_warning"
	// SecuritySessionCreated: a CreateSession succeeded.
	SecuritySessionCreated SecurityEventKind = "session_created"
	// SecuritySessionActivated: an ActivateSession succeeded.
	SecuritySessionActivated SecurityEventKind = "session_activated"
	// SecuritySessionRefused: a CreateSession or ActivateSession (Service)
	// was refused for another reason than the user identity token.
	SecuritySessionRefused SecurityEventKind = "session_refused"
	// SecurityIdentityRejected: an ActivateSession was refused for its user
	// identity token (Bad_IdentityTokenInvalid, Bad_IdentityTokenRejected,
	// Bad_UserSignatureInvalid, Bad_UserAccessDenied).
	SecurityIdentityRejected SecurityEventKind = "identity_rejected"
	// SecuritySessionClosed: a session ended; Reason says why.
	SecuritySessionClosed SecurityEventKind = "session_closed"
	// SecurityDecision: the server decided whether an operation of a request
	// is allowed; Check names the check that decided.
	SecurityDecision SecurityEventKind = "decision"
	// SecurityLimit: a limit of the server was reached (Limit).
	SecurityLimit SecurityEventKind = "limit"
	// SecurityResponsePrepared: the handler of a request returned and the
	// request was audited; the response is queued for sending. Status is the
	// ServiceResult.
	SecurityResponsePrepared SecurityEventKind = "response_prepared"
	// SecurityResponseSent: the response of a request was written to the
	// connection (opc.tcp, opc.wss) or handed to the HTTP request
	// (opc.https); Status is not Good when it could not be.
	SecurityResponseSent SecurityEventKind = "response_sent"
	// SecurityApplication: an event of a function of the server or of a
	// package of this module, Service naming it: "push" for push
	// management, "GetSecurityKeys" for the SKS of the server, the
	// SourceName of an audit event that gdsserver, fxserver or the
	// application reported with [Server.ReportAuditEvent] (auditing on or
	// off); and what the application reports with [Server.ReportSecurityEvent].
	SecurityApplication SecurityEventKind = "application"
	// SecurityAuditing: the auditing state of the server changed
	// ([Server.AuditingStatus]); Reason is the new [AuditingState], Detail
	// has the previous one ("previous") and the audits not generated per
	// class ("lost:<class>").
	SecurityAuditing SecurityEventKind = "auditing"
)

// DecisionCheck names the check that decided a [SecurityDecision].
type DecisionCheck string

// The checks of a [SecurityDecision], in the order the server makes them.
const (
	// DecisionAllowed: every check allowed the operation.
	DecisionAllowed DecisionCheck = "allowed"
	// DecisionDiagnostics: the access rules of the diagnostics and of push
	// management (SecurityAdmin for a session's own diagnostics, and so on).
	DecisionDiagnostics DecisionCheck = "diagnostics"
	// DecisionRolePermissions: the RolePermissions of the node or its
	// namespace (Part 3 §4.9, §8.55).
	DecisionRolePermissions DecisionCheck = "role_permissions"
	// DecisionMandated: what the address space itself refuses: the node does
	// not exist, its AccessRestrictions, its AccessLevel, WriteMask or
	// Executable, for every user, and its UserAccessLevel or UserWriteMask,
	// for this one.
	DecisionMandated DecisionCheck = "mandated"
	// DecisionAccessController: the AccessController or one of its optional
	// interfaces.
	DecisionAccessController DecisionCheck = "access_controller"
	// DecisionGuard: a Guard.
	DecisionGuard DecisionCheck = "guard"
	// DecisionAuthorizer: the Authorizer of a Method of the server (push
	// management, RoleManagement, files, trust lists, PubSub configuration).
	DecisionAuthorizer DecisionCheck = "authorizer"
)

// SecurityKeys correlate the [SecurityEvent]s of one connection, channel,
// session, request and subscription. A zero key is not known or does not
// apply.
type SecurityKeys struct {
	// Connection identifies the transport connection of opc.tcp and
	// opc.wss: unique among the connections of the process while it runs. It
	// is set on the connection and channel events, and 0 for opcua+uajson and
	// opc.https, which have none of their own.
	Connection uint32
	// SecureChannelID is the SecureChannelId the server assigned: unique
	// among the open channels of the server, and may be used again after
	// its channel ended.
	SecureChannelID uint32
	// TokenID is the SecurityToken of the channel (its generation): a renewal
	// gives a new one.
	TokenID uint32
	// Session is an identifier of the session for observation only: unique
	// among the sessions of the process, never reused, and unrelated to the
	// SessionId and the AuthenticationToken. It is not a credential.
	Session uint64
	// RequestID is the RequestId of the request on its secure channel (Part 6
	// §6.7.2.4): unique among the requests in flight on the channel.
	RequestID uint32
	// RequestHandle is the RequestHandle the client gave the request (Part 4
	// §7.32): chosen by the client, it is unique only as far as the client
	// makes it so, at best among the requests of its session.
	RequestHandle uint32
	// SubscriptionID is the subscription of an event of the application
	// (ReportSecurityEvent), if any: unique in the server while it exists.
	SubscriptionID uint32
}

// SecurityEvent is a typed observation of what the server decided or did
// that matters for security. Every event is a copy the observer may keep.
type SecurityEvent struct {
	Kind SecurityEventKind
	Time time.Time
	Keys SecurityKeys
	// Status is the outcome: StatusOK for what was accepted or allowed, the
	// status of the refusal otherwise.
	Status ua.StatusCode
	// Service is the service of the request (Read, Write, Call,
	// OpenSecureChannel, CreateSession, ActivateSession) or, for
	// SecurityApplication, what reported it.
	Service string
	// Reason tells more where Status does not: why a session was closed, the
	// name of an application event.
	Reason string
	// Check is the check that decided a SecurityDecision.
	Check DecisionCheck
	// NodeID is the node of a SecurityDecision: the node, or the Method of a
	// Call. AttributeID is its Attribute, 0 for none.
	NodeID      *ua.NodeID
	AttributeID ua.AttributeID
	// Limit is the limit of a SecurityLimit, Transport its transport.
	Limit     LimitKind
	Transport string
	// RemoteAddr is the address of the client, nil where it is not known
	// (opc.https).
	RemoteAddr net.Addr
	// SecurityPolicyURI and SecurityMode are those of the secure channel.
	SecurityPolicyURI string
	SecurityMode      ua.MessageSecurityMode
	// IdentityType is the kind of user identity token of a session event.
	IdentityType ua.UserTokenType
	// Detail carries what a SecurityApplication event reports.
	Detail map[string]string
}

// SecurityObserver receives the [SecurityEvent]s of a server.
//
// Events are delivered on one goroutine of their own, in the order they
// happened, through a queue of SecurityObserverOptions.QueueSize events: the
// server never waits for the observer. An event that finds the queue full is
// dropped and counted ([Server.SecurityEventsDropped]). The observer cannot
// change an outcome: it is told after the fact, a panic is recovered and
// logged, and one that ends its goroutine (runtime.Goexit) is logged and
// another goroutine delivers the next events.
type SecurityObserver interface {
	ObserveSecurity(SecurityEvent)
}

// SecurityObserverFunc is a function that is a [SecurityObserver].
type SecurityObserverFunc func(SecurityEvent)

// ObserveSecurity calls f.
func (f SecurityObserverFunc) ObserveSecurity(e SecurityEvent) { f(e) }

// SecurityObserverOptions are the options of [WithSecurityObserver].
type SecurityObserverOptions struct {
	// QueueSize is the number of events that wait for the observer; 0 is
	// 1024.
	QueueSize int
	// Decisions reports a SecurityDecision for every operation of a request
	// that the server checks, the allowed ones too. Without it only refusals
	// are reported. Decisions of sampling and of event delivery are never
	// reported: they are not requests of a client.
	Decisions bool
	// Responses reports SecurityResponsePrepared and SecurityResponseSent for
	// every request; without it neither is reported.
	Responses bool
}

// WithSecurityObserver sets the observer of the security events of the
// server (nil: none, the default). Without one the server builds no events
// and allocates nothing for them.
func WithSecurityObserver(o SecurityObserver, opts SecurityObserverOptions) Option {
	return func(s *serverConfig) error {
		s.securityObserver, s.securityOptions = o, opts
		return nil
	}
}

// SecurityEventsDropped is the number of security events that were not
// delivered because the queue of the SecurityObserver was full or the server
// was closed: the security facts ([Server.SecurityFactsDropped]) and the
// ordinary observations together.
//
// The ordinary observations are what SecurityObserverOptions asks for in
// addition: an allowed SecurityDecision, SecurityResponsePrepared and
// SecurityResponseSent. They are queued only while a quarter of the queue is
// free, which is kept for the security facts (refusals, limits, sessions,
// channels, the auditing state), so a flood of them never takes the room of
// the facts.
func (s *Server) SecurityEventsDropped() uint64 { return s.secq.Dropped() }

// SecurityFactsDropped is the number of the security facts among
// SecurityEventsDropped: the events that are not ordinary observations.
func (s *Server) SecurityFactsDropped() uint64 { return s.secq.DroppedFacts() }

// ordinarySecurityEvent reports whether e is an ordinary observation, which
// does not take the reserve of the queue.
func ordinarySecurityEvent(e SecurityEvent) bool {
	return e.Kind == SecurityResponsePrepared || e.Kind == SecurityResponseSent ||
		e.Kind == SecurityDecision && e.Status == ua.StatusOK
}

// ReportSecurityEvent hands a copy of e to the SecurityObserver of the
// server, as a SecurityApplication event when its Kind is empty and stamped
// now when its Time is zero: what the application decides or does that
// matters for security, correlated with the events of the server. It never
// waits and does nothing without an observer.
func (s *Server) ReportSecurityEvent(e SecurityEvent) {
	if s.secq == nil {
		return
	}
	if e.Kind == "" {
		e.Kind = SecurityApplication
	}
	if e.Time.IsZero() {
		e.Time = time.Now()
	}
	if e.Detail != nil {
		d := make(map[string]string, len(e.Detail))
		for k, v := range e.Detail {
			d[k] = v
		}
		e.Detail = d
	}
	e.NodeID = cloneNodeID(e.NodeID)
	s.secq.Push(e)
}

// security pushes e, stamped now.
func (s *Server) security(e SecurityEvent) {
	e.Time = time.Now()
	s.secq.Push(e)
}

// startSecurityObserver starts the queue of the observer, if any.
func (s *Server) startSecurityObserver() {
	if o := s.cfg.securityObserver; o != nil && s.secq == nil {
		s.secq = secobs.NewReserved(s.cfg.securityOptions.QueueSize, o.ObserveSecurity, s.cfg.logger, "the SecurityObserver", ordinarySecurityEvent)
		s.limits.report = s.securityLimit
	}
}

// requestObs is what the security events of a request share, in its context.
type requestObs struct {
	srv     *Server
	service string
	keys    SecurityKeys
	remote  net.Addr
}

type requestObsKey struct{}

// withRequestObs returns ctx with the keys of the request req on sc, when
// the server has an observer.
func (s *Server) withRequestObs(ctx context.Context, sc *uasc.SecureChannel, sess *session, reqID uint32, req ua.Request) context.Context {
	if s.secq == nil {
		return ctx
	}
	o := &requestObs{srv: s, service: serviceName(req), keys: channelKeys(sc)}
	o.keys.RequestID, o.keys.RequestHandle = reqID, requestHandle(req)
	if sess != nil {
		o.keys.Session = sess.obsID
	}
	if sc != nil {
		o.remote = sc.RemoteAddr()
	}
	return context.WithValue(ctx, requestObsKey{}, o)
}

// requestObsOf returns the request of ctx, nil when it is none or the
// server has no observer.
func requestObsOf(ctx context.Context) *requestObs {
	o, _ := ctx.Value(requestObsKey{}).(*requestObs)
	return o
}

// refusedBy reports that the check by refused the operation on the
// Attribute attr of nid of the request of ctx with st, and returns st. It
// reports nothing for StatusOK, without an observer, and outside a request
// of a client (sampling, event delivery).
func (s *Server) refusedBy(ctx context.Context, by DecisionCheck, nid *ua.NodeID, attr ua.AttributeID, st ua.StatusCode) ua.StatusCode {
	if s.secq != nil && st != ua.StatusOK {
		s.decision(ctx, by, nid, attr, st)
	}
	return st
}

// allowedOp reports that every check allowed the operation, when the
// observer asked for the allowed decisions too, and returns StatusOK. What the
// service itself refuses then (withServiceCheck) is reported as refused.
func (s *Server) allowedOp(ctx context.Context, nid *ua.NodeID, attr ua.AttributeID) ua.StatusCode {
	s.reportAllowed(ctx, nid, attr)
	return ua.StatusOK
}

// reportAllowed is allowedOp without the result.
func (s *Server) reportAllowed(ctx context.Context, nid *ua.NodeID, attr ua.AttributeID) {
	if s.secq == nil || requestObsOf(ctx) == nil {
		return
	}
	if st := serviceCheck(ctx); st != ua.StatusOK {
		s.decision(ctx, DecisionMandated, nid, attr, st)
		return
	}
	if s.cfg.securityOptions.Decisions {
		s.decision(ctx, DecisionAllowed, nid, attr, ua.StatusOK)
	}
}

// decidedBy is refusedBy for the last check of an operation: what it allows
// is allowed.
func (s *Server) decidedBy(ctx context.Context, by DecisionCheck, nid *ua.NodeID, attr ua.AttributeID, st ua.StatusCode) ua.StatusCode {
	if st == ua.StatusOK {
		return s.allowedOp(ctx, nid, attr)
	}
	return s.refusedBy(ctx, by, nid, attr, st)
}

func (s *Server) decision(ctx context.Context, by DecisionCheck, nid *ua.NodeID, attr ua.AttributeID, st ua.StatusCode) {
	o := requestObsOf(ctx)
	if o == nil {
		return
	}
	s.security(SecurityEvent{
		Kind: SecurityDecision, Keys: o.keys, Service: o.service, RemoteAddr: o.remote,
		Check: by, NodeID: cloneNodeID(nid), AttributeID: attr, Status: st,
	})
}

// authorizedBy reports a refusal st of the Authorizer of a Method of the
// server (push management, RoleManagement, files, trust lists, PubSub
// configuration) for the request of ctx, and returns st. name is the Method.
func authorizedBy(ctx context.Context, name string, st ua.StatusCode) ua.StatusCode {
	if st == ua.StatusOK {
		return st
	}
	if o := requestObsOf(ctx); o != nil {
		o.srv.security(SecurityEvent{
			Kind: SecurityDecision, Keys: o.keys, Service: o.service, RemoteAddr: o.remote,
			Check: DecisionAuthorizer, Reason: name, Status: st,
		})
	}
	return st
}

// channelKeys are the keys of the channel sc.
func channelKeys(sc *uasc.SecureChannel) SecurityKeys {
	if sc == nil {
		return SecurityKeys{}
	}
	return SecurityKeys{SecureChannelID: sc.SecureChannelID(), TokenID: sc.SecurityTokenID()}
}

// channelEvent fills in what e knows of the channel sc.
func channelEvent(e SecurityEvent, sc *uasc.SecureChannel) SecurityEvent {
	if sc != nil {
		e.RemoteAddr, e.SecurityPolicyURI, e.SecurityMode = sc.RemoteAddr(), sc.SecurityPolicyURI(), sc.SecurityMode()
	}
	return e
}

// sessionObsIDs gives the sessions their observation identifier.
var sessionObsIDs atomic.Uint64

// securityConnection reports a connection that was accepted or closed.
func (s *Server) securityConnection(kind SecurityEventKind, conn uint32, remote net.Addr, transport string) {
	s.security(SecurityEvent{Kind: kind, Keys: SecurityKeys{Connection: conn}, RemoteAddr: remote, Transport: transport, Status: ua.StatusOK})
}

// securityChannel reports an OpenSecureChannel of the channel chID on the
// connection conn that was answered with st.
func (s *Server) securityChannel(conn uint32, sc *uasc.SecureChannel, chID uint32, req *ua.OpenSecureChannelRequest, st ua.StatusCode) {
	kind := SecurityChannelOpened
	switch {
	case isBad(st):
		kind = SecurityChannelRefused
	case req.RequestType == ua.SecurityTokenRequestTypeRenew:
		kind = SecurityChannelRenewed
	}
	keys := SecurityKeys{Connection: conn, SecureChannelID: chID, RequestHandle: requestHandle(req)}
	if !isBad(st) {
		keys.TokenID = sc.SecurityTokenID()
	}
	e := channelEvent(SecurityEvent{Kind: kind, Keys: keys, Status: st, Service: "OpenSecureChannel"}, sc)
	e.SecurityMode = req.SecurityMode
	s.security(e)
}

// securityChannelClosed reports the end of the channel chID that was opened.
func (s *Server) securityChannelClosed(conn, chID uint32) {
	s.security(SecurityEvent{Kind: SecurityChannelClosed, Keys: SecurityKeys{Connection: conn, SecureChannelID: chID}, Status: ua.StatusOK})
}

// identityRefusals are the results of an ActivateSession that refuse its
// user identity token.
func identityRefusal(st ua.StatusCode) bool {
	return st == ua.StatusBadIdentityTokenInvalid || st == ua.StatusBadIdentityTokenRejected ||
		st == ua.StatusBadUserSignatureInvalid || st == ua.StatusBadUserAccessDenied
}

// securitySession reports a CreateSession or ActivateSession of sess (nil
// when the server knows none) over sc answered with st, with the identity
// token tok of an ActivateSession.
func (s *Server) securitySession(sc *uasc.SecureChannel, sess *session, req ua.Request, st ua.StatusCode, tok ua.IdentityToken) {
	_, activate := req.(*ua.ActivateSessionRequest)
	var kind SecurityEventKind
	switch {
	case !isBad(st) && activate:
		kind = SecuritySessionActivated
	case !isBad(st):
		kind = SecuritySessionCreated
	case activate && identityRefusal(st):
		kind = SecurityIdentityRejected
	default:
		kind = SecuritySessionRefused
	}
	keys := channelKeys(sc)
	keys.RequestHandle = requestHandle(req)
	if sess != nil {
		keys.Session = sess.obsID
	}
	e := channelEvent(SecurityEvent{Kind: kind, Keys: keys, Status: st, Service: serviceName(req)}, sc)
	if activate {
		e.IdentityType = tokenTypeOf(tok)
	}
	s.security(e)
}

// securitySessionClosed reports the end of sess.
func (s *Server) securitySessionClosed(sess *session, reason SessionCloseReason) {
	if s.secq == nil {
		return
	}
	s.security(SecurityEvent{Kind: SecuritySessionClosed, Keys: SecurityKeys{Session: sess.obsID}, Status: ua.StatusOK, Reason: reason.String()})
}

// securityLimit reports that the limit kind was reached on transport.
func (s *Server) securityLimit(kind LimitKind, transport string) {
	if s.secq == nil {
		return
	}
	s.security(SecurityEvent{Kind: SecurityLimit, Limit: kind, Transport: transport, Status: ua.StatusOK})
}

// securityResponse reports the response of the request of ctx, prepared
// (kind SecurityResponsePrepared) or sent, with st.
func (s *Server) securityResponse(ctx context.Context, kind SecurityEventKind, st ua.StatusCode) {
	if s.secq == nil || !s.cfg.securityOptions.Responses {
		return
	}
	if o := requestObsOf(ctx); o != nil {
		s.security(SecurityEvent{Kind: kind, Keys: o.keys, Service: o.service, RemoteAddr: o.remote, Status: st})
	}
}

// securityResponseSent reports what became of the response resp of the
// request reqID on sc: written, or not (err).
func (s *Server) securityResponseSent(sc *uasc.SecureChannel, reqID uint32, resp ua.Response, err error) {
	st := ua.StatusOK
	if err != nil {
		st = ua.StatusBadCommunicationError
		if c, ok := err.(ua.StatusCode); ok && isBad(c) {
			st = c
		}
	}
	keys := channelKeys(sc)
	keys.RequestID, keys.RequestHandle = reqID, requestHandleOf(resp)
	svc := strings.TrimSuffix(serviceName(resp), "Response")
	s.security(channelEvent(SecurityEvent{Kind: SecurityResponseSent, Keys: keys, Service: svc, Status: st}, sc))
}

// securityMethod reports a call of the Method method (name) of a function of
// the server, what: push management, GetSecurityKeys.
func (s *Server) securityMethod(ctx context.Context, what, name string, method *ua.NodeID, st ua.StatusCode, detail map[string]string) {
	if s.secq == nil {
		return
	}
	e := SecurityEvent{Kind: SecurityApplication, Service: what, Reason: name, NodeID: cloneNodeID(method), Status: st, Detail: detail}
	if o := requestObsOf(ctx); o != nil {
		e.Keys, e.RemoteAddr = o.keys, o.remote
	}
	s.security(e)
}

// securityReported reports, as a SecurityApplication event, an audit event
// that a package of this module or the application reported or that push
// management raised: GDS, UAFX, push.
func (s *Server) securityReported(ctx context.Context, ev *BaseEvent) {
	if s.secq == nil || ev == nil {
		return
	}
	e := SecurityEvent{Kind: SecurityApplication, Service: ev.SourceName, Status: ua.StatusOK}
	if ev.Message != nil {
		e.Reason = ev.Message.Text
	}
	if v := ev.Fields["StatusCodeId"]; v != nil {
		if st, ok := v.Value().(ua.StatusCode); ok {
			e.Status = st
		}
	} else if v := ev.Fields["Status"]; v != nil {
		if ok, _ := v.Value().(bool); !ok {
			e.Status = ua.StatusBad
		}
	}
	if ev.EventType != nil {
		e.Detail = map[string]string{"EventType": ev.EventType.String()}
	}
	if o := requestObsOf(ctx); o != nil {
		e.Keys, e.RemoteAddr = o.keys, o.remote
	}
	s.security(e)
}
