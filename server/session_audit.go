// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"crypto/sha1" //nolint:gosec // the certificate thumbprint of OPC UA is SHA-1 (Part 6 §6.2.2)
	"encoding/hex"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
	"github.com/otfabric/go-opcua/uasc"
)

// Audit events of the SecureChannel and Session service sets (Part 4
// §6.5.5, §6.5.6; Part 5 §6.4.5 to §6.4.18), and the refused requests a
// SessionObserver is told about (Rejection).
//
// With auditing on ([WithAuditing]) the server reports to its Server
// object:
//
//   - AuditOpenSecureChannelEventType for an OpenSecureChannel that issued
//     a token and for every one that failed, a renewal too;
//   - AuditChannelEventType when an opened channel ends;
//   - AuditCreateSessionEventType and AuditActivateSessionEventType for
//     every CreateSession and ActivateSession, refused ones too;
//   - AuditSessionEventType when a session ends ("Session/CloseSession",
//     "Session/Timeout", "Session/Terminated") and for a failed
//     CloseSession;
//   - AuditCancelEventType for every Cancel (Part 5 §6.4.11);
//   - AuditSessionEventType ("Session/TransferSubscriptions") for every
//     TransferSubscriptions (Part 4 §6.5.10, Part 5 §6.4.7);
//   - an AuditCertificateEventType subtype for an application or user
//     certificate a request was refused for, and for a validation error
//     that WithTrustListValidation suppressed ("Suppressed validation errors
//     are always reported via auditing", Part 4 §6.1.3). Those of the new
//     certificates of push management are in push_audit.go.
//
// They, and a Rejection, have the detailed certificate error, where the
// client is told Bad_SecurityChecksFailed: "From a security point of view a
// Client only needs to know that it failed, but from an Auditing point of
// view the exact details of the failure need to be known" (Part 4 §6.5.5).
//
// The user identity token of an AuditActivateSessionEventType carries no
// password and no issued token data (Part 5 §6.4.10).

// The Service of a [Rejection].
const (
	RejectedOpenSecureChannel = "OpenSecureChannel"
	RejectedCreateSession     = "CreateSession"
	RejectedActivateSession   = "ActivateSession"
)

// Rejection describes a request of a client that the server refused, for
// [SessionObserver.OnRejected].
type Rejection struct {
	// Service is the service the server refused: RejectedOpenSecureChannel
	// (e.g. an untrusted application certificate), RejectedCreateSession
	// or RejectedActivateSession (e.g. a wrong password).
	Service string
	// Status is why the request was refused. The client is told the same,
	// but Bad_SecurityChecksFailed for a certificate that is not trusted, is
	// revoked or misses a revocation list (Part 4 §6.1.3 Table 100).
	Status ua.StatusCode
	// RemoteAddr is the address of the client; nil over opc.https.
	RemoteAddr net.Addr
	// SecurityPolicyURI and SecurityMode are those of the secure channel;
	// for OpenSecureChannel those the client asked for.
	SecurityPolicyURI string
	SecurityMode      ua.MessageSecurityMode
	// ClientCertificate is the application instance certificate the client
	// sent, if any.
	ClientCertificate []byte
	// Session describes the session of a CreateSession (as far as the
	// request tells) or ActivateSession, with the identity type and user the
	// client tried; nil for OpenSecureChannel. The ID is nil when the
	// server knows no session.
	Session *SessionInfo
}

// Source names of the audit events (Part 5 §6.4.5 to §6.4.12, Part 4
// §6.5.6).
const (
	auditSourceOpenChannel   = "SecureChannel/OpenSecureChannel"
	auditSourceCloseChannel  = "SecureChannel/CloseSecureChannel"
	auditSourceCreateSession = "Session/CreateSession"
	auditSourceActivate      = "Session/ActivateSession"
	auditSourceCloseSession  = "Session/CloseSession"
	auditSourceTimeout       = "Session/Timeout"
	auditSourceTerminated    = "Session/Terminated"
	auditSourceCancel        = "Session/Cancel"
	auditSourceTransfer      = "Session/TransferSubscriptions"
	auditSourceCertificate   = "Security/Certificate"
)

// channelOpened is told about every OpenSecureChannel request of the
// channel sc with the id id, its result and that of the validation of the
// client certificate. A refused request, and one with the security policy
// None that opens the channel, are made before the client authenticated:
// they take a place of WithUnauthenticatedAuditRate (unauthAudit). One that
// finds none is in a summary instead; closeChannel reports that a channel it
// opened is to be closed, and its end is not audited.
func (s *Server) channelOpened(sc *uasc.SecureChannel, chID uint32, req *ua.OpenSecureChannelRequest, st ua.StatusCode, check certCheck) (closeChannel bool) {
	bad := isBad(st)
	class := classAudit
	switch {
	case bad:
		class = classUnauth
		if !s.unauthAudit(unauthOpenRefused, auditSource(sc.RemoteAddr())) {
			return false
		}
	case req.RequestType != ua.SecurityTokenRequestTypeRenew && isNoneChannel(sc) && s.auditing.Load():
		class = classUnauth
		if !s.unauthAudit(unauthOpenNone, auditSource(sc.RemoteAddr())) {
			return true
		}
	}
	if bad {
		s.observeRejected(Rejection{
			Service:           RejectedOpenSecureChannel,
			Status:            st,
			RemoteAddr:        sc.RemoteAddr(),
			SecurityPolicyURI: sc.SecurityPolicyURI(),
			SecurityMode:      req.SecurityMode,
			ClientCertificate: sc.RemoteCertificate(),
		})
	}
	cert := sc.RemoteCertificate()
	certEvent := s.auditCheckAs(cert, check, class)
	// A renewal is audited only when it fails (Part 4 §6.5.5).
	if !s.auditing.Load() || (!bad && req.RequestType == ua.SecurityTokenRequestTypeRenew) {
		return false
	}
	if bad && check.err == nil {
		certEvent = s.auditCertificateAs(cert, st, st, "", class)
	}
	msg := "OpenSecureChannel" + failureDetail(st, check.err, certEvent)
	ev := s.securityAuditEvent(id.AuditOpenSecureChannelEventType, auditSourceOpenChannel, msg, st,
		"System/OpenSecureChannel", auditEntryOf(req.RequestHeader))
	f := ev.Fields
	f["SecureChannelId"] = ua.MustVariant(channelIDString(chID))
	f["ClientCertificate"] = ua.MustVariant(cert)
	f["ClientCertificateThumbprint"] = ua.MustVariant(thumbprint(cert))
	f["RequestType"] = ua.MustVariant(int32(req.RequestType))
	f["SecurityPolicyUri"] = ua.MustVariant(sc.SecurityPolicyURI())
	f["SecurityMode"] = ua.MustVariant(int32(req.SecurityMode))
	f["RequestedLifetime"] = ua.MustVariant(float64(req.RequestedLifetime))
	if certEvent != nil {
		f["CertificateErrorEventId"] = ua.MustVariant(certEvent)
	}
	s.emitAuditAs(ev, class)
	return false
}

// channelClosed is told when a channel that was opened ended; none is
// whether it was opened with the security policy None.
func (s *Server) channelClosed(chID uint32, none bool) {
	if !s.auditing.Load() {
		return
	}
	ev := s.securityAuditEvent(id.AuditChannelEventType, auditSourceCloseChannel, "CloseSecureChannel", ua.StatusOK,
		"System/CloseSecureChannel", "")
	ev.Fields["SecureChannelId"] = ua.MustVariant(channelIDString(chID))
	class := classAudit
	if none {
		class = classUnauth
	}
	s.emitAuditAs(ev, class)
}

// sessionServiceDone audits a call of the Session service set or of
// TransferSubscriptions and tells the session observer about a refused one.
// It runs on the dispatcher after the handler. sess is the activated session
// of the request, nil for the services that need none and for a request
// that was refused for want of one.
//
// certs is what the handlers of CreateSession and ActivateSession recorded
// about the certificates they validated.
func (s *Server) sessionServiceDone(sc *uasc.SecureChannel, sess *session, req ua.Request, resp ua.Response, err error, certs *certReport) {
	st := statusOfResult(resp, err)
	switch r := req.(type) {
	case *ua.CreateSessionRequest:
		s.createSessionDone(sc, r, resp, st, certs.check, certs.unauth, certs.source(sc))
	case *ua.ActivateSessionRequest:
		s.activateSessionDone(sc, r, st, certs)
	case *ua.CloseSessionRequest:
		// A session that ends is audited when the broker forgets it
		// (sessionRemoved); here only a CloseSession that failed.
		if isBad(st) && s.auditing.Load() {
			ev := s.securityAuditEvent(id.AuditSessionEventType, auditSourceCloseSession, "CloseSession: "+st.Error(), st,
				"", auditEntryOf(r.RequestHeader))
			ev.Fields["SessionId"] = ua.MustVariant((*ua.NodeID)(nil))
			s.emitAudit(ev)
		}
	case *ua.CancelRequest:
		if s.auditing.Load() {
			ev := s.sessionAuditEvent(id.AuditCancelEventType, auditSourceCancel, "Cancel"+failure(st), st, sess, r.RequestHeader)
			ev.Fields["RequestHandle"] = ua.MustVariant(r.RequestHandle)
			s.emitAudit(ev)
		}
	case *ua.TransferSubscriptionsRequest:
		if s.auditing.Load() {
			s.emitAudit(s.transferAuditEvent(sess, r, resp, st))
		}
	}
}

// sessionAuditEvent builds an AuditSessionEventType event (Part 5 §6.4.7) of
// type typ of a request of sess, which is nil when no session context
// exists.
func (s *Server) sessionAuditEvent(typ uint32, source, msg string, st ua.StatusCode, sess *session, hdr *ua.RequestHeader) *BaseEvent {
	var user string
	var sessionID *ua.NodeID
	if sess != nil {
		user, sessionID = sess.clientUserID(), sess.ID
	}
	ev := s.securityAuditEvent(typ, source, msg, st, user, auditEntryOf(hdr))
	ev.Fields["SessionId"] = ua.MustVariant(sessionID)
	return ev
}

// transferAuditEvent builds the audit event of a TransferSubscriptions:
// "The TransferSubscriptions Service shall generate an audit Event of type
// AuditSessionEventType or subtypes of it for both successful and failed
// Service invocations" (Part 4 §6.5.10). "the SourceNode Property shall be
// assigned to the SessionDiagnostics Object that represents the session"
// (Part 5 §6.4.7), whose NodeId is the SessionId (§6.3.3). A call that did
// not transfer every Subscription failed, as in nodeManagementAudit.
func (s *Server) transferAuditEvent(sess *session, req *ua.TransferSubscriptionsRequest, resp ua.Response, st ua.StatusCode) *BaseEvent {
	msg := "TransferSubscriptions" + failure(st)
	if tr, ok := resp.(*ua.TransferSubscriptionsResponse); ok && !isBad(st) {
		failed := 0
		for i, subID := range req.SubscriptionIDs {
			if i < len(tr.Results) && tr.Results[i] != nil && !isBad(tr.Results[i].StatusCode) {
				continue
			}
			if failed++; failed == 1 {
				st = ua.StatusBadInternalError
				if i < len(tr.Results) && tr.Results[i] != nil {
					st = tr.Results[i].StatusCode
				}
				msg += ": subscription " + strconv.FormatUint(uint64(subID), 10) + failure(st)
			}
		}
		if failed > 1 {
			msg += fmt.Sprintf(" (the first of %d failures, of %d subscriptions)", failed, len(req.SubscriptionIDs))
		}
	}
	ev := s.sessionAuditEvent(id.AuditSessionEventType, auditSourceTransfer, msg, st, sess, req.RequestHeader)
	if sess != nil {
		ev.SourceNode = sess.ID
	}
	return ev
}

// createSessionDone audits a CreateSession and tells the session observer
// about a refused one. One on a channel with the security policy None is
// made before the client authenticated: it is audited one by one if it took
// a place of WithUnauthenticatedAuditRate (unauth), and is in a summary
// otherwise.
func (s *Server) createSessionDone(sc *uasc.SecureChannel, req *ua.CreateSessionRequest, resp ua.Response, st ua.StatusCode, check certCheck, unauth unauthDecision, source string) {
	if check.err != nil {
		st = check.status() // the client is told less
	}
	bad := isBad(st)
	class := classAudit
	if isNoneChannel(sc) {
		class = classUnauth
		if bad {
			s.refusedOnNoneChannel(sc)
		}
		if unauth == unauthUndecided && bad && !s.unauthAudit(unauthSession, source) {
			unauth = unauthSummarized
		}
		if unauth == unauthSummarized {
			return
		}
	}
	cr, _ := resp.(*ua.CreateSessionResponse)
	if s.secq != nil {
		var sess *session
		if !bad && cr != nil && cr.AuthenticationToken != nil {
			sess = s.sb.peek(cr.AuthenticationToken)
		}
		s.securitySession(sc, sess, req, st, nil)
	}
	if bad {
		s.observeRejected(Rejection{
			Service:           RejectedCreateSession,
			Status:            st,
			RemoteAddr:        remoteAddrOf(sc),
			SecurityPolicyURI: policyOf(sc),
			SecurityMode:      modeOf(sc),
			ClientCertificate: req.ClientCertificate,
			Session: &SessionInfo{
				Name:              req.SessionName,
				Client:            req.ClientDescription,
				EndpointURL:       req.EndpointURL,
				RemoteAddr:        remoteAddrOf(sc),
				SecurityPolicyURI: policyOf(sc),
				SecurityMode:      modeOf(sc),
			},
		})
	}
	// The warnings of the validation are logged, auditing on or off.
	certEvent := s.auditCheckAs(req.ClientCertificate, check, class)
	if !s.auditing.Load() {
		return
	}
	if bad && check.err == nil {
		certEvent = s.auditCertificateAs(req.ClientCertificate, st, st, clientApplicationURI(req), class)
	}
	msg := "CreateSession " + req.SessionName + failureDetail(st, check.err, certEvent)
	ev := s.securityAuditEvent(id.AuditCreateSessionEventType, auditSourceCreateSession, msg, st,
		"System/CreateSession", auditEntryOf(req.RequestHeader))
	f := ev.Fields
	var sessionID *ua.NodeID
	var revised float64
	if !bad && cr != nil {
		sessionID, revised = cr.SessionID, cr.RevisedSessionTimeout
	}
	f["SessionId"] = ua.MustVariant(sessionID)
	f["SecureChannelId"] = ua.MustVariant(s.channelIDOf(sc))
	f["ClientCertificate"] = ua.MustVariant(req.ClientCertificate)
	f["ClientCertificateThumbprint"] = ua.MustVariant(thumbprint(req.ClientCertificate))
	f["RevisedSessionTimeout"] = ua.MustVariant(revised)
	s.emitAuditAs(ev, class)
}

func (s *Server) activateSessionDone(sc *uasc.SecureChannel, req *ua.ActivateSessionRequest, st ua.StatusCode, report *certReport) {
	bad := isBad(st)
	tok := requestedIdentity(req)
	if !bad && tokenTypeOf(tok) == ua.UserTokenTypeCertificate && s.push.userChanges() != report.users {
		// The trust list changed after the certificate was validated.
		s.cb.spawn(func() { s.recheckSessions(false, true) })
	}
	var sess *session
	if hdr := req.RequestHeader; hdr != nil && hdr.AuthenticationToken != nil {
		sess = s.sb.peek(hdr.AuthenticationToken)
	}
	if s.secq != nil {
		s.securitySession(sc, sess, req, st, tok)
	}
	// A refused ActivateSession of a session that was never activated, on a
	// channel with the security policy None, is made before the client
	// authenticated: it takes a place of WithUnauthenticatedAuditRate, and
	// is in a summary without one.
	class := classAudit
	if bad && isNoneChannel(sc) && (sess == nil || !sess.activated.Load()) {
		class = classUnauth
		s.refusedOnNoneChannel(sc)
		if !s.unauthAudit(unauthSession, report.source(sc)) {
			return
		}
	}
	if bad {
		info := SessionInfo{}
		if sess != nil {
			info = sess.obs.snapshot()
		}
		info.RemoteAddr, info.SecurityPolicyURI, info.SecurityMode = remoteAddrOf(sc), policyOf(sc), modeOf(sc)
		info.User, _ = userOf(tok)
		info.IdentityType = tokenTypeOf(tok)
		info.Reactivated = sess != nil && sess.activated.Load()
		s.observeRejected(Rejection{
			Service:           RejectedActivateSession,
			Status:            st,
			RemoteAddr:        info.RemoteAddr,
			SecurityPolicyURI: info.SecurityPolicyURI,
			SecurityMode:      info.SecurityMode,
			ClientCertificate: certificateOf(sc, sess),
			Session:           &info,
		})
	}
	if !s.auditing.Load() {
		return
	}
	// The error of a user certificate is Bad_IdentityTokenRejected for the
	// client (Part 4 §5.7.3.3); the audit event has the one of the
	// certificate, if its validator gives one.
	var certEvent []byte
	var certErr error
	if x, ok := tok.(*ua.X509IdentityToken); ok && bad {
		certErr = report.check.err
		if err := certErr; err != nil {
			certEvent = s.auditCertificateAs(x.CertificateData, err, statusCodeOf(err), "", class)
		} else {
			certEvent = s.auditCertificateAs(x.CertificateData, st, st, "", class)
		}
	}
	var sessionID *ua.NodeID
	if sess != nil {
		sessionID = sess.ID
	}
	msg := "ActivateSession" + failureDetail(st, certErr, certEvent)
	user := auditUserID(tok)
	if !bad && sess != nil {
		user = sess.clientUserID()
	}
	ev := s.securityAuditEvent(id.AuditActivateSessionEventType, auditSourceActivate, msg, st,
		user, auditEntryOf(req.RequestHeader))
	f := ev.Fields
	f["SessionId"] = ua.MustVariant(sessionID)
	certs := make([]*ua.ExtensionObject, 0, len(req.ClientSoftwareCertificates))
	for _, c := range req.ClientSoftwareCertificates {
		certs = append(certs, ua.NewExtensionObject(c))
	}
	f["ClientSoftwareCertificates"] = ua.MustVariant(certs)
	f["UserIdentityToken"] = ua.MustVariant(ua.NewExtensionObject(withoutSecrets(tok)))
	f["SecureChannelId"] = ua.MustVariant(s.channelIDOf(sc))
	if !bad && sess != nil {
		f["CurrentRoleIds"] = ua.MustVariant(sess.handle().Roles())
	}
	s.emitAuditAs(ev, class)
}

// auditSessionEnd audits the end of a session the server created.
func (s *Server) auditSessionEnd(sess *session, reason SessionCloseReason) {
	if !s.auditing.Load() || sess.obs.snapshot().ID == nil {
		return
	}
	source := auditSourceTerminated
	switch reason {
	case SessionClosedByClient:
		source = auditSourceCloseSession
	case SessionTimedOut:
		source = auditSourceTimeout
	case SessionClosedByServer:
		source = auditSourceTerminated
	}
	ev := s.securityAuditEvent(id.AuditSessionEventType, source, "session "+reason.String(), ua.StatusOK,
		sess.clientUserID(), "")
	ev.Fields["SessionId"] = ua.MustVariant(sess.ID)
	s.emitAudit(ev)
}

// failureDetail describes why a service failed, for the message of its audit
// event: "The Service audit event in its message text shall include the audit
// EventId of the AuditCertificateEventType" (Part 4 §6.1.3).
func failureDetail(st ua.StatusCode, err error, certEvent []byte) string {
	if !isBad(st) {
		return ""
	}
	msg := ": " + st.Error()
	if err != nil && err.Error() != st.Error() {
		msg += ": " + err.Error()
	}
	if certEvent != nil {
		msg += " (certificate event " + hex.EncodeToString(certEvent) + ")"
	}
	return msg
}

// auditCheck reports the AuditCertificateEventType subtypes of the result of
// the validation of a certificate: of the error it is refused for, or of those
// that were suppressed. It returns the EventId of the last, nil without one.
func (s *Server) auditCheck(cert []byte, check certCheck) (eventID []byte) {
	return s.auditCheckAs(cert, check, classAudit)
}

// auditCheckAs is auditCheck with audit events of class c.
func (s *Server) auditCheckAs(cert []byte, check certCheck, c eventClass) (eventID []byte) {
	return s.auditCheckedAs(cert, check, "suppressed an error of a peer certificate (OPC 10000-4 §6.1.3), see WithTrustListValidation and WithStrictClientCertificateUsage", c)
}

// auditChecked is auditCheck, which logs each suppressed error at Warn with
// the message msg, auditing on or off, and reports it as a
// SecurityCertificateWarning; so is a client certificate accepted with the cA
// flag TRUE: "If an application accepts an ApplicationInstance Certificate with
// cA flag set to TRUE, it shall write a warning to the log" (OPC 10000-6
// §6.2.2 Table 50).
func (s *Server) auditChecked(cert []byte, check certCheck, msg string) (eventID []byte) {
	return s.auditCheckedAs(cert, check, msg, classAudit)
}

// auditCheckedAs is auditChecked with audit events of class c.
func (s *Server) auditCheckedAs(cert []byte, check certCheck, msg string, c eventClass) (eventID []byte) {
	for _, err := range check.suppressed {
		s.cfg.logger.Warn(msg, "error", err)
		s.certificateWarning(cert, statusCodeOf(err), err.Error())
		if ev := s.certificateEvent(cert, "certificate accepted, the error is suppressed: "+err.Error(), statusCodeOf(err), ""); ev != nil {
			// The certificate is accepted: the action "could be performed"
			// (Part 5 §6.4.3).
			ev.Fields["Status"] = ua.MustVariant(true)
			s.emitAuditAs(ev, c)
			eventID = ev.EventID
		}
	}
	if check.caFlag {
		const warning = "accepting a client application instance certificate with the cA flag TRUE for backward interoperability (OPC 10000-6 Table 50), see WithClientCertificateCAFlag"
		s.cfg.logger.Warn(warning, "certificate_thumbprint", thumbprint(cert))
		s.certificateWarning(cert, ua.StatusOK, warning)
	}
	if check.err != nil {
		eventID = s.auditCertificateAs(cert, check.err, check.status(), "", c)
	}
	return eventID
}

// certificateWarning reports a SecurityCertificateWarning about the
// certificate cert, which was accepted.
func (s *Server) certificateWarning(cert []byte, st ua.StatusCode, reason string) {
	if s.secq == nil {
		return
	}
	s.security(SecurityEvent{Kind: SecurityCertificateWarning, Status: st, Reason: reason,
		Detail: map[string]string{"certificate_thumbprint": thumbprint(cert)}})
}

// auditCertificate reports the AuditCertificateEventType subtype of a
// certificate a request was refused for with st (Part 5 §6.4.12 to
// §6.4.18), described by err, and returns its EventId; nil if st is no
// certificate error or there is no certificate.
func (s *Server) auditCertificate(cert []byte, err error, st ua.StatusCode, invalidURI string) []byte {
	return s.auditCertificateAs(cert, err, st, invalidURI, classAudit)
}

// auditCertificateAs is auditCertificate with an audit event of class c.
func (s *Server) auditCertificateAs(cert []byte, err error, st ua.StatusCode, invalidURI string, c eventClass) []byte {
	ev := s.certificateEvent(cert, "certificate rejected: "+err.Error(), st, invalidURI)
	if ev == nil {
		return nil
	}
	s.emitAuditAs(ev, c)
	return ev.EventID
}

// certificateEvent builds the AuditCertificateEventType subtype of a
// certificate error, nil if auditing is off, st is no certificate error or
// there is no certificate.
func (s *Server) certificateEvent(cert []byte, msg string, st ua.StatusCode, invalidURI string) *BaseEvent {
	typ, ok := certificateAuditType(st)
	if !ok || len(cert) == 0 || !s.auditing.Load() {
		return nil
	}
	ev := s.securityAuditEvent(typ, auditSourceCertificate, msg, st, "", "")
	ev.Fields["Certificate"] = ua.MustVariant(cert)
	if typ == id.AuditCertificateDataMismatchEventType {
		ev.Fields["InvalidUri"] = ua.MustVariant(invalidURI)
		ev.Fields["InvalidHostname"] = ua.MustVariant("")
	}
	return ev
}

// certificateAuditType returns the AuditCertificateEventType subtype of a
// certificate status, that of its step in Part 4 §6.1.3 Table 100.
func certificateAuditType(st ua.StatusCode) (uint32, bool) {
	switch st {
	case ua.StatusBadCertificateTimeInvalid, ua.StatusBadCertificateIssuerTimeInvalid:
		return id.AuditCertificateExpiredEventType, true
	case ua.StatusBadCertificateUntrusted:
		return id.AuditCertificateUntrustedEventType, true
	case ua.StatusBadCertificateRevoked, ua.StatusBadCertificateIssuerRevoked,
		ua.StatusBadCertificateRevocationUnknown, ua.StatusBadCertificateIssuerRevocationUnknown:
		return id.AuditCertificateRevokedEventType, true
	case ua.StatusBadCertificateUseNotAllowed, ua.StatusBadCertificateIssuerUseNotAllowed:
		return id.AuditCertificateMismatchEventType, true
	case ua.StatusBadCertificateURIInvalid, ua.StatusBadCertificateHostNameInvalid:
		return id.AuditCertificateDataMismatchEventType, true
	case ua.StatusBadCertificateInvalid, ua.StatusBadCertificateChainIncomplete,
		ua.StatusBadCertificatePolicyCheckFailed:
		return id.AuditCertificateInvalidEventType, true
	default:
		return 0, false
	}
}

// securityAuditEvent builds an AuditSecurityEventType event (Part 5 §6.4.4)
// of type typ for the Server object.
func (s *Server) securityAuditEvent(typ uint32, source, msg string, st ua.StatusCode, userID, auditEntry string) *BaseEvent {
	now := s.now()
	return &BaseEvent{
		EventID:    newEventID(),
		EventType:  ua.NewNumericNodeID(0, typ),
		SourceNode: ua.NewNumericNodeID(0, id.Server),
		SourceName: source,
		Time:       now,
		Message:    ua.NewLocalizedTextWithLocale(msg, "en"),
		Severity:   100,
		Fields: map[string]*ua.Variant{
			// AuditEventType (Part 5 §6.4.3)
			"ActionTimeStamp":    ua.MustVariant(now),
			"Status":             ua.MustVariant(!isBad(st)),
			"ServerId":           ua.MustVariant(s.cfg.applicationURI),
			"ClientAuditEntryId": ua.MustVariant(auditEntry),
			"ClientUserId":       ua.MustVariant(userID),
			// AuditSecurityEventType (Part 5 §6.4.4)
			"StatusCodeId": ua.MustVariant(st),
		},
		audit:  true,
		native: true,
	}
}

// emitAudit reports an audit event of the server to its Server object.
func (s *Server) emitAudit(ev *BaseEvent) {
	s.emitAuditAs(ev, classAudit)
}

// emitAuditAs is emitAudit for an event of class c.
func (s *Server) emitAuditAs(ev *BaseEvent, c eventClass) {
	ev.class = c
	s.emitEvent(ua.NewNumericNodeID(0, id.Server), boundedAudit(ev), true)
}

// maxObserverCallsWaiting is how many calls of the SessionObserver of each
// kind wait at most: the calls of OnRejected, and those of the other methods.
// It is a limit of this library.
const maxObserverCallsWaiting = 64

// The kinds of calls of the SessionObserver, which wait in shares of their
// own: refusals, which a client can cause without being authenticated, do not
// take the place of the reports of connections and sessions.
const (
	observeRejection = iota
	observeSession
)

// observeRejected tells the session observer about a refused request, later
// and on a goroutine of its own (observerCalls): a refusal is made on the
// goroutine of a connection or on the request dispatcher, which do not wait
// for application code. A call that does not fit is counted
// (LimitRejectionNotReported).
func (s *Server) observeRejected(r Rejection) {
	o := s.cfg.sessionObserver
	if o == nil {
		return
	}
	if !s.observerQ.add(observeRejection, func() {
		returned := false
		defer s.observed("OnRejected", &returned)
		o.OnRejected(r)
		returned = true
	}) {
		s.limitHit(limRejectionNotReported, "", 1)
	}
}

// closeObserverCalls waits for the calls of the SessionObserver that wait, at
// most eventHistoryCallBound.
func (s *Server) closeObserverCalls() {
	ctx, cancel := context.WithTimeout(context.Background(), eventHistoryCallBound)
	defer cancel()
	s.observerQ.wait(ctx)
}

// endObserverCalls is closeObserverCalls when the server closes: the events
// after it, such as the end of a connection that the server still serves,
// are not reported, so that the observer is not called after Close returned.
func (s *Server) endObserverCalls() {
	s.observerQ.mu.Lock()
	s.observerQ.closed = true
	s.observerQ.mu.Unlock()
	s.closeObserverCalls()
}

// observerCalls makes the calls of the SessionObserver that wait, in the
// order of the events, on one goroutine at a time: none of them is made on
// the goroutine where the event happens.
type observerCalls struct {
	mu      sync.Mutex
	q       []observerCall
	waiting [2]int // by kind
	running bool
	idle    chan struct{} // closed when the goroutine ended with none waiting
	closed  bool          // the server closed: no call is queued
}

type observerCall struct {
	kind int
	call func()
}

// add queues call, of the kind given, and reports false when
// maxObserverCallsWaiting of that kind wait already. After the server closed,
// it drops call.
func (q *observerCalls) add(kind int, call func()) bool {
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		return true
	}
	if q.waiting[kind] >= maxObserverCallsWaiting {
		q.mu.Unlock()
		return false
	}
	q.waiting[kind]++
	q.q = append(q.q, observerCall{kind, call})
	start := !q.running
	if start {
		q.running = true
		q.idle = make(chan struct{})
	}
	q.mu.Unlock()
	if start {
		go q.run()
	}
	return true
}

// run makes the calls that wait.
func (q *observerCalls) run() {
	returned := false
	defer func() {
		if !returned {
			go q.run() // the call ended the goroutine
		}
	}()
	for {
		q.mu.Lock()
		if len(q.q) == 0 {
			q.running = false
			close(q.idle)
			q.mu.Unlock()
			returned = true
			return
		}
		c := q.q[0]
		q.q[0] = observerCall{}
		q.q = q.q[1:]
		q.waiting[c.kind]--
		q.mu.Unlock()
		c.call()
	}
}

// wait waits until no call waits, or ctx is done.
func (q *observerCalls) wait(ctx context.Context) {
	q.mu.Lock()
	if !q.running {
		q.mu.Unlock()
		return
	}
	idle := q.idle
	q.mu.Unlock()
	select {
	case <-idle:
	case <-ctx.Done():
	}
}

// requestedIdentity returns the identity token of an ActivateSession
// request; a null or empty one is anonymous (Part 4 §5.7.3).
func requestedIdentity(req *ua.ActivateSessionRequest) ua.IdentityToken {
	if req.UserIdentityToken != nil {
		if tok, ok := req.UserIdentityToken.Value.(ua.IdentityToken); ok {
			return tok
		}
	}
	return &ua.AnonymousIdentityToken{}
}

// withoutSecrets returns tok without its password or issued token data, the
// secrets a token carries.
func withoutSecrets(tok ua.IdentityToken) ua.IdentityToken {
	switch t := tok.(type) {
	case *ua.UserNameIdentityToken:
		c := *t
		c.Password, c.EncryptionAlgorithm = nil, ""
		return &c
	case *ua.IssuedIdentityToken:
		c := *t
		c.TokenData, c.EncryptionAlgorithm = nil, ""
		return &c
	}
	return tok
}

// auditUserID is the ClientUserId of an audit event of a user (Part 5
// §6.4.3): "If an AnonymousIdentityToken is being used, the ClientUserId
// shall be null". The owner of an issued token is known of an accepted one
// only (session.clientUserID).
func auditUserID(tok ua.IdentityToken) string {
	switch t := tok.(type) {
	case *ua.UserNameIdentityToken:
		return t.UserName
	case *ua.X509IdentityToken:
		if cert, err := uapolicy.LeafCertificate(t.CertificateData); err == nil {
			return cert.Subject.String()
		}
		return "X509"
	case *ua.IssuedIdentityToken:
		return "IssuedToken"
	}
	return ""
}

func auditEntryOf(hdr *ua.RequestHeader) string {
	if hdr == nil {
		return ""
	}
	return hdr.AuditEntryID
}

// thumbprint is the hex SHA-1 thumbprint of the leaf of a certificate
// (chain); empty without one.
func thumbprint(cert []byte) string {
	if len(cert) == 0 {
		return ""
	}
	if leaf, err := uapolicy.LeafCertificate(cert); err == nil {
		cert = leaf.Raw
	}
	sum := sha1.Sum(cert) //nolint:gosec // see the import
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

// channelIDOf returns the SecureChannelId of sc for an audit event; empty
// for a virtual channel of opc.https or opcua+uajson.
func (s *Server) channelIDOf(sc *uasc.SecureChannel) string {
	if s.cb == nil || sc == nil {
		return ""
	}
	return channelIDString(s.cb.channelID(sc))
}

func channelIDString(chID uint32) string {
	if chID == 0 {
		return ""
	}
	return strconv.FormatUint(uint64(chID), 10)
}

func remoteAddrOf(sc *uasc.SecureChannel) net.Addr {
	if sc == nil {
		return nil
	}
	return sc.RemoteAddr()
}

func policyOf(sc *uasc.SecureChannel) string {
	if sc == nil {
		return ua.SecurityPolicyURINone
	}
	return sc.SecurityPolicyURI()
}

func modeOf(sc *uasc.SecureChannel) ua.MessageSecurityMode {
	if sc == nil {
		return ua.MessageSecurityModeNone
	}
	return sc.SecurityMode()
}

// certificateOf returns the application certificate of a session, else of
// its channel.
func certificateOf(sc *uasc.SecureChannel, sess *session) []byte {
	if sess != nil && len(sess.remoteCertificate) > 0 {
		return sess.remoteCertificate
	}
	if sc == nil {
		return nil
	}
	return sc.RemoteCertificate()
}
