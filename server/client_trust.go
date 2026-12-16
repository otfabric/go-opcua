// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/otfabric/go-opcua/internal/callback"
	"github.com/otfabric/go-opcua/internal/trustlist"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// The validation of the certificates of peers against trust lists (Part 4
// §6.1.3). It is that of the client, package internal/trustlist: there is no
// second policy here, only what the server does with the result.

// certCheck is the result of the validation of a peer certificate.
type certCheck struct {
	// err is why the certificate is refused, nil for one that is accepted.
	err error
	// suppressed are the errors that the validation options suppressed for
	// a certificate that is accepted.
	suppressed []error
	// caFlag tells that the application instance certificate of a client
	// that is accepted has the cA flag TRUE.
	caFlag bool
}

// status is the detailed StatusCode of the check, what the audit event has.
// A validator of the application that gives no StatusCode does not trust the
// certificate.
func (c certCheck) status() ua.StatusCode {
	if c.err == nil {
		return ua.StatusOK
	}
	return statusCodeOf(c.err)
}

func statusCodeOf(err error) ua.StatusCode {
	sc := ua.StatusBadCertificateUntrusted
	_ = errors.As(err, &sc)
	return sc
}

// checkTrustList validates der, a certificate that may be followed by its
// issuers (Part 6 §6.7.2), against a trust list.
func checkTrustList(list *trustlist.List, o trustlist.Options, der []byte, now time.Time) certCheck {
	certs, err := trustlist.ParsePeer(der)
	if err != nil {
		return certCheck{err: err}
	}
	var c certCheck
	o.Now = now
	o.OnSuppressed = func(err error) { c.suppressed = append(c.suppressed, err) }
	if _, err := list.VerifyPeer(certs, o); err != nil {
		return certCheck{err: err}
	}
	c.caFlag = o.Peer && trustlist.HasCAFlag(certs[0])
	return c
}

// clientTrust is the trust list of a server without push management.
type clientTrust struct {
	list atomic.Pointer[trustlist.List]
}

// setClientTrust makes tl the trust list client certificates are validated
// against.
func (s *serverConfig) setClientTrust(tl *ua.TrustListDataType) ua.StatusCode {
	l, sc := trustlist.New(tl)
	if sc != ua.StatusOK {
		return sc
	}
	ct := &clientTrust{}
	ct.list.Store(l)
	s.clientTrust = ct
	s.clientCheck = func(der []byte) certCheck {
		if len(der) == 0 {
			return certCheck{} // no certificate presented; non-certificate channel
		}
		return checkTrustList(ct.list.Load(), s.clientOptions(), der, time.Now())
	}
	s.clientCertificateValidator = func(der []byte) error {
		if c := s.clientCheck(der); c.err != nil {
			return c.status()
		}
		return nil
	}
	return ua.StatusOK
}

// decideClientCertificate asks the ClientCertificateValidator of the
// application (WithClientCertificateValidator) about der through the
// decision executor of the server, with the authorization budget: off the
// goroutine that reads the channel, which waits for it at most the
// execution limit. A validator that panics, ends its goroutine, does not
// return in time or finds no free reservation refuses the certificate
// (§8: fail closed); its late answer is discarded.
func (s *Server) decideClientCertificate(der []byte) certCheck {
	v := s.cfg.clientCertificateValidator
	o := s.callbacks().Do(context.Background(), callback.Authorization, "ClientCertificateValidator", "", func(context.Context) error {
		return v(der)
	})
	switch o.Kind {
	case callback.Done:
		return certCheck{err: o.Err}
	case callback.Panicked, callback.Exited:
		return certCheck{err: ua.StatusBadInternalError}
	default:
		s.cfg.logger.Warn("the ClientCertificateValidator did not decide in time; the certificate is refused", "outcome", o.Kind.String())
		return certCheck{err: ua.StatusBadSecurityChecksFailed}
	}
}

// checkClientCertificate validates the application certificate of a client:
// with the trust list of the server, or a ClientCertificateValidator of the
// application through the authorization executor (decideClientCertificate).
func (s *Server) checkClientCertificate(der []byte) certCheck {
	if s.cfg.clientCheck == nil && s.cfg.clientCertificateValidator != nil {
		return s.decideClientCertificate(der)
	}
	return s.cfg.checkClientCertificate(der)
}

// checkClientCertificate validates the application certificate of a client
// on the calling goroutine.
func (s *serverConfig) checkClientCertificate(der []byte) certCheck {
	if s.clientCheck != nil {
		return s.clientCheck(der)
	}
	return certCheck{err: s.clientCertificateValidator(der)}
}

// WithClientTrustList makes the server validate the application certificates
// of connecting clients against tl (OPC 10000-12 §7.8.2.8): the trusted
// certificates, the issuer certificates that complete chains, and the
// revocation lists of both. All four lists apply, whatever tl.SpecifiedLists
// says. It is the server's equivalent of opcua.TrustList, with the same
// validation (OPC 10000-4 §6.1.3 Table 100):
//
//   - The chain of a certificate ends at a self-signed certificate, which the
//     client presents or a list holds; one certificate of the chain is
//     trusted.
//   - Neither the certificate nor an issuer is revoked.
//   - Each CA of the chain has a current revocation list, unless
//     [WithTrustListValidation] excuses it. A list whose nextUpdate has
//     passed, whose thisUpdate is to come, or with a critical extension, is
//     not current; the certificates on it stay revoked.
//
// A trusted self-signed certificate needs no revocation list. The client is
// told Bad_SecurityChecksFailed for most errors, as the table demands; the
// audit events ([WithAuditing]), the [SessionObserver] and the log have the
// detail. Nothing is looked up online (OCSP).
//
// [Server.SetClientTrustList] replaces the list while the server runs: one
// whose revocation lists expire refuses the clients of their CAs, so the
// server has to be given new ones before. The option replaces
// [WithClientCertificateTrustList] and [WithClientCertificateValidator] (the
// one given last applies) and cannot be combined with [WithPushManagement],
// which has its own trust list.
func WithClientTrustList(tl *ua.TrustListDataType) Option {
	return func(s *serverConfig) error {
		if tl == nil {
			return errors.New("server: WithClientTrustList: no trust list")
		}
		if sc := s.setClientTrust(tl); sc != ua.StatusOK {
			return fmt.Errorf("server: WithClientTrustList: %w", sc)
		}
		return nil
	}
}

// WithTrustListValidation suppresses errors of the validation of the
// application certificates of clients against the trust list of the server:
// that of [WithClientTrustList], of [WithClientCertificateTrustList], or of
// the DefaultApplicationGroup of [WithPushManagement] (OPC 10000-12
// §7.8.2.10). SuppressRevocationStatusUnknown accepts a certificate, and
// SuppressIssuerRevocationStatusUnknown an issuer certificate, without a
// current revocation list of its issuer. A revoked certificate is refused in
// any case: "If a revocation list is found, this error may not be suppressed"
// (OPC 10000-4 §6.1.3). Each error that is suppressed is reported as an
// AuditCertificateRevokedEventType ([WithAuditing]) and logged at Warn.
//
// CheckRevocationStatusOffline, the default of the DataType, is always on.
// The other bits are not supported and refused. Without this option nothing
// is suppressed.
func WithTrustListValidation(o ua.TrustListValidationOptions) Option {
	return func(s *serverConfig) error {
		v, err := trustlist.ParseValidation(o)
		if err != nil {
			return fmt.Errorf("server: WithTrustListValidation: %w", err)
		}
		s.trustListOptions = v
		return nil
	}
}

// SetClientTrustList replaces the trust list of [WithClientTrustList] or
// [WithClientCertificateTrustList], for example with the one read from the
// GDS again, before its revocation lists expire. The whole list is replaced
// at once: every validation uses either the old or the new one, and those
// from now on the new one, of a new SecureChannel, of the renewal of a
// SecurityToken (OPC 10000-4 §6.1.7) and of a new Session.
//
// The open SecureChannels whose client certificate it does not accept are
// closed once the requests they have sent are answered, and the Sessions of
// opc.https and opcua+uajson, which have no SecureChannel of their own, too.
//
// With push management it replaces the list of the DefaultApplicationGroup,
// see [Server.SetGroupTrustList].
//
// The current list stays when tl is nil or does not parse, or the server has
// none to replace.
func (s *Server) SetClientTrustList(tl *ua.TrustListDataType) error {
	if s.push != nil {
		return s.SetGroupTrustList(context.Background(), s.push.groups[groupApplication].nodeID(), tl)
	}
	ct := s.cfg.clientTrust
	if ct == nil {
		return errors.New("server: SetClientTrustList: the server has no trust list")
	}
	if tl == nil {
		return errors.New("server: SetClientTrustList: no trust list")
	}
	l, sc := trustlist.New(tl)
	if sc != ua.StatusOK {
		return fmt.Errorf("server: SetClientTrustList: %w", sc)
	}
	ct.list.Store(l)
	s.recheckChannels()
	s.cb.spawn(func() { s.recheckSessions(true, false) })
	return nil
}

// recheckChannels closes the open channels whose client certificate the trust
// list no longer accepts.
func (s *Server) recheckChannels() {
	s.cb.recheckChannels(s.cfg.checkClientCertificate, s.auditCheck)
}

// recheckSessions closes the sessions whose certificates a changed trust list
// no longer accepts: "When the TrustList changes the Server shall re-evaluate
// the Certificate associated with any open Sessions and SecureChannels" (Part
// 12 §7.8.2.5). app are the application certificates of the sessions without
// a SecureChannel of their own (opc.https, opcua+uajson); those of the others
// are re-evaluated with their channel. user are the certificates of X.509
// user identity tokens: "If a TrustList change only affects UserIdentity
// associated with a Session then Servers shall re-evaluate the UserIdentity
// and if it is no longer valid the Session and associated Subscriptions are
// closed" (§7.10.9).
//
// It waits for the request that is being handled, the ApplyChanges that
// changed the list.
func (s *Server) recheckSessions(app, user bool) {
	type item struct {
		sess  *session
		user  ua.IdentityToken // nil for an application certificate
		cert  []byte
		check func([]byte) certCheck
	}
	var items []item
	s.serviceMu.Lock()
	for _, sess := range s.sb.all() {
		if app && len(sess.remoteCertificate) > 0 && s.isVirtualChannel(sess.channel.Load()) {
			items = append(items, item{sess, nil, sess.remoteCertificate, s.cfg.checkClientCertificate})
		}
		if tok, _ := sess.identity(); user && tokenTypeOf(tok) == ua.UserTokenTypeCertificate {
			if x, ok := tok.(*ua.X509IdentityToken); ok {
				items = append(items, item{sess, x, x.CertificateData, s.push.recheckUser})
			}
		}
	}
	s.serviceMu.Unlock()
	for _, x := range items {
		c := x.check(x.cert)
		s.auditCheck(x.cert, c)
		if c.err == nil || !x.sess.hasIdentity(x.user) {
			continue
		}
		s.cfg.logger.Warn("the trust list no longer accepts a certificate of the session, closing it", "session_id", x.sess.ID, "error", c.err)
		_ = s.CloseSession(x.sess.ID) // it may have ended
	}
}

// certRecheckInterval is how often the application certificate of a session
// without a SecureChannel of its own is validated again: "If the SecureChannel
// does not use ApplicationInstanceCertificates, the OPC UA Application should
// execute ApplicationInstanceCertificate checks for the Session at a rate used
// for SecureChannel renewals" (Part 4 §6.1.7). It is the longest lifetime the
// server gives a SecurityToken. The time runs from CreateSession, whatever TLS
// connections the client uses meanwhile and however long it keeps them.
var certRecheckInterval = time.Duration(defaultChannelConfig().Lifetime) * time.Millisecond

// recheckIn sets when the application certificate is validated again.
func (s *session) recheckIn(d time.Duration, now time.Time) {
	s.recheckAt.Store(int64(now.Add(d).Sub(monoEpoch)))
}

// recheckApplications validates the application certificates of the sessions
// whose time has come. The validator of the application may take its time, so
// it does not hold up the caller.
func (s *Server) recheckApplications(now time.Time) {
	for _, sess := range s.sb.all() {
		if at := sess.recheckAt.Load(); at != 0 && at <= int64(now.Sub(monoEpoch)) {
			sess.recheckIn(certRecheckInterval, now)
			s.cb.spawn(func() { _ = s.recheckApplication(sess) })
		}
	}
}

// recheckApplication validates the application certificate of a session again,
// returns the result and closes the session if it is refused: "applications
// shall never communicate with another application that they do not trust"
// (Part 4 §6.1.3).
//
// A validator that panics or ends the goroutine (runtime.Goexit) refuses the
// certificate (Bad_InternalError).
func (s *Server) recheckApplication(sess *session) (status ua.StatusCode) {
	returned := false
	defer func() {
		if r := recover(); r != nil {
			logPanic(s.cfg.logger, "validating a client certificate", r, "session_id", sess.ID)
			status = ua.StatusBadInternalError
		} else if !returned {
			s.cfg.logger.Error("the validator of client certificates ended its goroutine (runtime.Goexit)", "session_id", sess.ID)
			status = ua.StatusBadInternalError
		}
		if status != ua.StatusOK {
			s.cfg.logger.Warn("the application certificate of the session is no longer accepted, closing it", "session_id", sess.ID, "status", status)
			_ = s.CloseSession(sess.ID) // it may have ended
		}
	}()
	c := s.checkClientCertificate(sess.remoteCertificate)
	returned = true
	s.auditCheck(sess.remoteCertificate, c)
	return c.status()
}

// certReport is what the audit of a request of the Session service set needs
// to know about the validation of a certificate.
type certReport struct {
	check certCheck
	// users is the number of changes of the trust list of user certificates
	// before the request.
	users uint64
	// unauth is what WithUnauthenticatedAuditRate decided for a CreateSession
	// on a channel with the security policy None, before its handler went on.
	unauth unauthDecision
	// remote is the address of the request on a virtual channel, "" on a
	// channel of its own: its source (certReport.source).
	remote string
}

// source returns the source of the client of the request on sc.
func (r *certReport) source(sc *uasc.SecureChannel) string {
	if r != nil && r.remote != "" {
		return sourceOfString(r.remote)
	}
	return auditSource(remoteAddrOf(sc))
}

// unauthDecision is whether a request before authentication is audited one by
// one (unauthAudit).
type unauthDecision uint8

const (
	unauthUndecided  unauthDecision = iota // not decided yet
	unauthOneByOne                         // audited one by one
	unauthSummarized                       // in a summary
)

// reportUnauth records the decision d for the audit of the request ctx
// belongs to.
func reportUnauth(ctx context.Context, d unauthDecision) {
	if rep, ok := ctx.Value(certReportKey{}).(*certReport); ok {
		rep.unauth = d
	}
}

type certReportKey struct{}

// withCertReport returns the context of the handler of a request of the
// Session service set with a report of its own.
func (s *Server) withCertReport(ctx context.Context, req ua.Request) (context.Context, *certReport) {
	switch req.(type) {
	case *ua.CreateSessionRequest, *ua.ActivateSessionRequest:
		rep := &certReport{users: s.push.userChanges()}
		rep.remote, _ = ctx.Value(requestRemoteKey{}).(string)
		return context.WithValue(ctx, certReportKey{}, rep), rep
	default:
		return ctx, nil
	}
}

// reportCheck records the validation of a certificate for the audit of the
// request ctx belongs to.
func reportCheck(ctx context.Context, c certCheck) {
	if rep, ok := ctx.Value(certReportKey{}).(*certReport); ok {
		rep.check = c
	}
}
