// SPDX-License-Identifier: MIT

package server

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/subtle"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/otfabric/go-opcua/internal/trustlist"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
	"github.com/otfabric/go-opcua/uasc"
)

const (
	sessionTimeoutMin     = 100 * time.Millisecond // Part 4 practical floor
	sessionTimeoutMax     = 30 * time.Minute
	sessionTimeoutDefault = 60 * time.Second

	sessionNonceLength = 32
)

// SessionService implements the Session Service Set.
//
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.7
type SessionService struct {
	srv *Server
}

// CreateSession implements the OPC UA CreateSession service.
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.7.2
func (s *SessionService) CreateSession(ctx context.Context, sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
	s.srv.cfg.logger.Info("handling CreateSession request")

	req, err := safeReq[*ua.CreateSessionRequest](r)
	if err != nil {
		return nil, err
	}

	// A CreateSession on a channel with the security policy None is made by
	// a client that has not authenticated: with auditing on it takes a place
	// of WithUnauthenticatedAuditRate before anything else, and without one
	// its audit is in a summary. The session it may create counts in the
	// share of its source (WithMaxSessionsPerSource); one that is refused
	// counts towards the refusals that close the channel.
	if isNoneChannel(sc) && s.srv.auditing.Load() {
		if s.srv.unauthAudit(unauthSession, requestSource(ctx, sc)) {
			reportUnauth(ctx, unauthOneByOne)
		} else {
			reportUnauth(ctx, unauthSummarized)
		}
	}

	// A session may only be created over a SecureChannel whose security
	// policy and mode match one of the endpoints this server exposes
	// (Part 4 §5.7.2). Without this check a client could simply pick a weaker
	// policy/mode than any the operator enabled.
	if st := s.checkChannelSecurity(sc); st != ua.StatusOK {
		s.srv.cfg.logger.Warn("CreateSession rejected: secure channel security not enabled on this server",
			"policy", sc.SecurityPolicyURI(), "mode", sc.SecurityMode())
		return nil, st
	}

	// "The Server shall check that the ApplicationUri specified in the
	// clientDescription matches the Client Certificate. If it does not
	// match, CreateSession shall return Bad_CertificateUriInvalid" (Part 4
	// §5.7.2.1). With policy None the certificate is ignored.
	if sc != nil && sc.SecurityPolicyURI() != ua.SecurityPolicyURINone {
		if uri := clientApplicationURI(req); !certificateHasURI(req.ClientCertificate, uri) {
			s.srv.cfg.logger.Warn("CreateSession rejected: the client certificate is not for the ApplicationUri of the client", "application_uri", uri)
			return nil, ua.StatusBadCertificateURIInvalid
		}
	}

	// "This number shall have a length between 32 and 128 bytes inclusive.
	// The Server shall check the length" (Part 4 §5.7.2.2, clientNonce), and
	// return Bad_NonceInvalid "if the length is less than 32 bytes or greater
	// than 128 bytes" (§5.7.2.3).
	if !clientNonceValid(sc, req.ClientNonce) {
		s.srv.cfg.logger.Warn("CreateSession rejected: a client nonce of the wrong length", "length", len(req.ClientNonce))
		return nil, ua.StatusBadNonceInvalid
	}

	// "If the SecurityMode is not None, the Server shall verify that this
	// ApplicationInstanceCertificate is the same as the one it used to create
	// the SecureChannel" (Part 4 §5.7.2.2). The channels of opc.https and
	// opcua+uajson are not created with one: "The Client and Server
	// SecureChannel Certificates may be different from the Client and Server
	// Certificate when using transports such as HTTPS" (§6.1.8), so a TLS
	// certificate is not compared.
	if !s.sentChannelCertificate(sc, req.ClientCertificate) {
		s.srv.cfg.logger.Warn("CreateSession rejected: the client certificate is not the one of the secure channel")
		return nil, ua.StatusBadSecurityChecksFailed
	}

	// "If the securityPolicyUri is None, the Server shall ignore the
	// ApplicationInstanceCertificate" (Part 4 §5.7.2.2): it is neither
	// checked against the trust list nor kept as the certificate of the
	// session. Some clients (node-opcua) send theirs anyway.
	clientCert := req.ClientCertificate
	if sc != nil && sc.SecurityPolicyURI() == ua.SecurityPolicyURINone {
		clientCert = nil
	}

	// Validate the client's application certificate against the server's
	// configured trust store (Part 4 §5.7.2.2, §6.1.3), before another
	// session may have to make room. A server without a validator of its own
	// has an empty trust list; only with
	// WithInsecureAcceptUntrustedClientCertificates is there none, and the
	// certificate is accepted without being trusted.
	// The validation of the certificate and the signature of the response
	// are asymmetric cryptography for a client that has not authenticated
	// yet: paced by WithHandshakeRate.
	if sc != nil && sc.SecurityPolicyURI() != ua.SecurityPolicyURINone {
		if st := s.srv.admitSessionCrypto(ctx, sc, req.RequestHeader, false); st != ua.StatusOK {
			return nil, st
		}
	}

	checked := s.srv.cfg.clientCertificateValidator != nil && len(clientCert) > 0
	if checked {
		var check certCheck
		outside(ctx, func(context.Context) { check = s.srv.cfg.checkClientCertificate(clientCert) })
		reportCheck(ctx, check)
		if check.err != nil {
			s.srv.cfg.logger.Warn("client certificate rejected", "error", check.err)
			return nil, trustlist.ServiceStatus(check.status())
		}
	}

	// New session. The server keeps a bounded number of sessions, and of
	// sessions that are not activated per channel; closed and timed-out ones
	// have left the broker and do not count (Part 4 §5.7.2:
	// Bad_TooManySessions). The oldest session that is not activated, and
	// else the session whose secure channel has been gone longest, makes
	// room (newSessionWithin).
	sess, _, err := s.srv.sb.newSessionOf(sessionAdmission{
		limit:                 s.srv.cfg.sessionLimit(),
		unactivatedPerChannel: s.srv.cfg.unactivatedSessionsPerChannelLimit(),
		channelOpen:           s.srv.cb.channelOpen,
		sc:                    sc,
		channelID:             requestChannelID(ctx),
		source:                requestSource(ctx, sc),
		share:                 s.srv.cfg.sessionSourceShare(),
	})
	if errors.Is(err, errSessionSourceFull) {
		s.srv.cfg.logger.Warn("CreateSession rejected: too many sessions from its source", "max_sessions_per_source", s.srv.cfg.sessionSourceShare())
		s.srv.limitHit(limSessionSourceRefused, "", 1)
		return nil, ua.StatusBadTooManySessions
	}
	if sess == nil {
		s.srv.cfg.logger.Warn("CreateSession rejected: too many sessions", "max_sessions", s.srv.cfg.sessionLimit())
		s.srv.limitHit(limSessionRejected, "", 1)
		return nil, ua.StatusBadTooManySessions
	}

	// Ensure session timeout is reasonable
	sessionTimeout := time.Duration(req.RequestedSessionTimeout) * time.Millisecond
	if sessionTimeout > sessionTimeoutMax || sessionTimeout < sessionTimeoutMin {
		sessionTimeout = sessionTimeoutDefault
	}
	sess.setTimeout(sessionTimeout)

	nonce := make([]byte, sessionNonceLength)
	_, _ = rand.Read(nonce) // never fails
	sess.serverNonce = nonce
	sess.clientNonce = req.ClientNonce

	sess.remoteCertificate = clientCert
	sess.applicationURI = clientApplicationURI(req)
	sess.maxResponse = req.MaxResponseMessageSize

	if checked {
		sess.clientTrusted = true
		if s.srv.isVirtualChannel(sc) {
			sess.recheckIn(certRecheckInterval, time.Now())
		}
	}

	if s.srv.isVirtualChannel(sc) {
		if cfg := s.srv.cfg.virtualConfig(sc.SecurityPolicyURI(), sc.SecurityMode()); cfg.LocalPrivateKey != nil {
			sess.signer = uasc.NewCryptoChannel(cfg)
		}
	}
	signer := s.signer(sc, sess)
	sig, alg, err := signer.NewCreateSessionSignature(req.ClientCertificate, req.ClientNonce, nonce)
	if err != nil {
		s.srv.cfg.logger.Warn("error creating session signature")
		_ = s.srv.sb.Close(sess.AuthTokenID)
		return nil, ua.StatusBadInternalError
	}

	// The endpoints of the URL the client used, as GetEndpoints returns
	// them for that URL (Part 4 §5.7.2, serverEndpoints).
	matchingEndpoints := endpointsForURL(s.srv.Endpoints(), req.EndpointURL)

	hdr := responseHeader(req.RequestHeader.RequestHandle, ua.StatusOK)
	if st := s.issueEphemeralKey(sc, sess, req.RequestHeader, hdr, true); st != ua.StatusOK {
		_ = s.srv.sb.Close(sess.AuthTokenID)
		return nil, st
	}

	sess.obs.describe(sess.ID, req)

	response := &ua.CreateSessionResponse{
		ResponseHeader:        hdr,
		SessionID:             sess.ID,
		AuthenticationToken:   sess.AuthTokenID,
		RevisedSessionTimeout: float64(sess.cfg.sessionTimeout / time.Millisecond),
		MaxRequestMessageSize: 0, // Not used
		ServerSignature: &ua.SignatureData{
			Signature: sig,
			Algorithm: alg,
		},
		ServerCertificate: s.serverCertificate(signer),
		ServerNonce:       nonce,
		ServerEndpoints:   matchingEndpoints,
	}

	return response, nil
}

// userTokenGiven reports whether an ActivateSession request carries a user
// identity token other than an anonymous one.
func userTokenGiven(req *ua.ActivateSessionRequest) bool {
	if req.UserIdentityToken == nil || req.UserIdentityToken.Value == nil {
		return false
	}
	_, anonymous := req.UserIdentityToken.Value.(*ua.AnonymousIdentityToken)
	return !anonymous
}

// clientApplicationURI is the ApplicationUri of the clientDescription.
func clientApplicationURI(req *ua.CreateSessionRequest) string {
	if req.ClientDescription == nil {
		return ""
	}
	return req.ClientDescription.ApplicationURI
}

// ActivateSession implements the OPC UA ActivateSession service.
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.7.3
//
// With an error it may return a ServiceFault, which is the response then.
func (s *SessionService) ActivateSession(ctx context.Context, sc *uasc.SecureChannel, r ua.Request, reqID uint32) (resp ua.Response, err error) {
	s.srv.cfg.logger.Debug("handling request", "type", fmt.Sprintf("%T", r))

	req, err := safeReq[*ua.ActivateSessionRequest](r)
	if err != nil {
		return nil, err
	}

	sess := s.srv.sb.alive(req.RequestHeader.AuthenticationToken)
	if sess == nil {
		return nil, ua.StatusBadSessionIDInvalid
	}

	// Which ephemeral key the response brings does not depend on whether the
	// session is activated (Part 6 §6.8.2): a client whose secret is refused
	// gets the key for the next one.
	keySpent := false
	defer func() {
		if err != nil && keySpent {
			resp = s.refusedActivation(sc, sess, req, err)
		}
	}()

	// The first ActivateSession has to use the channel of CreateSession; a
	// later one on another channel moves the session to it if that channel
	// is secured like the old one and opened with the same client
	// certificate (Part 4 §5.7.3.1). The user identity is compared once the
	// token has been validated.
	rebind := !sess.boundTo(sc)
	if !rebind {
		sess.touch()
	} else {
		if !sess.activated.Load() {
			s.srv.cfg.logger.Warn("ActivateSession rejected: first activation not on the channel of CreateSession")
			return nil, ua.StatusBadSecureChannelIDInvalid
		}
		if !sameChannelSecurity(sess.channel.Load(), sc) {
			s.srv.cfg.logger.Warn("ActivateSession rejected: new channel differs in security or client certificate")
			return nil, ua.StatusBadSecureChannelIDInvalid
		}
	}

	// The client signature, and the decryption or signature of a user
	// identity token, are paced by WithHandshakeRate, ahead of new
	// connections.
	if sc != nil && (sc.SecurityPolicyURI() != ua.SecurityPolicyURINone || userTokenGiven(req)) {
		if st := s.srv.admitSessionCrypto(ctx, sc, req.RequestHeader, true); st != ua.StatusOK {
			return nil, st
		}
	}

	var clientSignature []byte
	if req.ClientSignature != nil {
		clientSignature = req.ClientSignature.Signature
	}
	err = s.signer(sc, sess).VerifyActivateSessionSignature(sess.remoteCertificate, sess.serverNonce, sess.clientNonce, clientSignature)
	if err != nil {
		s.srv.cfg.logger.Warn("error verifying session signature", "error", err)
		return nil, ua.StatusBadSecurityChecksFailed
	}

	// A client that activates its session again has connected again, where
	// another transport opens a SecureChannel and validates the certificate.
	if sess.activated.Load() && sess.recheckAt.Load() != 0 {
		var status ua.StatusCode
		outside(ctx, func(context.Context) { status = s.srv.recheckApplication(sess) })
		if status != ua.StatusOK {
			return nil, trustlist.ServiceStatus(status)
		}
	}

	// From here on the client is the one the session is for, and what can be
	// wrong is the user.
	defer func() { s.countFailedActivation(sess, err) }()

	// The client computed its user token signature / encrypted its password
	// against the nonce it last received, so keep that one for validating the
	// identity token before handing out the next nonce.
	// The new nonce is therefore only stored once the token has been accepted.
	prevNonce := sess.serverNonce

	nonce := make([]byte, sessionNonceLength)
	_, _ = rand.Read(nonce) // never fails

	// Extract user identity, validate credentials, and resolve roles. The
	// session takes the identity only once it has been accepted: a rejected
	// ActivateSession leaves the session as it was (Part 4 §5.7.3).
	// A null or empty token is an anonymous one (Part 4 §5.7.3). The
	// server accepts only the token types an endpoint of the channel offers.
	var identity ua.IdentityToken = &ua.AnonymousIdentityToken{}
	if req.UserIdentityToken != nil && req.UserIdentityToken.Value != nil {
		token, ok := req.UserIdentityToken.Value.(ua.IdentityToken)
		if !ok {
			return nil, ua.StatusBadIdentityTokenInvalid
		}
		identity = token
	}
	if tt := tokenTypeOf(identity); !s.srv.tokenOffered(sc, tt) {
		s.srv.cfg.logger.Warn("ActivateSession rejected: no endpoint of the channel offers the token type", "token_type", tt)
		return nil, ua.StatusBadIdentityTokenRejected
	}

	// "If an Anonymous UserIdentityToken is used, then ActivateSession over
	// a new SecureChannel shall fail if the SecureChannel is using Sign"
	// (Part 4 §5.7.3.1). The client creates a new Session and transfers its
	// Subscriptions.
	if rebind && tokenTypeOf(identity) == ua.UserTokenTypeAnonymous && sc.SecurityMode() == ua.MessageSecurityModeSign {
		s.srv.cfg.logger.Warn("ActivateSession rejected: an anonymous session does not move to another channel with mode Sign")
		return nil, ua.StatusBadIdentityTokenRejected
	}

	// Validate username/password credentials if the client presented a
	// UserNameIdentityToken. Without a validator nobody can check them, so
	// they are rejected.
	if uname, ok := identity.(*ua.UserNameIdentityToken); ok {
		if s.srv.cfg.usernameValidator == nil {
			s.srv.cfg.logger.Warn("ActivateSession username rejected: no UsernameValidator configured",
				"username", uname.UserName)
			return nil, ua.StatusBadUserAccessDenied
		}
		// On secured channels the password arrives encrypted with the server
		// certificate (Part 4 §7.40.4). Decrypt it before validation.
		password, st := s.decryptUserPassword(sc, sess, uname, prevNonce)
		keySpent = sess.ecdhKeyUsed
		if st != ua.StatusOK {
			s.srv.cfg.logger.Warn("ActivateSession username token: cannot decrypt password",
				"username", uname.UserName, "status", st)
			return nil, st
		}
		uname.Password = password
		uname.EncryptionAlgorithm = ""
		if v := s.srv.cfg.usernameValidator; v != nil {
			var err error
			outside(ctx, func(context.Context) { err = v(uname.UserName, string(uname.Password)) })
			if err != nil {
				s.srv.cfg.logger.Info("ActivateSession username rejected",
					"username", uname.UserName,
					"password_len", len(uname.Password),
					"error", err,
				)
				return nil, ua.StatusBadUserAccessDenied
			}
			s.srv.cfg.logger.Info("ActivateSession username accepted",
				"username", uname.UserName,
				"password_len", len(uname.Password),
			)
		}
	}

	// The data of an issued token is a secret like a password. The validator
	// and the role mapper get the token the issuer created.
	if issued, ok := identity.(*ua.IssuedIdentityToken); ok {
		data, st := s.decryptIssuedToken(sc, sess, issued, prevNonce)
		keySpent = sess.ecdhKeyUsed
		if st != ua.StatusOK {
			s.srv.cfg.logger.Warn("ActivateSession issued token: cannot decrypt token data", "status", st)
			return nil, st
		}
		issued.TokenData = data
		issued.EncryptionAlgorithm = ""
	}

	// An issued token is only accepted by a configured validator: without
	// one nobody has checked it.
	if issued, ok := identity.(*ua.IssuedIdentityToken); ok {
		v := s.srv.cfg.issuedTokenValidator
		if v == nil {
			s.srv.cfg.logger.Warn("ActivateSession issued token rejected: no IssuedTokenValidator configured")
			return nil, ua.StatusBadIdentityTokenRejected
		}
		var err error
		outside(ctx, func(context.Context) { err = v(issued) })
		if err != nil {
			s.srv.cfg.logger.Info("ActivateSession issued token rejected by validator", "error", err)
			return nil, ua.StatusBadIdentityTokenRejected
		}
		if !s.srv.checkJWT(sc, issued) {
			s.srv.cfg.logger.Info("ActivateSession issued token rejected: the exp or cnf claim")
			return nil, ua.StatusBadIdentityTokenRejected
		}
	}

	// Validate X.509 identity token (OPC UA Part 4 §5.7.3.1, §7.40.5).
	if x509tok, ok := identity.(*ua.X509IdentityToken); ok {
		if err := s.validateX509UserToken(ctx, sc, sess, req, x509tok); err != nil {
			return nil, err
		}
	}

	// "the Server shall verify that the Client supplied a UserIdentityToken
	// that contains the same ClientUserId as the token currently associated
	// with the Session" (Part 4 §5.7.3.1) when the session moves to another
	// channel.
	now := time.Now()
	issued, expires := s.srv.issuedUserOf(ctx, identity), s.srv.identityExpiry(ctx, identity, now)
	if !expires.IsZero() && !now.Before(expires) {
		s.srv.cfg.logger.Info("ActivateSession rejected: the issued token expired", "expired", expires)
		return nil, ua.StatusBadIdentityTokenRejected
	}
	current, currentIssued := sess.identity()
	if rebind && !sameIdentity(current, identity, currentIssued, issued) {
		s.srv.cfg.logger.Warn("ActivateSession rejected: new channel with another user identity")
		return nil, ua.StatusBadIdentityChangeNotSupported
	}

	hdr := responseHeader(req.RequestHeader.RequestHandle, ua.StatusOK)
	if st := s.issueEphemeralKey(sc, sess, req.RequestHeader, hdr, false); st != ua.StatusOK {
		return nil, st
	}

	sess.serverNonce = nonce

	// The role mapper gets the token the client sent, with its password in
	// clear text; the session keeps it without (Session.Identity). The
	// server adds the mandatory roles, and the managed RoleSet those whose
	// rules the session complies with (session_roles.go).
	grant := s.srv.rolesFor(sc, sess, identity)
	if uname, ok := identity.(*ua.UserNameIdentityToken); ok {
		identity = withoutSecrets(uname)
	}
	sess.setIdentity(identity, issued, expires, grant)

	if sc != nil {
		sess.channel.Store(sc)
	}
	if id := requestChannelID(ctx); id != 0 {
		sess.channelID.Store(id)
	}
	sess.touch()
	sess.failedActivations.Store(0)
	// A new session may have taken the place of one that was not activated
	// while this request was handled (WithMaxSessions,
	// WithMaxUnactivatedSessionsPerChannel).
	reactivated, kept := s.srv.sb.activate(sess)
	if !kept {
		s.srv.cfg.logger.Info("ActivateSession rejected: the session was closed")
		return nil, ua.StatusBadSessionIDInvalid
	}
	response := &ua.ActivateSessionResponse{
		ResponseHeader: hdr,
		ServerNonce:    nonce,
		// Results:         []ua.StatusCode{},
		// DiagnosticInfos: []*ua.DiagnosticInfo{},
	}
	// The session is activated: application code that ends the goroutine
	// (runtime.Goexit) from here on, an observer or an AccessController
	// asked about the items of the session, does not change the answer.
	answerOnExit(ctx, response)
	s.srv.observeSessionActivated(sc, sess, reactivated)
	if reactivated {
		// "A Server shall re-evaluate the permissions of all MonitoredItems
		// in Subscriptions assigned to the Session after a user identity
		// change" (Part 4 §5.7.3.1); the roles and the channel of the
		// session may have changed too.
		s.srv.outsideAccess(ctx, func(context.Context) { s.srv.reevaluateItems(ofSession(sess)) })
	}
	return response, nil
}

// maxFailedActivations is how many ActivateSession requests in a row may have
// a user identity token that is not accepted before the server closes the
// session: a session is not for trying passwords. A validator of the
// application bounds the attempts over all sessions.
const maxFailedActivations = 10

// countFailedActivation counts an ActivateSession of sess that failed with
// err, if its user was refused, and closes the session after the last one
// allowed.
func (s *SessionService) countFailedActivation(sess *session, err error) {
	if !errors.Is(err, ua.StatusBadUserAccessDenied) && !errors.Is(err, ua.StatusBadIdentityTokenRejected) &&
		!errors.Is(err, ua.StatusBadIdentityTokenInvalid) {
		return
	}
	if sess.failedActivations.Add(1) == maxFailedActivations &&
		s.srv.closeKeepingSubscriptions(sess, slog.LevelWarn, "too many user identity tokens of a session were refused: the session is closed") {
		// Closed because of the errors of its ActivateSession requests:
		// SessionAbortCount (diagnostics.go, sessionAborted).
		s.srv.diag.sessionAborted()
	}
}

// validateX509UserToken verifies an X509IdentityToken presented in ActivateSession.
//
// Per OPC UA Part 4 §5.7.3.1, §6.1.8 and §7.40.5:
//  1. The certificate in the token must be parseable.
//  2. The UserTokenSignature must be a valid signature over (serverCertificate || serverNonce)
//     using the private key that corresponds to the token certificate. This proves the
//     client possesses the key and prevents certificate-replay attacks.
//  3. The server's configured X509UserValidator is called for trust-store and
//     application-level policy decisions.
func (s *SessionService) validateX509UserToken(
	ctx context.Context,
	sc *uasc.SecureChannel,
	sess *session,
	req *ua.ActivateSessionRequest,
	tok *ua.X509IdentityToken,
) error {
	if len(tok.CertificateData) == 0 {
		return ua.StatusBadIdentityTokenInvalid
	}

	userCert, err := uapolicy.LeafCertificate(tok.CertificateData)
	if err != nil {
		s.srv.cfg.logger.Warn("ActivateSession X.509 user token: cannot parse certificate", "error", err)
		reportCheck(ctx, certCheck{err: ua.StatusBadCertificateInvalid})
		return ua.StatusBadIdentityTokenInvalid
	}

	// Verify the UserTokenSignature: signature over (serverCertificate || serverNonce).
	// This proves the client holds the private key for the presented certificate.
	{
		// Determine the security policy for the user token: the token policy may
		// specify its own URI; fall back to the secure channel policy.
		policyURI := sc.SecurityPolicyURI()
		if tok.PolicyID != "" {
			// Look up the policy URI from the user token policy; if not found, keep
			// the channel policy.
			for _, ep := range s.srv.Endpoints() {
				for _, utp := range ep.UserIdentityTokens {
					if utp.PolicyID == tok.PolicyID && utp.SecurityPolicyURI != "" {
						policyURI = utp.SecurityPolicyURI
					}
				}
			}
		}

		// The server offers certificate tokens only under a real
		// SecurityPolicy (see certificateTokenPolicy): a token whose
		// policy resolves to None matches no token policy it offers, and
		// accepting it would need no proof of the key (Part 4 §7.40.5).
		if policyURI == ua.SecurityPolicyURINone || policyURI == "" {
			s.srv.cfg.logger.Warn("ActivateSession X.509 user token: no SecurityPolicy for the user token signature")
			return ua.StatusBadIdentityTokenRejected
		}

		{
			// Without a signature nothing shows that the client holds the
			// private key: a certificate is public and anyone can present it.
			if req.UserTokenSignature == nil || len(req.UserTokenSignature.Signature) == 0 {
				s.srv.cfg.logger.Warn("ActivateSession X.509 user token: no user token signature")
				return ua.StatusBadUserSignatureInvalid
			}

			// The key type of the user certificate has to fit the policy: an
			// ECC policy verifies ECDSA signatures only, ECC_curve25519
			// Ed25519 ones and ECC_curve448 Ed448 ones.
			remoteKey, keyErr := uapolicy.CertificatePublicKey(tok.CertificateData)
			if keyErr == nil {
				keyErr = uapolicy.CheckPublicKey(policyURI, remoteKey)
			}
			if keyErr != nil {
				s.srv.cfg.logger.Warn("ActivateSession X.509 user token: the key of the certificate does not fit the policy", "error", keyErr)
				reportCheck(ctx, certCheck{err: ua.StatusBadCertificatePolicyCheckFailed})
				return ua.StatusBadIdentityTokenInvalid
			}

			// The signed data of Part 4 §6.1.8: serverCertificate ||
			// serverNonce (Table 102), or the channel bound data (Table 101)
			// if the policies of the channel and of the token have
			// SecureChannelEnhancements.
			signer := s.signer(sc, sess)
			sigErr := signer.VerifySessionUserTokenSignature(policyURI, tok.CertificateData, s.serverCertificate(signer), sess.serverNonce, sess.clientNonce, req.UserTokenSignature.Signature)
			if sigErr != nil {
				s.srv.cfg.logger.Warn("ActivateSession X.509 user token: signature verification failed", "error", sigErr)
				return ua.StatusBadUserSignatureInvalid
			}
		}
	}

	// Delegate trust-store and policy decisions to the configured validator.
	if v := s.srv.cfg.x509UserValidator; v != nil {
		var err error
		outside(ctx, func(context.Context) { err = v(tok.CertificateData) })
		reportCheck(ctx, certCheck{err: err})
		if err != nil {
			s.srv.cfg.logger.Info("ActivateSession X.509 user token rejected by validator",
				"subject", userCert.Subject.String(),
				"error", err,
			)
			return ua.StatusBadIdentityTokenRejected
		}
		s.srv.cfg.logger.Info("ActivateSession X.509 user token accepted",
			"subject", userCert.Subject.String(),
		)
		return nil
	}

	// No validator means no configured trust decision: reject to avoid silently
	// accepting tokens that have not been vetted.
	s.srv.cfg.logger.Warn("ActivateSession X.509 user token rejected: no X509UserValidator configured",
		"subject", userCert.Subject.String(),
	)
	return ua.StatusBadIdentityTokenRejected
}

// checkChannelSecurity reports whether the secure channel uses a security
// policy / mode combination enabled on this server. Servers constructed
// without any EnableSecurity option (bare unit-test servers) are not
// restricted.
func (s *SessionService) checkChannelSecurity(sc *uasc.SecureChannel) ua.StatusCode {
	if sc == nil || len(s.srv.cfg.enabledSec) == 0 {
		return ua.StatusOK
	}
	policy, mode := sc.SecurityPolicyURI(), sc.SecurityMode()
	if s.srv.isVirtualChannel(sc) {
		return ua.StatusOK // created for the enabled policies only (httpsModes)
	}
	policyKnown := false
	for _, sec := range s.srv.cfg.enabledSec {
		if sec.secPolicy != policy {
			continue
		}
		policyKnown = true
		if sec.secMode == mode {
			return ua.StatusOK
		}
	}
	if policyKnown {
		return ua.StatusBadSecurityModeRejected
	}
	return ua.StatusBadSecurityPolicyRejected
}

// maxLegacySecretBlocks is the most blocks of the asymmetric algorithm a
// secret in the legacy format may have: the sender does not decide how often
// the private key is used. 16 blocks hold a password of 3 KiB for a key of
// 2048 bits. The limit is one of this server.
const maxLegacySecretBlocks = 16

// decryptUserPassword returns the clear-text password of a UserNameIdentityToken.
//
// The security policy of the token is that of its UserTokenPolicy, or that of
// the SecureChannel if the token policy names none (tokenSecurityPolicy; Part
// 4 §7.40.4, Table 189):
//
//   - None: the password is clear text;
//   - an ECC policy: the password is an EccEncryptedSecret, whatever the token
//     says about its EncryptionAlgorithm (decryptEccSecret);
//   - an RSA policy: the password is an RsaEncryptedSecret (§7.40.2.4, for
//     passwords of more than 64 bytes) or in the legacy format of §7.40.2.2.
//     One of more than 64 bytes in the legacy format, as clients without the
//     RsaEncryptedSecret send it, is accepted up to maxLegacySecretBlocks.
//     "This token shall be encrypted by the Client if required by the
//     SecurityPolicy of the UserTokenPolicy": a password in clear text is
//     refused.
//
// The legacy format is encrypted with the server certificate's public key and
// the asymmetric algorithm of the policy:
//
//	UInt32 length | password bytes | serverNonce
//
// The trailing nonce must match the nonce this server last issued for the
// session, which binds the secret to this activation and prevents replay. "A
// Server shall check for padding added by Clients and ensure that all padding
// bytes are zeros" (§7.40.2.2), unless AllowInvalidUserTokenPadding accepts
// any.
func (s *SessionService) decryptUserPassword(sc *uasc.SecureChannel, sess *session, tok *ua.UserNameIdentityToken, serverNonce []byte) ([]byte, ua.StatusCode) {
	if uapolicy.IsECC(s.userTokenPolicy(sc)) {
		return s.decryptEccSecret(sc, sess, tok.Password, serverNonce)
	}
	policyURI := s.tokenSecurityPolicy(sc, tok.PolicyID)
	if policyURI == ua.SecurityPolicyURINone && tok.EncryptionAlgorithm == "" {
		return tok.Password, ua.StatusOK
	}
	if uapolicy.IsRSASecret(tok.Password) {
		return s.decryptRSASecret(s.signer(sc, sess), policyURI, tok.Password, serverNonce)
	}
	_, key, ok := s.secretIdentity(s.signer(sc, sess), policyURI)
	if !ok {
		return nil, ua.StatusBadIdentityTokenInvalid
	}
	enc, err := uapolicy.AsymmetricKeys(policyURI, key, nil)
	if err != nil {
		return nil, ua.StatusBadIdentityTokenInvalid
	}
	if enc.EncryptionURI() != tok.EncryptionAlgorithm {
		return nil, ua.StatusBadIdentityTokenInvalid
	}
	if rsaKey, ok := key.(*rsa.PrivateKey); !ok || len(tok.Password) > maxLegacySecretBlocks*rsaKey.Size() {
		return nil, ua.StatusBadIdentityTokenInvalid
	}
	plain, err := enc.Decrypt(tok.Password)
	if err != nil || len(plain) < 4 {
		return nil, ua.StatusBadIdentityTokenInvalid
	}
	// The length is compared with the bytes that follow it as an unsigned
	// number before it is converted: where int has 32 bits, 4+n of a
	// length near 2^31 has no int value.
	l := binary.LittleEndian.Uint32(plain[:4])
	if uint64(l) > uint64(len(plain)-4) || uint64(l) < uint64(len(serverNonce)) {
		return nil, ua.StatusBadIdentityTokenInvalid
	}
	n := int(l)
	secret := plain[4 : 4+n]
	if padding := plain[4+n:]; !s.srv.cfg.invalidTokenPadding && len(bytes.Trim(padding, "\x00")) > 0 {
		s.srv.cfg.logger.Warn("ActivateSession username token: the padding of the secret is not zero")
		return nil, ua.StatusBadIdentityTokenInvalid
	}
	pwLen := n - len(serverNonce)
	if subtle.ConstantTimeCompare(secret[pwLen:], serverNonce) != 1 {
		return nil, ua.StatusBadIdentityTokenInvalid
	}
	return secret[:pwLen], ua.StatusOK
}

// decryptIssuedToken returns the token data of an IssuedIdentityToken as the
// issuer created it. "This token shall be encrypted by the Client if required
// by the SecurityPolicy of the UserTokenPolicy", and "If the token is
// encrypted, it shall use the EncryptedSecret format" (Part 4 §7.40.6): under
// an ECC policy it is an EccEncryptedSecret, under an RSA policy an
// RsaEncryptedSecret, and anything else is refused. With the policy None "the
// tokenData only contains the UTF-8 encoded tokenData".
func (s *SessionService) decryptIssuedToken(sc *uasc.SecureChannel, sess *session, tok *ua.IssuedIdentityToken, serverNonce []byte) ([]byte, ua.StatusCode) {
	if uapolicy.IsECC(s.userTokenPolicy(sc)) {
		return s.decryptEccSecret(sc, sess, tok.TokenData, serverNonce)
	}
	policyURI := s.tokenSecurityPolicy(sc, tok.PolicyID)
	if policyURI == ua.SecurityPolicyURINone {
		return tok.TokenData, ua.StatusOK
	}
	return s.decryptRSASecret(s.signer(sc, sess), policyURI, tok.TokenData, serverNonce)
}

// decryptRSASecret returns the secret of a user identity token that is
// protected with the RSA policy policyURI: an RsaEncryptedSecret (Part 4
// §7.40.2.4) that is bound to the session nonce the server issued last.
func (s *SessionService) decryptRSASecret(sc *uasc.SecureChannel, policyURI string, data, serverNonce []byte) ([]byte, ua.StatusCode) {
	cert, key, ok := s.secretIdentity(sc, policyURI)
	if !ok {
		return nil, ua.StatusBadIdentityTokenInvalid
	}
	secret, err := uapolicy.DecryptRSASecret(policyURI, key, cert, data)
	if err != nil || subtle.ConstantTimeCompare(secret.Nonce, serverNonce) != 1 {
		s.srv.cfg.logger.Warn("cannot decrypt the RsaEncryptedSecret of a user identity token", "error", err)
		return nil, ua.StatusBadIdentityTokenInvalid
	}
	return secret.Secret, ua.StatusOK
}

// secretIdentity returns the certificate and the key that decrypt the secret
// of a user identity token protected with the RSA policy policyURI; false if
// there are none.
func (s *SessionService) secretIdentity(sc *uasc.SecureChannel, policyURI string) (cert []byte, key crypto.PrivateKey, ok bool) {
	if sc == nil || policyURI == ua.SecurityPolicyURINone || uapolicy.IsECC(policyURI) {
		return nil, nil, false
	}
	// The key of the channel: after push certificate management replaced
	// the certificate, a channel opened before keeps the key it has.
	if policyURI == sc.SecurityPolicyURI() {
		if key = sc.LocalPrivateKey(); key != nil {
			return sc.LocalCertificate(), key, true
		}
	}
	cert, key, ok = s.srv.cfg.identityFor(policyURI)
	return cert, key, ok && key != nil
}

// CloseSession implements the OPC UA CloseSession service.
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.7.4
func (s *SessionService) CloseSession(ctx context.Context, sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
	s.srv.cfg.logger.Debug("handling request", "type", fmt.Sprintf("%T", r))

	req, err := safeReq[*ua.CloseSessionRequest](r)
	if err != nil {
		return nil, err
	}

	authToken := req.RequestHeader.AuthenticationToken
	sess := s.srv.sb.peek(authToken)
	if sess == nil {
		return nil, ua.StatusBadSessionIDInvalid
	}
	// Only the channel the session is associated with may close it.
	if !sess.boundTo(sc) {
		return nil, ua.StatusBadSecureChannelIDInvalid
	}
	// The Publish requests queued for the session will not be answered by
	// a subscription any more: answer them now (Part 4 §5.7.4).
	if ss := s.srv.SubscriptionService; ss != nil {
		ss.releasePublishRequests(sess, ua.StatusBadSessionClosed)
	}

	_ = s.srv.sb.closeToken(authToken, sc, reqID)

	// Per Part 4 §5.7.4, if DeleteSubscriptions is true the server should
	// delete all subscriptions associated with the session.
	if req.DeleteSubscriptions {
		if ss := s.srv.SubscriptionService; ss != nil {
			ss.deleteSessionSubscriptions(sess)
		}
	}

	response := &ua.CloseSessionResponse{
		ResponseHeader: responseHeader(req.RequestHeader.RequestHandle, ua.StatusOK),
	}

	return response, nil
}

// Cancel implements the OPC UA Cancel service.
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.7.5
//
// "All outstanding requests with the matching requestHandle shall be
// cancelled", and "Successfully cancelled service requests shall respond
// with Bad_RequestCancelledByClient"; cancelCount is the number of requests
// that were cancelled (Part 4 §5.7.5). The server handles every request but
// Publish before it reads the next one, so the outstanding requests are the
// Publish requests queued on the session. Each one that is cancelled is
// answered with a ServiceFault; the others stay queued, in their order.
func (s *SessionService) Cancel(ctx context.Context, sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
	s.srv.cfg.logger.Debug("handling request", "type", fmt.Sprintf("%T", r))

	req, err := safeReq[*ua.CancelRequest](r)
	if err != nil {
		return nil, err
	}

	var cancelCount uint32
	if session := s.srv.sessionOn(req.Header(), sc, reqID); session != nil {
		cancelCount = s.srv.cancelPublishRequests(session, req.RequestHandle, sc)
	}

	return &ua.CancelResponse{
		ResponseHeader: responseHeader(req.RequestHeader.RequestHandle, ua.StatusOK),
		CancelCount:    cancelCount,
	}, nil
}

// queuePublishRequest queues the Publish request pr on sess. When the queue
// is full its oldest request is answered with Bad_TooManyPublishRequests
// and pr is queued: "When a Server receives a new Publish request that
// exceeds its limit it shall de-queue the oldest Publish request and return
// a response with the result set to Bad_TooManyPublishRequests" (Part 4
// §5.14.5.1). A request is answered by whoever takes it from the queue, so
// none is answered twice.
func (s *Server) queuePublishRequest(sess *session, pr PubReq) {
	var evicted []PubReq
	sess.publishMu.Lock()
	for queued := false; !queued; {
		select {
		case sess.PublishRequests <- pr:
			queued = true
		default:
			// Full. A subscription may take a request meanwhile, then
			// there is nothing to de-queue and the next round queues pr.
			select {
			case old := <-sess.PublishRequests:
				evicted = append(evicted, old)
			default:
			}
		}
	}
	sess.publishMu.Unlock()
	for _, old := range evicted {
		s.cfg.logger.Warn("too many publish requests: answering the oldest with Bad_TooManyPublishRequests")
		s.faultPublishRequest(old, pr.Channel, ua.StatusBadTooManyPublishRequests)
	}
	s.limitHit(limPublishRequestEvicted, "", len(evicted))
}

// cancelPublishRequests answers the Publish requests queued on sess whose
// RequestHandle is handle with Bad_RequestCancelledByClient and returns how
// many there were. The other requests are queued again, in their order: no
// Publish request is queued while the queue is taken apart (publishMu), and
// the subscriptions only take requests from it, so they fit again.
// fallback is the channel of a request that does not name its own.
func (s *Server) cancelPublishRequests(sess *session, handle uint32, fallback *uasc.SecureChannel) uint32 {
	var cancelled []PubReq
	sess.publishMu.Lock()
	var remaining []PubReq
	for drained := false; !drained; {
		select {
		case pr := <-sess.PublishRequests:
			if pr.Req != nil && pr.Req.RequestHeader != nil && pr.Req.RequestHeader.RequestHandle == handle {
				cancelled = append(cancelled, pr)
			} else {
				remaining = append(remaining, pr)
			}
		default:
			drained = true
		}
	}
	for _, pr := range remaining {
		sess.PublishRequests <- pr // there is room: see above
	}
	sess.publishMu.Unlock()
	for _, pr := range cancelled {
		s.faultPublishRequest(pr, fallback, ua.StatusBadRequestCancelledByClient)
	}
	return uint32(len(cancelled))
}

// publishTimedOut reports whether the TimeoutHint of the queued Publish
// request pr has elapsed since it arrived, and then answers it with
// Bad_Timeout: "The Server shall check the timeoutHint parameter of a
// Publish request before processing a Publish response. If the request
// timed out, a Bad_Timeout Service result is sent and another Publish
// request is used." A TimeoutHint of 0 "indicates no timeout" (Part 4
// §7.32). As for the other Publish requests answered with a ServiceFault
// (Bad_TooManyPublishRequests, Bad_RequestCancelledByClient), its
// SubscriptionAcknowledgements were processed when it was received
// (§5.14.1.2); the fault has no Results for them.
func (s *Server) publishTimedOut(pr PubReq) bool {
	if pr.received.IsZero() || pr.Req == nil || pr.Req.RequestHeader == nil || pr.Req.RequestHeader.TimeoutHint == 0 {
		return false
	}
	if time.Since(pr.received) < time.Duration(pr.Req.RequestHeader.TimeoutHint)*time.Millisecond {
		return false
	}
	s.faultPublishRequest(pr, nil, ua.StatusBadTimeout)
	return true
}

// takePublishRequest takes the oldest queued Publish request of sess whose
// client is still there (publishAbandoned) and whose TimeoutHint has not
// elapsed, answering those before it that timed out (publishTimedOut). It
// reports false when there is none.
func (s *Server) takePublishRequest(sess *session) (PubReq, bool) {
	for {
		select {
		case pr := <-sess.PublishRequests:
			if s.publishAbandoned(pr) || s.publishTimedOut(pr) {
				continue
			}
			return pr, true
		default:
			return PubReq{}, false
		}
	}
}

// faultPublishRequest answers the queued Publish request pr with a
// ServiceFault of the given status. fallback is the channel used when pr
// does not name its own.
func (s *Server) faultPublishRequest(pr PubReq, fallback *uasc.SecureChannel, status ua.StatusCode) {
	if s.publishFaulted != nil {
		s.publishFaulted(pr, status)
	}
	h := faultHeader(status)
	if pr.Req != nil && pr.Req.RequestHeader != nil {
		h.RequestHandle = pr.Req.RequestHeader.RequestHandle
	}
	_ = s.sendPublishResponse(pr.replyChannel(fallback), pr.ID, &ua.ServiceFault{ResponseHeader: h})
}

// signer returns the channel that signs and decrypts for the session on sc.
// A virtual channel stays for as long as the server runs, so a session on one
// has the certificate and the key that the endpoints had at CreateSession.
func (s *SessionService) signer(sc *uasc.SecureChannel, sess *session) *uasc.SecureChannel {
	if sess.signer != nil && sess.signer.SecurityPolicyURI() == sc.SecurityPolicyURI() && s.srv.isVirtualChannel(sc) {
		return sess.signer
	}
	return sc
}

// serverCertificate returns the application instance certificate the server
// uses on the channel: with certificates of several key types it is the one
// that fits the security policy of the channel. Its issuers follow it with
// IssuerCertificates.
func (s *SessionService) serverCertificate(sc *uasc.SecureChannel) []byte {
	if sc != nil {
		if cert := sc.LocalCertificate(); len(cert) > 0 {
			return cert
		}
	}
	cert, _ := s.srv.cfg.primaryIdentity()
	return s.srv.cfg.withIssuers(cert)
}

// tokenSecurityPolicy returns the security policy that protects a user
// identity token with the PolicyId policyID: the SecurityPolicyUri of the
// UserTokenPolicy if it names one, the policy of the SecureChannel if it
// does not (Part 4 §7.41). The UserName policies of opc.tcp and opc.wss endpoints
// with the mode Sign name that of the channel, which needs no search; the others
// are those of opc.https and of None endpoints (see Server.tokenPolicyOverTLS).
func (s *SessionService) tokenSecurityPolicy(sc *uasc.SecureChannel, policyID string) string {
	if policyID != "" {
		for _, ep := range s.srv.Endpoints() {
			if ep.SecurityMode == ua.MessageSecurityModeSign && !tlsOnly(ep.TransportProfileURI) {
				continue
			}
			for _, utp := range ep.UserIdentityTokens {
				if utp != nil && utp.PolicyID == policyID && utp.SecurityPolicyURI != "" {
					return utp.SecurityPolicyURI
				}
			}
		}
	}
	return s.userTokenPolicy(sc)
}

// userTokenPolicy returns the security policy of a channel, which protects
// its user identity tokens unless their UserTokenPolicy names another one
// (see tokenSecurityPolicy). An ECC policy is named by the UserName and
// IssuedToken policies of endpoints with that policy alone.
func (s *SessionService) userTokenPolicy(sc *uasc.SecureChannel) string {
	if sc == nil {
		return ua.SecurityPolicyURINone
	}
	return sc.SecurityPolicyURI()
}

// issueEphemeralKey puts a new ephemeral key for the session into the
// response header if the client is due one (Part 6 §6.8.2):
//
//   - the request names an ECDHPolicyUri: a key for that policy, or
//     Bad_SecurityPolicyRejected if the policy cannot be used;
//   - CreateSession over an ECC channel without a request: a key for the
//     policy of the channel, so that clients that do not ask still get one;
//   - ActivateSession without a request, after the previous key was used: a
//     new key for the policy the client asked for last;
//   - otherwise nothing, and the previous key stays valid.
func (s *SessionService) issueEphemeralKey(sc *uasc.SecureChannel, sess *session, reqHdr *ua.RequestHeader, respHdr *ua.ResponseHeader, create bool) ua.StatusCode {
	if sc == nil {
		return ua.StatusOK
	}
	channelPolicy := s.userTokenPolicy(sc)

	var policyURI string
	requested, ok := "", false
	if reqHdr != nil {
		requested, ok = uasc.ECDHPolicyFromHeader(reqHdr.AdditionalHeader)
	}
	switch {
	case ok:
		// User identity tokens are protected with the policy of the
		// channel; a key for any other policy would never be used, and the
		// certificate of the channel could not sign it.
		if !uapolicy.IsECC(requested) || requested != channelPolicy {
			s.srv.cfg.logger.Warn("ephemeral key requested for a security policy that is not available", "policy", requested)
			return ua.StatusBadSecurityPolicyRejected
		}
		policyURI = requested
	case create && uapolicy.IsECC(channelPolicy):
		policyURI = channelPolicy
	case !create && sess.ecdhKeyUsed && uapolicy.IsECC(sess.ecdhPolicy) && sess.ecdhPolicy == channelPolicy:
		policyURI = sess.ecdhPolicy
	default:
		return ua.StatusOK
	}

	key, err := uapolicy.NewEphemeralKey(policyURI)
	if err != nil {
		s.srv.cfg.logger.Warn("cannot create an ephemeral key", "policy", policyURI, "error", err)
		return ua.StatusBadInternalError
	}
	public := key.PublicKey()
	signature, err := s.signer(sc, sess).NewEphemeralKeySignature(policyURI, public)
	if err != nil {
		s.srv.cfg.logger.Warn("cannot sign the ephemeral key", "policy", policyURI, "error", err)
		return ua.StatusBadInternalError
	}

	sess.ecdhKey = key
	sess.ecdhPolicy = policyURI
	sess.ecdhKeyUsed = false
	respHdr.AdditionalHeader = uasc.NewECDHKeyHeader(policyURI, &ua.EphemeralKeyType{PublicKey: public, Signature: signature})
	return ua.StatusOK
}

// refusedActivation returns the ServiceFault of an ActivateSession that used
// the ephemeral key of the session, with the next key.
func (s *SessionService) refusedActivation(sc *uasc.SecureChannel, sess *session, req *ua.ActivateSessionRequest, err error) ua.Response {
	hdr := responseHeader(req.RequestHeader.RequestHandle, faultStatus(err))
	// Without a key the fault is that of the request.
	_ = s.issueEphemeralKey(sc, sess, req.RequestHeader, hdr, false)
	return &ua.ServiceFault{ResponseHeader: hdr}
}

// decryptEccSecret returns the secret of a user identity token that is
// protected with an ECC security policy: an EccEncryptedSecret (Part 4
// §7.40.2.5) made for the ephemeral key this server handed out for the
// session.
//
// The secret must be signed with the application instance key of the client
// that owns the SecureChannel and be bound to the session nonce the server
// issued last. The ephemeral key is spent by the attempt, whatever its
// outcome: no second secret is accepted for it.
func (s *SessionService) decryptEccSecret(sc *uasc.SecureChannel, sess *session, data, serverNonce []byte) ([]byte, ua.StatusCode) {
	key := sess.ecdhKey
	sess.ecdhKey = nil
	sess.ecdhKeyUsed = true
	if sc == nil || key == nil || key.PolicyURI() != s.userTokenPolicy(sc) {
		return nil, ua.StatusBadIdentityTokenInvalid
	}
	clientCert := sc.RemoteCertificate()
	if s.srv.isVirtualChannel(sc) {
		// The channel has none: the one of CreateSession, whose key the
		// ClientSignature of this ActivateSession proved (Part 6 §7.4.1).
		clientCert = sess.remoteCertificate
	}
	if len(clientCert) == 0 {
		return nil, ua.StatusBadIdentityTokenInvalid
	}
	secret, err := uasc.DecryptUserSecret(key, data, clientCert, serverNonce)
	if err != nil {
		// The reason is not told to the client, and never includes the
		// secret itself.
		s.srv.cfg.logger.Warn("cannot decrypt the EccEncryptedSecret of a user identity token", "error", err)
		return nil, ua.StatusBadIdentityTokenInvalid
	}
	return secret, ua.StatusOK
}

// tokenTypeOf returns the type of a user identity token.
func tokenTypeOf(tok ua.IdentityToken) ua.UserTokenType {
	switch tok.(type) {
	case *ua.UserNameIdentityToken:
		return ua.UserTokenTypeUserName
	case *ua.X509IdentityToken:
		return ua.UserTokenTypeCertificate
	case *ua.IssuedIdentityToken:
		return ua.UserTokenTypeIssuedToken
	}
	return ua.UserTokenTypeAnonymous
}

// tokenOffered reports whether an endpoint the client can have reached sc
// through offers a user token policy of type tt: the EndpointDescription
// says which UserIdentityTokens the server accepts (Part 4 §5.7.3). The
// endpoints of the channel are those of its security policy and mode, of
// the opc.https and opcua+uajson transports for a virtual channel and of
// the others for a real one.
func (s *Server) tokenOffered(sc *uasc.SecureChannel, tt ua.UserTokenType) bool {
	policy, mode := ua.SecurityPolicyURINone, ua.MessageSecurityModeNone
	if sc != nil {
		policy, mode = sc.SecurityPolicyURI(), sc.SecurityMode()
	}
	virtual := s.isVirtualChannel(sc)
	for _, ep := range s.Endpoints() {
		if ep.SecurityPolicyURI != policy || ep.SecurityMode != mode || tlsOnly(ep.TransportProfileURI) != virtual {
			continue
		}
		for _, utp := range ep.UserIdentityTokens {
			if utp != nil && utp.TokenType == tt {
				return true
			}
		}
	}
	return false
}

// sameChannelSecurity reports whether channel b is secured like channel a:
// same security policy and mode, opened with the same client certificate (Part
// 4 §5.7.3.1).
func sameChannelSecurity(a, b *uasc.SecureChannel) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.SecurityPolicyURI() == b.SecurityPolicyURI() &&
		a.SecurityMode() == b.SecurityMode() &&
		trustlist.SameCertificate(a.RemoteCertificate(), b.RemoteCertificate())
}

// sentChannelCertificate reports whether cert, the clientCertificate of a
// CreateSession request, is the certificate the client opened sc with, or
// need not be.
func (s *SessionService) sentChannelCertificate(sc *uasc.SecureChannel, cert []byte) bool {
	return sc == nil || sc.SecurityMode() == ua.MessageSecurityModeNone || s.srv.isVirtualChannel(sc) ||
		trustlist.SameCertificate(cert, sc.RemoteCertificate())
}

// sameIdentity reports whether the user identity tokens a and b, of the
// issued users ia and ib, name the same user: same token type and the same
// ClientUserId (Part 5 §6.4.3), which is the user name, the subject name of
// the certificate or the owner of the issued token.
func sameIdentity(a, b ua.IdentityToken, ia, ib issuedUser) bool {
	if tokenTypeOf(a) != tokenTypeOf(b) {
		return false
	}
	switch at := a.(type) {
	case *ua.UserNameIdentityToken:
		bt, _ := b.(*ua.UserNameIdentityToken)
		return bt != nil && at.UserName == bt.UserName
	case *ua.X509IdentityToken:
		bt, _ := b.(*ua.X509IdentityToken)
		return bt != nil && sameSubject(at.CertificateData, bt.CertificateData)
	case *ua.IssuedIdentityToken:
		return ia.same(ib)
	}
	return true
}

// sameSubject reports whether the user certificates a and b are the same or
// have the same subject name: "If the UserIdentityToken is an
// X509IdentityToken then the ClientUserId shall be the X509 Subject Name of
// the Certificate" (Part 5 §6.4.3). An empty one names nobody.
func sameSubject(a, b []byte) bool {
	if bytes.Equal(a, b) {
		return true
	}
	x, y := subjectName(a), subjectName(b)
	return x != "" && x == y
}

// subjectName returns the subject name of a certificate with all of its
// attributes ([pkix.Name] has the last common name only); "" without one.
func subjectName(cert []byte) string {
	leaf, err := uapolicy.LeafCertificate(cert)
	if err != nil {
		return ""
	}
	var name pkix.RDNSequence
	for _, attr := range leaf.Subject.Names {
		name = append(name, pkix.RelativeDistinguishedNameSET{attr})
	}
	return name.String()
}

// clientNonceValid reports whether the ClientNonce of CreateSession has a
// length of 32 to 128 bytes (Part 4 §5.7.2.2). On a channel without security
// a null nonce is accepted too, a library interpretation: nothing is signed
// with it there, and the client accepts a null ServerNonce there for the
// same reason (docs/interop-gaps.md).
func clientNonceValid(sc *uasc.SecureChannel, nonce []byte) bool {
	if len(nonce) == 0 && (sc == nil || sc.SecurityMode() == ua.MessageSecurityModeNone) {
		return true
	}
	return len(nonce) >= 32 && len(nonce) <= 128
}
