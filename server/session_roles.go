// SPDX-License-Identifier: MIT

package server

import (
	"bytes"
	"crypto/x509"
	"slices"

	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
	"github.com/otfabric/go-opcua/uasc"
)

// The roles of a session.
//
// Three roles follow from the authentication of the session, whatever grants
// the others (OPC 10000-3 §4.9.1): "The Anonymous Role is the default Role
// which is always assigned to all Sessions. The AuthenticatedUser Role is
// always assigned when a Session has been authenticated with a
// UserIdentityToken other than the AnonymousIdentityToken. The
// TrustedApplication Role is always assigned when a Session has been
// authenticated with a trusted ApplicationInstance Certificate and uses at
// least a signed communication channel." OPC 10000-18 §4.3 says the same of
// Anonymous. They are assigned here: the RoleMapper and the managed RoleSet
// add roles, but neither takes one of the three away nor asserts one whose
// condition the session does not meet.

// roleFacts is what the mandatory roles (OPC 10000-3 §4.9.1) and the rules of
// the RoleSet (OPC 10000-18 §4.4.1, §4.4.3) are evaluated against: the
// identity of a session and the channel and Endpoint it uses, as they were
// at its last ActivateSession.
type roleFacts struct {
	// anonymous: no user was authenticated. The other tokens passed the
	// validator of their type: ActivateSession refuses them without one.
	anonymous bool
	userName  string
	isUser    bool
	// thumbprint, subject and issuer are those of the user certificate of
	// an X509IdentityToken; subject or issuer is "" when its name cannot be
	// written as an X509Subject criteria.
	thumbprint      string
	subject, issuer string
	// roles and groups are the claims of a JWT, prefixed with the issuer
	// (§4.4.3).
	roles, groups []string
	// signed: the channel is Sign or SignAndEncrypt. trusted: the validation
	// of the Client Certificate of the session succeeded (trustedClient).
	// appURI is the ApplicationUri of that certificate.
	signed  bool
	trusted bool
	appURI  string
	// endpoints are the configured Endpoints the session uses; none when
	// its endpointUrl names no configured Endpoint.
	endpoints []*ua.EndpointDescription
}

// trustedApp reports a "Client application with a trusted ApplicationInstance
// Certificate" on "at least a signed communication channel" (§4.4.3).
func (f *roleFacts) trustedApp() bool { return f.signed && f.trusted }

// newRoleFacts returns the facts of the session sess activated with
// identity over sc. identity is the token as the client sent it; only its
// user name, certificate and issued token data are kept.
func (s *Server) newRoleFacts(sc *uasc.SecureChannel, sess *session, identity ua.IdentityToken) *roleFacts {
	f := &roleFacts{anonymous: tokenTypeOf(identity) == ua.UserTokenTypeAnonymous}
	switch t := identity.(type) {
	case *ua.UserNameIdentityToken:
		f.isUser, f.userName = true, t.UserName
	case *ua.X509IdentityToken:
		if cert, err := uapolicy.LeafCertificate(t.CertificateData); err == nil {
			f.thumbprint = thumbprint(cert.Raw)
			f.subject, _ = subjectCriteria(cert.Subject)
			f.issuer, _ = subjectCriteria(cert.Issuer)
		}
	case *ua.IssuedIdentityToken:
		if s.cfg.issuedTokenType == IssuedTokenTypeJWT {
			if c, ok := parseJWTClaims(t.TokenData); ok {
				f.roles, f.groups = c.qualified()
			}
		}
	}
	mode, policy := ua.MessageSecurityModeNone, ua.SecurityPolicyURINone
	if sc != nil {
		mode, policy = sc.SecurityMode(), sc.SecurityPolicyURI()
	}
	f.signed = mode == ua.MessageSecurityModeSign || mode == ua.MessageSecurityModeSignAndEncrypt
	if c, err := uapolicy.LeafCertificate(sess.remoteCertificate); err == nil {
		f.trusted = s.trustedClient(sc, sess, c)
		if len(c.URIs) > 0 {
			f.appURI = c.URIs[0].String()
		}
	}
	// The URL is the client's, the transport that of the channel.
	key := endpointURLKey(sess.obs.snapshot().EndpointURL)
	for _, ep := range s.Endpoints() {
		if endpointURLKey(ep.EndpointURL) == key && ep.SecurityPolicyURI == policy && ep.SecurityMode == mode &&
			s.channelHas(sc, ep.TransportProfileURI) {
			f.endpoints = append(f.endpoints, ep)
		}
	}
	return f
}

// channelHas reports whether profile is the transport of sc. The encodings of
// opc.https share their channels.
func (s *Server) channelHas(sc *uasc.SecureChannel, profile string) bool {
	switch profile {
	case ua.TransportProfileHTTPS, ua.TransportProfileHTTPSJSON:
		return s.hs != nil && s.hs.vc.has(sc)
	case ua.TransportProfileWSSJSON:
		return s.wj != nil && s.wj.vc.has(sc)
	}
	if s.isVirtualChannel(sc) {
		return false
	}
	return (sc != nil && sc.IsWebSocket()) == (profile == ua.TransportProfileWSS)
}

// trustedClient reports whether the session was authenticated with a trusted
// ApplicationInstance Certificate, leaf: the validation of the certificate
// in CreateSession accepted it, and ActivateSession verified the signature
// that proves the possession of its key. On a SecureChannel of its own the
// session has the certificate of the channel ("the Server shall verify that
// this ApplicationInstanceCertificate is the same as the one it used to
// create the SecureChannel", Part 4 §5.7.2.2), which is validated whenever a
// channel is opened and its token renewed; the channel of opc.https has none
// ("shall check application Certificates during the CreateSession /
// ActivateSession handshake", Part 6 §7.4.1).
//
// A certificate that passed with errors suppressed ([WithTrustListValidation])
// is trusted: the trust list check cannot be suppressed (Part 4 §6.1.3 Table
// 100). With [WithInsecureAcceptUntrustedClientCertificates] the server
// accepts every certificate without a validation, so none is trusted.
func (s *Server) trustedClient(sc *uasc.SecureChannel, sess *session, leaf *x509.Certificate) bool {
	if !sess.clientTrusted || sc == nil {
		return false
	}
	if s.isVirtualChannel(sc) {
		return true
	}
	c, err := uapolicy.LeafCertificate(sc.RemoteCertificate())
	return err == nil && bytes.Equal(c.Raw, leaf.Raw)
}

// mandatoryRoles returns the roles a session with the facts f always has.
func (f *roleFacts) mandatoryRoles() []*ua.NodeID {
	roles := []*ua.NodeID{ua.RoleAnonymous.NodeID()}
	if !f.anonymous {
		roles = append(roles, ua.RoleAuthenticatedUser.NodeID())
	}
	if f.trustedApp() {
		roles = append(roles, ua.RoleTrustedApplication.NodeID())
	}
	return roles
}

// mayHave reports whether a session with the facts f may have the role: the
// AuthenticatedUser and TrustedApplication roles need their condition.
func (f *roleFacts) mayHave(role *ua.NodeID) bool {
	switch {
	case role.Equal(ua.RoleAuthenticatedUser.NodeID()):
		return !f.anonymous
	case role.Equal(ua.RoleTrustedApplication.NodeID()):
		return f.trustedApp()
	}
	return true
}

// rolesFor returns the function that grants the session sess its roles when
// it is activated with identity over sc. The function is called with
// sess.rolesMu held.
func (s *Server) rolesFor(sc *uasc.SecureChannel, sess *session, identity ua.IdentityToken) func() {
	// The facts are those of the token that was validated: the RoleMapper
	// gets the same one.
	facts := s.newRoleFacts(sc, sess, identity)
	rm := s.cfg.roleMapper
	if rm == nil {
		rm = DefaultRoleMapper
	}
	mapped := slices.Clone(rm(identity))
	return func() {
		sess.mappedRoles, sess.roleFacts = mapped, facts
		sess.roles = s.grantedRoles(mapped, facts)
		sess.rolesGen.Add(1)
	}
}

// grantedRoles returns the roles of a session with the facts f: those of the
// RoleMapper, then those the managed RoleSet grants, then the mandatory ones,
// each once.
func (s *Server) grantedRoles(mapped []*ua.NodeID, f *roleFacts) []*ua.NodeID {
	roles := slices.Clone(mapped)
	if rs := s.roleSet; rs != nil {
		rs.mu.RLock()
		roles = append(roles, rs.grantedLocked(f)...)
		rs.mu.RUnlock()
	}
	var out []*ua.NodeID
	for _, r := range append(roles, f.mandatoryRoles()...) {
		if r != nil && f.mayHave(r) && !slices.ContainsFunc(out, r.Equal) {
			out = append(out, r)
		}
	}
	return out
}
