// SPDX-License-Identifier: MIT

package server

import (
	"slices"

	"github.com/otfabric/go-opcua/internal/credentials"
	"github.com/otfabric/go-opcua/ua"
)

// Session is the session a request came in on, as an [AccessController]
// sees it. It is read-only: it reports who the session is, not the secrets
// of the session (the AuthenticationToken, the nonces). A nil *Session is a
// request without a session; its methods return zero values.
type Session struct {
	s *session
}

// handle returns the Session of s, nil for a nil s.
func (s *session) handle() *Session {
	if s == nil {
		return nil
	}
	if s.pub.s != nil {
		return &s.pub
	}
	return &Session{s: s}
}

// internal returns the session of h, nil for a nil h.
func (h *Session) internal() *session {
	if h == nil {
		return nil
	}
	return h.s
}

// ID returns the NodeId of the session (the SessionId of CreateSession).
func (h *Session) ID() *ua.NodeID {
	if h == nil {
		return nil
	}
	return h.s.ID
}

// Identity returns a copy of the user identity token the session was activated
// with; nil before ActivateSession. The session does not keep the password of a
// UserNameIdentityToken: its Password is nil. The [RoleMapper] gets the
// token with the password, decrypted.
func (h *Session) Identity() ua.IdentityToken {
	if h == nil {
		return nil
	}
	tok, _ := h.s.identity()
	return credentials.CloneIdentity(tok)
}

// Roles returns the role NodeIds granted to the session (Part 18 §4.4): those
// of the [RoleMapper] and the managed RoleSet, and those that every session
// with the same authentication has (Part 3 §4.9.1). Anonymous is among them
// for every session, so it does not tell that a session has no user; that is
// what [Session.Identity] does. The slice and its NodeIds are a copy, empty
// before ActivateSession.
func (h *Session) Roles() []*ua.NodeID {
	if h == nil {
		return nil
	}
	return cloneNodeIDs(h.s.currentRoles())
}

// ClientCertificate returns the application instance certificate (DER) the
// client sent in CreateSession; nil without one, and nil on a session with
// SecurityPolicy None, where the server ignores it (Part 4 §5.7.2.2).
func (h *Session) ClientCertificate() []byte {
	if h == nil {
		return nil
	}
	return slices.Clone(h.s.remoteCertificate)
}

// ClientApplicationURI returns the ApplicationUri of the ApplicationDescription
// the client sent with CreateSession (Part 4 §5.7.2), whether or not the
// server keeps diagnostics; "" for a nil Session or a client that sent none.
// Only when [Session.ClientTrusted] reports true does it identify the client
// application: on a channel without security any client may send any
// ApplicationUri.
func (h *Session) ClientApplicationURI() string {
	if h == nil {
		return ""
	}
	return h.s.applicationURI
}

// ClientTrusted reports whether the session was created on a secure channel
// with a SecurityPolicy other than None and the server's trust list or
// [ClientCertificateValidator] accepted the client certificate in
// CreateSession, which carries the ApplicationUri of the client (Part 4
// §5.7.2.1). It is false for a nil Session, on SecurityPolicy None, and with
// [WithInsecureAcceptUntrustedClientCertificates], which validates nothing.
func (h *Session) ClientTrusted() bool {
	if h == nil {
		return false
	}
	return h.s.clientTrusted
}
