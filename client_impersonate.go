// SPDX-License-Identifier: MIT

package opcua

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"reflect"

	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// The change of the identity of a session (Impersonate).
//
// "Clients can change the identity of a user associated with a Session by
// calling the ActivateSession Service. The Server validates the signatures
// provided with the request and then validates the new user identity. If no
// errors occur the Server replaces the user identity for the Session" (Part 4
// §5.7.3.1).

// sessionUser is an identity that Impersonate gives a session.
type sessionUser struct {
	// cfg is the configuration of the session with the new identity.
	cfg *uasc.SessionConfig
	// tokenSource is where the issued tokens of the identity come from, nil
	// without an IssuedTokenSource.
	tokenSource *tokenSource
	// key is the private key of the user certificate, nil without one.
	key crypto.Signer
}

// errUserChanged is the error of an activation that was prepared with an
// identity the session does not have anymore.
var errUserChanged = errors.New("opcua: the identity of the session changed meanwhile")

// errSessionReplaced is the error of Impersonate when the client has another
// session, or none, by the time of the response.
var errSessionReplaced = errors.New("opcua: the client has left the session")

// config is the configuration of the session with the identity user.
func (s *Session) config(user *sessionUser) *uasc.SessionConfig {
	if user == nil {
		return s.cfg
	}
	return user.cfg
}

// source is the source of the issued tokens of the identity user, nil without
// one.
func (s *Session) source(user *sessionUser) *tokenSource {
	if user == nil {
		return s.tokenSource
	}
	return user.tokenSource
}

// lacksEphemeralKey reports whether the session has no ephemeral key of the
// server for the security policy policyURI, "" for none needed. It waits for
// an activation in progress, which brings the next key, as long as ctx
// allows.
func (s *Session) lacksEphemeralKey(ctx context.Context, policyURI string) (bool, error) {
	if policyURI == "" {
		return false, nil
	}
	if err := s.activation.acquire(ctx); err != nil {
		return false, err
	}
	defer s.activation.release()
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	return s.serverEphemeralKey == nil || s.ephemeralKeyPolicy != policyURI, nil
}

// setUser gives the session s the identity user and reports whether it did:
// not if it is no longer the session of the client.
func (c *Client) setUser(s *Session, user *sessionUser) bool {
	c.userMu.Lock()
	defer c.userMu.Unlock()
	if c.Session() != s {
		return false
	}
	s.user.Store(user)
	if user.tokenSource != nil {
		c.startRenewing()
	}
	return true
}

// dropSession takes the session s, which is lost, from the client. The next
// one that a recovery creates gets its identity.
func (c *Client) dropSession(s *Session) {
	c.userMu.Lock()
	defer c.userMu.Unlock()
	c.setSession(nil)
	c.resumeUser = s.user.Load()
}

// adoptSession makes s the session of the client.
func (c *Client) adoptSession(s *Session) {
	c.userMu.Lock()
	defer c.userMu.Unlock()
	c.setSession(s)
	c.resumeUser = nil
}

// lostUser is the identity that Impersonate gave the session the client has
// lost, nil for the one of the configuration.
func (c *Client) lostUser() *sessionUser {
	c.userMu.Lock()
	defer c.userMu.Unlock()
	return c.resumeUser
}

// sourceOf is the source of the issued tokens of a new session with the
// identity user.
func (c *Client) sourceOf(user *sessionUser) *tokenSource {
	if user == nil {
		return c.cfg.tokenSource
	}
	return user.tokenSource
}

// createSessionFor creates a session that is to be activated with the identity
// user.
func (c *Client) createSessionFor(ctx context.Context, user *sessionUser) (*Session, error) {
	if user == nil {
		return c.CreateSession(ctx, c.cfg.session)
	}
	s, err := c.CreateSession(ctx, user.cfg)
	if err != nil {
		return nil, err
	}
	s.user.Store(user)
	return s, nil
}

// Impersonate changes the identity of the user of the client's session with
// an ActivateSession (Part 4 §5.7.3.1). The session, its subscriptions and the
// secure channel stay. The options are those that set the identity of a
// [NewClient]: [AuthAnonymous], [AuthUsername], [AuthCertificate] with
// [AuthPrivateKey] or [AuthPrivateKeySigner], [AuthIssuedToken],
// [AuthIssuedTokenSource] and [AuthPolicyID]. Other options are an error.
//
// The UserTokenPolicy is the first one for the kind of identity among the
// endpoints of the CreateSession response that have the security policy and
// mode of the secure channel, as with [SecurityFromEndpoint], or the one named
// by AuthPolicyID. Impersonate fails with Bad_IdentityTokenRejected, without a
// request, when the server offers none.
//
// The new identity is the one the client activates from then on: for a
// reconnect, also one that has to create a new session, and for the renewal of
// its issued token. A session that the application creates itself has the
// identity of its own configuration.
//
// When the server refuses the new identity, the error is its StatusCode and
// the session keeps the one it has. When there is no usable response, because
// the connection was lost, ctx ended or the request timed out, the client does
// not know which of the two the session has: it handles the connection as lost
// and goes back, in the reconnect, to the identity it had. Impersonate returns
// the error in that case too. Without [AutoReconnect] the client is
// closed then, and one without [Client.Connect] has to close the session
// itself.
//
// A server may interrupt the subscriptions of the session, and evaluates the
// permissions of the monitored items again (Part 4 §5.7.3.1).
func (c *Client) Impersonate(ctx context.Context, auth ...Option) error {
	for {
		s, sc := c.Session(), c.SecureChannel()
		if sc == nil {
			return ua.StatusBadServerNotConnected
		}
		if s == nil {
			return ua.StatusBadSessionIDInvalid
		}
		errs := c.secureChannelErrors()
		from := s.user.Load()
		to, err := c.newSessionUser(sc, s, from, auth)
		if err != nil {
			return err
		}
		err = c.changeUser(ctx, sc, s, errs, from, to)
		// Another Impersonate was faster: from is no longer the identity.
		if !errors.Is(err, errUserChanged) {
			return err
		}
	}
}

// changeUser changes the identity of the session s from one to another.
func (c *Client) changeUser(ctx context.Context, sc *uasc.SecureChannel, s *Session, errs chan error, from, to *sessionUser) error {
	activate := func(act activation) error {
		outcome, err := c.sendActivateSession(ctx, s, act)
		if err == nil {
			return nil
		}
		unanswered := outcome == activationUnanswered && (ctx.Err() != nil || requestLost(err) || notAnswered(err))
		if unanswered || outcome == activationUnknown {
			c.connectionLost("change of the identity", s, errs, err)
		}
		return err
	}

	token, err := c.sessionToken(ctx, to.tokenSource)
	if err != nil {
		return err
	}

	// The secret of the new identity may need an ephemeral key of the server,
	// which the client has none of when the identity so far does without.
	// "If the Client provides a valid ECDHPolicyUri in the ActivateSession
	// request then the Server returns a compatible EphemeralKey" (Part 6
	// §6.8.2): activate the session once more as it is.
	policy := ecdhPolicyFor(sc, to.cfg)
	lacks, err := s.lacksEphemeralKey(ctx, policy)
	if err != nil {
		return err
	}
	if lacks {
		current, err := c.sessionToken(ctx, s.source(from))
		if err != nil {
			return err
		}
		if err := activate(activation{user: from, token: current, renewal: true, keyPolicy: policy}); err != nil {
			return fmt.Errorf("opcua: no ephemeral key for the new identity: %w", err)
		}
	}

	return activate(activation{user: from, to: to, token: token, renewal: true})
}

// newSessionUser is the identity of the options auth for the session s of the
// channel sc, which has the identity from.
func (c *Client) newSessionUser(sc *uasc.SecureChannel, s *Session, from *sessionUser, auth []Option) (*sessionUser, error) {
	opts, want := newConfig(), newConfig()
	opts.logger, want.logger = c.cfg.logger, c.cfg.logger
	for _, opt := range auth {
		if err := opt(opts); err != nil {
			return nil, err
		}
	}
	id, set := opts.session, opts.session.UserIdentityToken
	if set == nil {
		return nil, errors.New("opcua: Impersonate: no identity")
	}
	user := &sessionUser{cfg: new(uasc.SessionConfig), tokenSource: opts.tokenSource}
	switch {
	case opts.sechan.UserPrivateKey != nil:
		user.key = opts.sechan.UserPrivateKey
	case opts.sechan.UserKey != nil:
		user.key = opts.sechan.UserKey
	}
	password := id.AuthPassword

	// What is left is not about the identity.
	id.UserIdentityToken, id.AuthPassword, id.PendingPolicyID = nil, "", ""
	opts.tokenSource, opts.sechan.UserKey, opts.sechan.UserPrivateKey = nil, nil, nil
	if !reflect.DeepEqual(opts, want) {
		return nil, errors.New("opcua: Impersonate: an option that is not about the identity")
	}

	kind, policyID := identityKind(set)
	if kind == ua.UserTokenTypeCertificate && user.key == nil {
		return nil, errors.New("opcua: Impersonate: a user certificate without a private key")
	}
	policy := c.userTokenPolicyFor(sc, s.ServerEndpoints(), kind, policyID)
	if policy == nil {
		return nil, fmt.Errorf("opcua: Impersonate: the server has no UserTokenPolicy for %s: %w", kind, ua.StatusBadIdentityTokenRejected)
	}
	set.SetPolicyID(policy.PolicyID)

	*user.cfg = *s.config(from)
	user.cfg.UserIdentityToken = set
	user.cfg.UserTokenSignature = &ua.SignatureData{}
	user.cfg.AuthPassword = password
	user.cfg.AuthPolicyURI = policy.SecurityPolicyURI
	if user.cfg.AuthPolicyURI == "" {
		user.cfg.AuthPolicyURI = sc.SecurityPolicyURI()
	}
	user.cfg.PendingPolicyID = ""
	if err := checkTokenPolicy(sc, user.cfg); err != nil {
		return nil, err
	}
	return user, nil
}

// identityKind is the type of the UserTokenPolicies for a token and the
// PolicyID the token has.
func identityKind(token ua.IdentityToken) (kind ua.UserTokenType, policyID string) {
	switch t := token.(type) {
	case *ua.AnonymousIdentityToken:
		return ua.UserTokenTypeAnonymous, t.PolicyID
	case *ua.UserNameIdentityToken:
		return ua.UserTokenTypeUserName, t.PolicyID
	case *ua.X509IdentityToken:
		return ua.UserTokenTypeCertificate, t.PolicyID
	default:
		return ua.UserTokenTypeIssuedToken, token.(*ua.IssuedIdentityToken).PolicyID
	}
}

// userTokenPolicyFor is the UserTokenPolicy for a token of the type kind on
// the channel sc among the endpoints of the server, with the PolicyID policyID
// unless that is empty. It is nil without one.
func (c *Client) userTokenPolicyFor(sc *uasc.SecureChannel, endpoints []*ua.EndpointDescription, kind ua.UserTokenType, policyID string) *ua.UserTokenPolicy {
	for _, ep := range endpoints {
		if ep == nil || ep.SecurityPolicyURI != sc.SecurityPolicyURI() || ep.SecurityMode != sc.SecurityMode() {
			continue
		}
		if p := c.cfg.transportProfile; p != "" && ep.TransportProfileURI != "" && ep.TransportProfileURI != p {
			continue
		}
		if policyID == "" {
			if t := selectUserTokenPolicy(ep, kind); t != nil {
				return t
			}
			continue
		}
		for _, t := range ep.UserIdentityTokens {
			if t != nil && t.PolicyID == policyID && t.TokenType == kind {
				return t
			}
		}
	}
	return nil
}
