// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"strconv"
	"time"

	"github.com/otfabric/go-opcua/ua"
)

// The user of an issued token (Part 5 §6.4.3, ClientUserId): "If the
// UserIdentityToken is an IssuedIdentityToken then the ClientUserId shall be
// a string that represents the owner of the token. The best choice for the
// string depends on the type of IssuedIdentityToken." For a JWT it is the
// iss claim concatenated with the sub claim, or the sub claim without an
// iss.
//
// A session moves to another SecureChannel only with a token of "the same
// ClientUserId" (Part 4 §5.7.3.1), and a subscription to another session
// only "on behalf of the same non-ANONYMOUS ClientUserId" (§5.14.7.1). The
// owner of an issued token is known
//
//   - from the IssuedTokenOwner of the application ([WithIssuedTokenOwner]);
//   - without one, from the claims of the token, when the issued token
//     policy says that it is a JWT ([WithIssuedTokenPolicy]).
//
// Without either the server does not know who owns a token: two tokens are
// then of the same user only when they are the same token.

// IssuedTokenOwner returns the owner of an issued token that the
// [IssuedTokenValidator] accepted, the ClientUserId of its session (OPC
// 10000-5 §6.4.3); "" for a token whose owner it does not know. Tokens of
// one user have the same owner, those of two users never: the server moves
// sessions and subscriptions between tokens with the same owner.
type IssuedTokenOwner func(tok *ua.IssuedIdentityToken) string

// WithIssuedTokenOwner sets how the server learns the owner of an issued
// token. It is not needed for JWTs announced as such
// (WithIssuedTokenPolicy(IssuedTokenTypeJWT, ...)), whose owner is their iss
// and sub claims. Without it a session with any other issued token moves to
// another SecureChannel, and its subscriptions to another session, only with
// the very same token.
func WithIssuedTokenOwner(f IssuedTokenOwner) Option {
	return func(s *serverConfig) error {
		s.issuedTokenOwner = f
		return nil
	}
}

// issuedUser is the user of an issued token.
type issuedUser struct {
	// key is the same for two tokens of the same user and differs for those
	// of different users; "" is the same as nothing.
	key string
	// id is the ClientUserId; "" when the server does not know the owner.
	id string
}

// same reports whether u and v are the same user.
func (u issuedUser) same(v issuedUser) bool { return u.key != "" && u.key == v.key }

// issuedUserOf returns the user of identity, an accepted token; nobody for
// one that is no issued token.
func (s *Server) issuedUserOf(ctx context.Context, identity ua.IdentityToken) issuedUser {
	tok, ok := identity.(*ua.IssuedIdentityToken)
	if !ok {
		return issuedUser{}
	}
	if f := s.cfg.issuedTokenOwner; f != nil {
		var owner string
		outside(ctx, func(context.Context) { owner = f(tok) })
		if owner != "" {
			return issuedUser{key: "owner:" + owner, id: owner}
		}
	} else if s.cfg.issuedTokenType == IssuedTokenTypeJWT {
		if c, ok := parseJWTClaims(tok.TokenData); ok && c.Sub != "" {
			// The concatenation alone would not tell the issuer "a" with the
			// subject "bc" from the issuer "ab" with the subject "c".
			return issuedUser{key: "jwt:" + strconv.Itoa(len(c.Iss)) + ":" + c.Iss + c.Sub, id: c.Iss + c.Sub}
		}
	}
	if len(tok.TokenData) == 0 {
		return issuedUser{}
	}
	return issuedUser{key: "token:" + string(tok.TokenData)}
}

// identity returns the user identity token the session was activated with
// and the user of an issued one.
func (s *session) identity() (ua.IdentityToken, issuedUser) {
	s.rolesMu.RLock()
	defer s.rolesMu.RUnlock()
	return s.identityToken, s.issued
}

// hasIdentity reports whether tok is still the user identity token of the
// session, which a new one or the anonymous one (expireIdentities) replaces.
// It is true for nil.
func (s *session) hasIdentity(tok ua.IdentityToken) bool {
	current, _ := s.identity()
	return tok == nil || current == tok
}

// setIdentity sets what identity returns, the identity tok that expires at
// expires (never: the zero time), and grants the roles of it (grant, called
// with rolesMu held).
func (s *session) setIdentity(tok ua.IdentityToken, issued issuedUser, expires time.Time, grant func()) {
	s.rolesMu.Lock()
	defer s.rolesMu.Unlock()
	s.identityToken, s.issued, s.identityExpires = tok, issued, expires
	s.lifeGen.Add(1)
	grant()
}

// clientUserID is the ClientUserId of the session for audit events (Part 5
// §6.4.3).
func (s *session) clientUserID() string {
	tok, issued := s.identity()
	if issued.id != "" {
		return issued.id
	}
	return auditUserID(tok)
}
