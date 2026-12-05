// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
	"github.com/otfabric/go-opcua/uasc"
)

// The expiration of user identity tokens.
//
// "IssuedIdentityTokens have an expiration time, and a Server shall
// invalidate the credentials of the Session within a configurable time after
// the token expires. The Session shall stay valid with the Anonymous Role. If
// the Server does not allow anonymous users, it should close the Session"
// (Part 4 §7.40.6), and the same for the validity period of an
// X509IdentityToken (§7.40.5).
//
// The server looks for expired tokens when it looks for timed-out sessions
// (reapSessions). A client keeps its identity by activating the session with
// a new token before the old one expires.

// IssuedTokenExpiry returns when an issued token that the
// [IssuedTokenValidator] accepted expires; the zero time for one that does
// not.
type IssuedTokenExpiry func(tok *ua.IssuedIdentityToken) time.Time

// WithIssuedTokenExpiry sets how the server learns when an issued token
// expires. It is not needed for JWTs announced as such
// (WithIssuedTokenPolicy(IssuedTokenTypeJWT, ...)), which have an exp claim.
// Without it any other issued token does not expire.
//
// The server refuses a token that has expired, and takes the identity from a
// session whose token expires (Part 4 §7.40.6): the session goes on as an
// anonymous one, or is closed if its endpoint does not offer the Anonymous
// user token.
func WithIssuedTokenExpiry(f IssuedTokenExpiry) Option {
	return func(s *serverConfig) error {
		s.issuedTokenExpiry = f
		return nil
	}
}

// WithIdentityExpiryDelay sets how long after the expiration of its user
// identity token, an issued token or an X.509 certificate, a session keeps
// the identity: the "configurable time" of Part 4 §7.40.5 and §7.40.6. The
// default is 0: the server takes the identity within a second.
func WithIdentityExpiryDelay(d time.Duration) Option {
	return func(s *serverConfig) error {
		if d < 0 {
			return fmt.Errorf("server: WithIdentityExpiryDelay: negative duration %v", d)
		}
		s.identityExpiryDelay = d
		return nil
	}
}

// identityExpiry returns when the accepted token identity expires, the zero
// time for one that does not. A certificate that has expired was accepted by
// a validator that suppresses the error (Part 4 §6.1.3, Table 100): it does
// not expire again.
func (s *Server) identityExpiry(ctx context.Context, identity ua.IdentityToken, now time.Time) (expires time.Time) {
	switch tok := identity.(type) {
	case *ua.IssuedIdentityToken:
		if f := s.cfg.issuedTokenExpiry; f != nil {
			outside(ctx, func(context.Context) { expires = f(tok) })
			return expires
		}
		if s.cfg.issuedTokenType == IssuedTokenTypeJWT {
			if claims, ok := jwtPayload(tok.TokenData); ok {
				expires, _ = claims.expires()
			}
		}
	case *ua.X509IdentityToken:
		if cert, err := uapolicy.LeafCertificate(tok.CertificateData); err == nil && now.Before(cert.NotAfter) {
			return cert.NotAfter
		}
	}
	return expires
}

// checkJWT checks the claims of an issued token that the server announced as
// a JWT and that its validator accepted (Part 6 §6.5.2.3, Table 56): the
// confirmation claim, which needs the SecureChannel, "the Server shall not
// accept a token unless the SecureChannel has been created with the
// Certificate identified by this field", and the type of the exp claim.
func (s *Server) checkJWT(sc *uasc.SecureChannel, tok *ua.IssuedIdentityToken) bool {
	if s.cfg.issuedTokenType != IssuedTokenTypeJWT {
		return true
	}
	claims, ok := jwtPayload(tok.TokenData)
	if !ok {
		return true // the validator knows what it accepted
	}
	if _, ok := claims.expires(); !ok {
		return false
	}
	raw, ok := claims["cnf"]
	if !ok {
		return true
	}
	var cnf map[string]json.RawMessage
	var thumbprint string
	if json.Unmarshal(raw, &cnf) != nil || json.Unmarshal(cnf["x5t#S256"], &thumbprint) != nil || sc == nil {
		return false
	}
	// "the base64url-encoded SHA-256 thumbprint of the DER encoding of the
	// X.509 certificate" (RFC 8705 §3.1).
	cert, err := uapolicy.LeafCertificate(sc.RemoteCertificate())
	if err != nil {
		return false
	}
	sum := sha256.Sum256(cert.Raw)
	return subtle.ConstantTimeCompare([]byte(thumbprint), []byte(base64.RawURLEncoding.EncodeToString(sum[:]))) == 1
}

// expires returns the exp claim, the zero time without one; false if it is no
// number. A number of seconds since the epoch that no time.Time holds is a
// time that is not reached.
func (c jwtPayloadClaims) expires() (time.Time, bool) {
	raw, ok := c["exp"]
	if !ok {
		return time.Time{}, true
	}
	var exp *float64
	if json.Unmarshal(raw, &exp) != nil || exp == nil {
		return time.Time{}, false
	}
	const year9999 = 253402300799
	if *exp > year9999 {
		return time.Time{}, true
	}
	return time.Unix(int64(max(*exp, 0)), 0), true
}

// expireIdentities takes the identity from the sessions whose user identity
// token expired before now (by more than the configured delay).
func (s *Server) expireIdentities(now time.Time) {
	at := now.Add(-s.cfg.identityExpiryDelay)
	for _, sess := range s.sb.all() {
		if !sess.identityExpired(at) {
			continue
		}
		if !s.tokenOffered(sess.channel.Load(), ua.UserTokenTypeAnonymous) || !s.makeAnonymous(sess, at) {
			s.closeExpired(sess)
		}
	}
}

// makeAnonymous replaces the identity of the session with the anonymous one,
// if it expired at now and the client has not activated the session with a
// new token meanwhile. It returns false if the RoleMapper panics. One that
// ends the goroutine (runtime.Goexit) has the session closed here, as the
// caller does not get to do it: an expired identity keeps no roles.
func (s *Server) makeAnonymous(sess *session, now time.Time) (ok bool) {
	returned := false
	defer func() {
		if r := recover(); r != nil {
			logPanic(s.cfg.logger, "mapping the roles of an anonymous session", r)
			ok = false
		} else if !returned {
			s.cfg.logger.Error("the RoleMapper ended its goroutine (runtime.Goexit) for a session whose identity expired", "session_id", sess.ID)
			s.closeExpired(sess)
		}
	}()
	anonymous := &ua.AnonymousIdentityToken{}
	grant := s.rolesFor(sess.channel.Load(), sess, anonymous)
	if sess.expireIdentity(anonymous, now, grant) {
		s.diag.identityExpired(sess)
		s.cfg.logger.Info("the user identity token of a session expired: the session is anonymous now", "session_id", sess.ID)
		s.reevaluateItems(ofSession(sess))
	}
	returned = true
	return true
}

// closeExpired closes a session that cannot stay as an anonymous one.
func (s *Server) closeExpired(sess *session) {
	s.closeKeepingSubscriptions(sess, slog.LevelInfo, "the user identity token of a session expired: the session is closed")
}

// closeKeepingSubscriptions closes a session. Its subscriptions are kept, as
// those of a session that timed out: the user may transfer them with a new
// token. It logs msg, and reports false if the session was closed already.
func (s *Server) closeKeepingSubscriptions(sess *session, level slog.Level, msg string) bool {
	if s.sb.closeID(sess.ID) == nil {
		return false
	}
	s.cfg.logger.Log(context.Background(), level, msg, "session_id", sess.ID)
	if ss := s.SubscriptionService; ss != nil {
		ss.releasePublishRequests(sess, ua.StatusBadSessionClosed)
	}
	s.sessionRemoved(sess, SessionClosedByServer)
	return true
}

// identityExpired reports whether the user identity token of the session
// expired at now.
func (s *session) identityExpired(now time.Time) bool {
	s.rolesMu.RLock()
	defer s.rolesMu.RUnlock()
	return s.identityExpiredLocked(now)
}

func (s *session) identityExpiredLocked(now time.Time) bool {
	return !s.identityExpires.IsZero() && !now.Before(s.identityExpires)
}

// expireIdentity replaces the identity of the session with the anonymous one
// and its roles (grant), if it expired at now.
func (s *session) expireIdentity(anonymous ua.IdentityToken, now time.Time, grant func()) bool {
	s.rolesMu.Lock()
	defer s.rolesMu.Unlock()
	if !s.identityExpiredLocked(now) {
		return false
	}
	s.identityToken, s.issued, s.identityExpires = anonymous, issuedUser{}, time.Time{}
	s.lifeGen.Add(1)
	grant()
	return true
}

// maxUserHistory is how many users ClientUserIdHistory names.
const maxUserHistory = 16

// identityExpired records that the session is anonymous now.
func (d *serverDiagnostics) identityExpired(sess *session) {
	user, mech := userOf(&ua.AnonymousIdentityToken{})
	sd := &sess.diag
	sd.mu.Lock()
	defer sd.mu.Unlock()
	sd.userHistory = append(sd.userHistory, user)
	sd.userHistory = sd.userHistory[max(0, len(sd.userHistory)-maxUserHistory):]
	sd.userID, sd.authMech = user, mech
	sd.roles = slices.Clone(sess.currentRoles())
}
