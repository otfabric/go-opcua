// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"log/slog"
	"math/big"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/internal/callback"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

func TestIdentityExpiryOptions(t *testing.T) {
	cfg := &serverConfig{}
	require.Error(t, WithIdentityExpiryDelay(-1)(cfg))
	require.NoError(t, WithIdentityExpiryDelay(time.Minute)(cfg))
	require.Equal(t, time.Minute, cfg.identityExpiryDelay)
	require.NoError(t, WithIssuedTokenExpiry(func(*ua.IssuedIdentityToken) time.Time { return time.Time{} })(cfg))
	require.NotNil(t, cfg.issuedTokenExpiry)
}

func TestIdentityExpiry(t *testing.T) {
	t.Parallel()
	srv := newTestServer()
	ctx, now := context.Background(), time.Now()
	issued := func(data []byte) ua.IdentityToken { return &ua.IssuedIdentityToken{TokenData: data} }

	require.True(t, srv.identityExpiry(ctx, &ua.AnonymousIdentityToken{}, now).IsZero())
	require.True(t, srv.identityExpiry(ctx, &ua.UserNameIdentityToken{}, now).IsZero())

	// Without a JWT policy the token data is not looked at.
	require.True(t, srv.identityExpiry(ctx, issued(jwt(`{"exp":1}`)), now).IsZero())
	srv.cfg.issuedTokenType = IssuedTokenTypeJWT
	for claims, want := range map[string]time.Time{
		`{}`:                   {},
		`{"exp":1700000000}`:   time.Unix(1700000000, 0),
		`{"exp":1.7e9}`:        time.Unix(1700000000, 0),
		`{"exp":-5}`:           time.Unix(0, 0),
		`{"exp":1e300}`:        {},
		`{"EXP":1}`:            {},
		`{"exp":"tomorrow"}`:   {},
		`{"exp":253402300800}`: {},
	} {
		require.True(t, want.Equal(srv.identityExpiry(ctx, issued(jwt(claims)), now)), claims)
	}
	require.True(t, srv.identityExpiry(ctx, issued([]byte("opaque")), now).IsZero())

	// The application knows better.
	srv.cfg.issuedTokenExpiry = func(*ua.IssuedIdentityToken) time.Time { return time.Unix(7, 0) }
	require.Equal(t, time.Unix(7, 0), srv.identityExpiry(ctx, issued(jwt(`{"exp":1}`)), now))

	// A certificate.
	_, der := testUserCert(t)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	require.Equal(t, cert.NotAfter, srv.identityExpiry(ctx, &ua.X509IdentityToken{CertificateData: der}, now))
	require.True(t, srv.identityExpiry(ctx, &ua.X509IdentityToken{CertificateData: der}, cert.NotAfter).IsZero(), "accepted although it expired")
	require.True(t, srv.identityExpiry(ctx, &ua.X509IdentityToken{CertificateData: []byte("x")}, now).IsZero())
}

// TestCheckJWT: "the Server shall not accept a token unless the SecureChannel
// has been created with the Certificate identified by this field" (cnf, Part 6
// §6.5.2.3).
//
// Regression: the cnf claim was not looked at.
func TestCheckJWT(t *testing.T) {
	t.Parallel()
	srv := newTestServer()
	_, cert := testUserCert(t)
	_, other := testUserCert(t)
	sum := sha256.Sum256(cert)
	cnf := fmt.Sprintf(`{"cnf":{"x5t#S256":%q}}`, base64.RawURLEncoding.EncodeToString(sum[:]))
	channel := func(cert []byte) *uasc.SecureChannel {
		return uasc.NewCryptoChannel(&uasc.Config{RemoteCertificate: cert})
	}
	tok := func(claims string) *ua.IssuedIdentityToken { return &ua.IssuedIdentityToken{TokenData: jwt(claims)} }

	require.True(t, srv.checkJWT(channel(other), tok(cnf)), "not announced as a JWT")
	srv.cfg.issuedTokenType = IssuedTokenTypeJWT
	require.True(t, srv.checkJWT(channel(cert), tok(cnf)))
	require.True(t, srv.checkJWT(channel(append(append([]byte{}, cert...), other...)), tok(cnf)), "a chain")
	require.True(t, srv.checkJWT(channel(nil), tok(`{}`)))
	require.True(t, srv.checkJWT(nil, &ua.IssuedIdentityToken{TokenData: []byte("opaque")}))
	require.False(t, srv.checkJWT(channel(other), tok(cnf)))
	require.False(t, srv.checkJWT(channel(nil), tok(cnf)))
	require.False(t, srv.checkJWT(nil, tok(cnf)))
	for _, claims := range []string{`{"cnf":1}`, `{"cnf":{}}`, `{"cnf":{"x5t#S256":1}}`, `{"cnf":{"x5t#s256":"x"}}`, `{"exp":"x"}`, `{"exp":null}`} {
		require.False(t, srv.checkJWT(channel(cert), tok(claims)), claims)
	}
}

// expiryServer is a server with an Operator user whose issued token expires
// when the returned function says so, and a session of that user.
func expiryServer(t *testing.T, auth []ua.UserTokenType, opts ...Option) (*Server, *session, *atomic.Int64, func(data string) error) {
	t.Helper()
	var expires atomic.Int64
	expires.Store(time.Now().Add(time.Hour).UnixNano())
	opts = append([]Option{
		EndPoint("localhost", 0),
		InsecureNoSecurity(),
		AllowUsernameOnNone(),
		WithIssuedTokenValidator(func(*ua.IssuedIdentityToken) error { return nil }),
		WithIssuedTokenOwner(func(*ua.IssuedIdentityToken) string { return "alice" }),
		WithIssuedTokenExpiry(func(*ua.IssuedIdentityToken) time.Time { return time.Unix(0, expires.Load()) }),
	}, opts...)
	for _, a := range auth {
		opts = append(opts, EnableAuthMode(a))
	}
	srv, err := New(opts...)
	require.NoError(t, err)
	require.NoError(t, srv.Start(context.Background()))
	cleanup.Register(t, func() { _ = srv.Close() })
	svc, sc := &SessionService{srv: srv}, scNone()
	resp, err := svc.CreateSession(context.Background(), sc, &ua.CreateSessionRequest{
		RequestHeader: reqHeader(), EndpointURL: "opc.tcp://localhost:4840", RequestedSessionTimeout: 60000, ClientNonce: make([]byte, 32),
	}, 1)
	require.NoError(t, err)
	token := resp.(*ua.CreateSessionResponse).AuthenticationToken
	activate := func(data string) error {
		_, err := svc.ActivateSession(context.Background(), sc, &ua.ActivateSessionRequest{
			RequestHeader:     &ua.RequestHeader{AuthenticationToken: token},
			ClientSignature:   &ua.SignatureData{},
			UserIdentityToken: ua.NewExtensionObject(&ua.IssuedIdentityToken{TokenData: []byte(data)}),
		}, 2)
		return err
	}
	require.NoError(t, activate("token"))
	return srv, srv.sb.Session(token), &expires, activate
}

// TestIdentityExpires: "a Server shall invalidate the credentials of the
// Session within a configurable time after the token expires. The Session
// shall stay valid with the Anonymous Role" (Part 4 §7.40.6).
//
// Regression: a session kept the identity of a token that expired.
func TestIdentityExpires(t *testing.T) {
	both := []ua.UserTokenType{ua.UserTokenTypeAnonymous, ua.UserTokenTypeIssuedToken}
	srv, sess, _, activate := expiryServer(t, both,
		WithIdentityExpiryDelay(time.Minute), WithServerDiagnostics(true), WithRoleManagement(RoleManagement{}))
	expires := func() time.Time {
		sess.rolesMu.RLock()
		defer sess.rolesMu.RUnlock()
		return sess.identityExpires
	}
	require.Contains(t, sess.handle().Roles(), ua.RoleAuthenticatedUser.NodeID())

	srv.expireIdentities(expires().Add(time.Minute - 1))
	require.Equal(t, "alice", sess.clientUserID())

	// A new token before the old one expires.
	old := expires()
	require.NoError(t, activate("token2"))
	srv.expireIdentities(old.Add(-1))
	require.Equal(t, "alice", sess.clientUserID())

	srv.expireIdentities(expires().Add(time.Minute))
	require.IsType(t, &ua.AnonymousIdentityToken{}, sess.handle().Identity())
	require.Empty(t, sess.clientUserID())
	require.Equal(t, []*ua.NodeID{ua.RoleAnonymous.NodeID()}, sess.handle().Roles())
	require.True(t, srv.sb.has(sess))
	require.Empty(t, sess.diag.userID)
	require.Equal(t, "Anonymous", sess.diag.authMech)
	require.True(t, expires().IsZero())

	// It happened meanwhile.
	require.False(t, sess.expireIdentity(&ua.AnonymousIdentityToken{}, time.Now(), func() { t.Error("granted") }))
	require.True(t, srv.makeAnonymous(sess, time.Now()))

	// The user comes back.
	require.NoError(t, activate("token3"))
	require.Equal(t, "alice", sess.clientUserID())
	require.Contains(t, sess.handle().Roles(), ua.RoleAuthenticatedUser.NodeID())
}

// TestIdentityExpiresClosesSession: "If the Server does not allow anonymous
// users, it should close the Session" (Part 4 §7.40.6). The server does so on
// its own.
func TestIdentityExpiresClosesSession(t *testing.T) {
	closed := make(chan SessionCloseReason, 1)
	var faults atomic.Int32
	srv, sess, expires, activate := expiryServer(t, []ua.UserTokenType{ua.UserTokenTypeIssuedToken},
		WithSessionObserver(expiryObserver{ch: closed}))
	srv.publishFaulted = func(_ PubReq, st ua.StatusCode) {
		if st == ua.StatusBadSessionClosed {
			faults.Add(1)
		}
	}
	sub, err := createSubscription(srv, &ua.RequestHeader{AuthenticationToken: sess.AuthTokenID})
	require.NoError(t, err)
	srv.queuePublishRequest(sess, PubReq{Channel: scNone()})

	// A token that has expired is refused, and the session stays as it is.
	expires.Store(time.Now().Add(-time.Millisecond).UnixNano())
	require.ErrorIs(t, activate("expired"), ua.StatusBadIdentityTokenRejected)
	require.Equal(t, "alice", sess.clientUserID())

	expires.Store(time.Now().Add(50 * time.Millisecond).UnixNano())
	require.NoError(t, activate("token2"))
	select {
	case r := <-closed:
		require.Equal(t, SessionClosedByServer, r)
	case <-time.After(10 * time.Second):
		t.Fatal("the session was not closed")
	}
	require.False(t, srv.sb.has(sess))
	require.EqualValues(t, 1, faults.Load(), "the Publish request is answered")
	require.ErrorIs(t, activate("token3"), ua.StatusBadSessionIDInvalid)

	// Its subscription is there to be transferred.
	srv.SubscriptionService.Mu.Lock()
	_, kept := srv.SubscriptionService.Subs[sub]
	srv.SubscriptionService.Mu.Unlock()
	require.True(t, kept)
	srv.closeExpired(sess) // it is gone
}

// expiryObserver reports why sessions were closed.
type expiryObserver struct {
	BaseSessionObserver
	ch chan SessionCloseReason
}

func (r expiryObserver) OnSessionClosed(_ SessionInfo, reason SessionCloseReason) { r.ch <- reason }

// TestIdentityExpiresRoleMapperPanics: a session whose roles cannot be mapped
// does not keep those of the user.
func TestIdentityExpiresRoleMapperPanics(t *testing.T) {
	var log strings.Builder
	both := []ua.UserTokenType{ua.UserTokenTypeAnonymous, ua.UserTokenTypeIssuedToken}
	srv, sess, _, _ := expiryServer(t, both, WithRoleMapper(func(tok ua.IdentityToken) []*ua.NodeID {
		if _, ok := tok.(*ua.AnonymousIdentityToken); ok {
			panic("role mapper")
		}
		return nil
	}), SetLogger(slog.New(callback.SyncHandler{Handler: slog.NewTextHandler(&log, nil)})))
	srv.expireIdentities(time.Now().Add(2 * time.Hour))
	require.False(t, srv.sb.has(sess))
	require.Contains(t, log.String(), "role mapper")
}

// TestX509IdentityExpires: the credentials of an X509IdentityToken end with
// its certificate (Part 4 §7.40.5).
func TestX509IdentityExpires(t *testing.T) {
	key, serverCert := testUserCert(t)
	notAfter := time.Now().Add(time.Hour).Truncate(time.Second)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter}
	userCert, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)

	srv := newTestServer()
	srv.cfg.x509UserValidator = func([]byte) error { return nil }
	srv.cfg.certificate = serverCert
	offerTokens(srv, ua.SecurityPolicyURINone, ua.MessageSecurityModeNone, ua.UserTokenTypeAnonymous, ua.UserTokenTypeCertificate)
	srv.endpoints[0].UserIdentityTokens[1].SecurityPolicyURI = ua.SecurityPolicyURIBasic256Sha256
	svc, sc := &SessionService{srv: srv}, scNone()
	resp, err := svc.CreateSession(context.Background(), sc, &ua.CreateSessionRequest{
		RequestHeader: reqHeader(), EndpointURL: "opc.tcp://localhost:4840", RequestedSessionTimeout: 60000, ClientNonce: make([]byte, 32),
	}, 1)
	require.NoError(t, err)
	created := resp.(*ua.CreateSessionResponse)
	client := uasc.NewCryptoChannel(&uasc.Config{SecurityPolicyURI: ua.SecurityPolicyURIBasic256Sha256, UserKey: key})
	sig, alg, err := client.NewUserTokenSignature("", serverCert, created.ServerNonce)
	require.NoError(t, err)
	_, err = svc.ActivateSession(context.Background(), sc, &ua.ActivateSessionRequest{
		RequestHeader:      &ua.RequestHeader{AuthenticationToken: created.AuthenticationToken},
		ClientSignature:    &ua.SignatureData{},
		UserIdentityToken:  ua.NewExtensionObject(&ua.X509IdentityToken{PolicyID: ua.UserTokenTypeCertificate.String(), CertificateData: userCert}),
		UserTokenSignature: &ua.SignatureData{Signature: sig, Algorithm: alg},
	}, 2)
	require.NoError(t, err)
	sess := srv.sb.Session(created.AuthenticationToken)

	srv.expireIdentities(notAfter.Add(-time.Second))
	require.IsType(t, &ua.X509IdentityToken{}, sess.handle().Identity())
	srv.expireIdentities(notAfter)
	require.IsType(t, &ua.AnonymousIdentityToken{}, sess.handle().Identity())
}
