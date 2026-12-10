// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
	"github.com/otfabric/go-opcua/uasc"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func scNone() *uasc.SecureChannel {
	return uasc.NewCryptoChannel(&uasc.Config{
		SecurityMode:      ua.MessageSecurityModeNone,
		SecurityPolicyURI: ua.SecurityPolicyURINone,
	})
}

// offerTokens gives srv an endpoint of policy and mode that offers the user
// token types types: ActivateSession accepts only those.
func offerTokens(srv *Server, policy string, mode ua.MessageSecurityMode, types ...ua.UserTokenType) {
	ep := &ua.EndpointDescription{
		EndpointURL:         "opc.tcp://localhost:4840",
		SecurityPolicyURI:   policy,
		SecurityMode:        mode,
		TransportProfileURI: ua.TransportProfileUATCP,
	}
	for _, tt := range types {
		ep.UserIdentityTokens = append(ep.UserIdentityTokens, &ua.UserTokenPolicy{PolicyID: tt.String(), TokenType: tt})
	}
	srv.endpoints = append(srv.endpoints, ep)
}

func TestSessionService_CreateSession_TimeoutClamping(t *testing.T) {
	srv := newTestServer()
	srv.endpoints = []*ua.EndpointDescription{{
		EndpointURL: "opc.tcp://localhost:4840/",
	}}
	svc := &SessionService{srv: srv}
	sc := scNone()

	cases := []struct {
		name string
		req  float64
		want float64
	}{
		{"below min", 1, float64(sessionTimeoutDefault / time.Millisecond)},
		{"above max", float64(sessionTimeoutMax/time.Millisecond) + 1, float64(sessionTimeoutDefault / time.Millisecond)},
		{"in range", 5000, 5000},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := &ua.CreateSessionRequest{
				RequestHeader:           reqHeader(),
				EndpointURL:             "opc.tcp://localhost:4840",
				RequestedSessionTimeout: tc.req,
				ClientNonce:             []byte("client-nonce-client-nonce-client-"),
				ClientCertificate:       nil,
			}
			resp, err := svc.CreateSession(context.Background(), sc, req, 1)
			require.NoError(t, err)
			cs := resp.(*ua.CreateSessionResponse)
			assert.Equal(t, tc.want, cs.RevisedSessionTimeout)
			assert.NotEmpty(t, cs.ServerNonce)
			require.Len(t, cs.ServerEndpoints, 1)
		})
	}
}

// TestSessionService_CreateSession_EndpointsForOtherURL: a client that used a
// URL the server does not advertise (another host name for the same server)
// still gets the server's endpoints, so it can verify the one its
// SecureChannel uses; a client that used an advertised URL gets only the
// endpoints of that URL.
func TestSessionService_CreateSession_EndpointsForOtherURL(t *testing.T) {
	srv := newTestServer()
	local := &ua.EndpointDescription{EndpointURL: "opc.tcp://localhost:4840/", SecurityMode: ua.MessageSecurityModeNone}
	localSigned := &ua.EndpointDescription{EndpointURL: "opc.tcp://localhost:4840", SecurityMode: ua.MessageSecurityModeSign}
	other := &ua.EndpointDescription{EndpointURL: "opc.tcp://plant-a:4840", SecurityMode: ua.MessageSecurityModeNone}
	srv.endpoints = []*ua.EndpointDescription{local, localSigned, other}
	svc := &SessionService{srv: srv}

	for _, tc := range []struct {
		url  string
		want []*ua.EndpointDescription
	}{
		{"opc.tcp://localhost:4840", []*ua.EndpointDescription{local, localSigned}},
		{"opc.tcp://plant-a:4840/", []*ua.EndpointDescription{other}},
		{"opc.tcp://host.docker.internal:4840", []*ua.EndpointDescription{local, localSigned, other}},
		{"", []*ua.EndpointDescription{local, localSigned, other}},
	} {
		t.Run(tc.url, func(t *testing.T) {
			resp, err := svc.CreateSession(context.Background(), scNone(), &ua.CreateSessionRequest{
				RequestHeader:           reqHeader(),
				EndpointURL:             tc.url,
				RequestedSessionTimeout: 5000,
				ClientNonce:             make([]byte, 32),
			}, 1)
			require.NoError(t, err)
			require.Equal(t, tc.want, resp.(*ua.CreateSessionResponse).ServerEndpoints)
		})
	}
}

// TestSessionService_CreateSession_ClientCertRejected: over a secured
// channel the client certificate is checked against the trust list. The
// test used a channel without security before; Part 4 §5.7.2.2 tells the
// server to ignore the certificate there (see
// TestSessionService_CreateSession_NoneIgnoresClientCert).
func TestSessionService_CreateSession_ClientCertRejected(t *testing.T) {
	srv := newTestServer()
	srv.cfg.clientCertificateValidator = func([]byte) error {
		return errors.New("untrusted")
	}
	_, cert := testECCIdentity(t, elliptic.P256())
	svc := &SessionService{srv: srv}
	req := &ua.CreateSessionRequest{
		RequestHeader:           reqHeader(),
		EndpointURL:             "opc.tcp://localhost:4840",
		RequestedSessionTimeout: 5000,
		ClientCertificate:       cert,
		ClientDescription:       &ua.ApplicationDescription{ApplicationURI: "urn:otfabric:server:test"},
		ClientNonce:             make([]byte, 32),
	}
	sc := uasc.NewCryptoChannel(&uasc.Config{
		SecurityMode:      ua.MessageSecurityModeSignAndEncrypt,
		SecurityPolicyURI: ua.SecurityPolicyURIBasic256Sha256,
		RemoteCertificate: cert,
	})
	_, err := svc.CreateSession(context.Background(), sc, req, 1)
	require.Equal(t, ua.StatusBadSecurityChecksFailed, err, "Bad_CertificateUntrusted is for the audit (Part 4 §6.1.3 Table 100)")

	// "The Server shall check that the ApplicationUri specified in the
	// clientDescription matches the Client Certificate" (Part 4 §5.7.2.1).
	for _, d := range []*ua.ApplicationDescription{nil, {}, {ApplicationURI: "urn:other"}} {
		req.ClientDescription = d
		_, err = svc.CreateSession(context.Background(), sc, req, 1)
		require.ErrorIs(t, err, ua.StatusBadCertificateURIInvalid)
	}
	req.ClientDescription = &ua.ApplicationDescription{ApplicationURI: "urn:otfabric:server:test"}
	req.ClientCertificate = nil
	_, err = svc.CreateSession(context.Background(), sc, req, 1)
	require.ErrorIs(t, err, ua.StatusBadCertificateURIInvalid)
	// Regression: the session created for the refused request stayed in
	// the broker until its timeout.
	srv.sb.mu.Lock()
	defer srv.sb.mu.Unlock()
	require.Empty(t, srv.sb.s, "no session is kept for a request that was refused")
}

// TestSessionService_CreateSession_NoneIgnoresClientCert: "If the
// securityPolicyUri is None, the Server shall ignore the
// ApplicationInstanceCertificate" (Part 4 §5.7.2.2). A client that sends
// its certificate on such a session (node-opcua does) is not refused by
// the trust list.
func TestSessionService_CreateSession_NoneIgnoresClientCert(t *testing.T) {
	srv := newTestServer()
	called := false
	srv.cfg.clientCertificateValidator = func([]byte) error {
		called = true
		return ua.StatusBadSecurityChecksFailed
	}
	svc := &SessionService{srv: srv}
	resp, err := svc.CreateSession(context.Background(), scNone(), &ua.CreateSessionRequest{
		RequestHeader:           reqHeader(),
		EndpointURL:             "opc.tcp://localhost:4840",
		RequestedSessionTimeout: 5000,
		ClientCertificate:       []byte("not trusted"),
		ClientNonce:             make([]byte, 32),
	}, 1)
	require.NoError(t, err)
	sess := srv.sb.Session(resp.(*ua.CreateSessionResponse).AuthenticationToken)
	require.NotNil(t, sess)
	require.False(t, called, "the trust list is not consulted without security")
	require.Nil(t, sess.handle().ClientCertificate(), "nor is the certificate kept")
}

func TestSessionService_ActivateSession_UnknownAndUsername(t *testing.T) {
	srv := newTestServer()
	accepted := false
	srv.cfg.usernameValidator = func(user, pass string) error {
		if user == "alice" && pass == "secret" {
			accepted = true
			return nil
		}
		return ua.StatusBadUserAccessDenied
	}
	offerTokens(srv, ua.SecurityPolicyURINone, ua.MessageSecurityModeNone, ua.UserTokenTypeUserName)
	svc := &SessionService{srv: srv}
	sc := scNone()

	_, err := svc.ActivateSession(context.Background(), sc, &ua.ActivateSessionRequest{
		RequestHeader: &ua.RequestHeader{
			RequestHandle:       1,
			AuthenticationToken: ua.NewNumericNodeID(0, 99999),
		},
		ClientSignature: &ua.SignatureData{},
	}, 1)
	require.ErrorIs(t, err, ua.StatusBadSessionIDInvalid)

	createResp, err := svc.CreateSession(context.Background(), sc, &ua.CreateSessionRequest{
		RequestHeader:           reqHeader(),
		EndpointURL:             "opc.tcp://localhost:4840",
		RequestedSessionTimeout: 5000,
		ClientNonce:             make([]byte, 32),
	}, 1)
	require.NoError(t, err)
	cs := createResp.(*ua.CreateSessionResponse)

	_, err = svc.ActivateSession(context.Background(), sc, &ua.ActivateSessionRequest{
		RequestHeader: &ua.RequestHeader{
			RequestHandle:       2,
			AuthenticationToken: cs.AuthenticationToken,
		},
		ClientSignature: &ua.SignatureData{},
		UserIdentityToken: ua.NewExtensionObject(&ua.UserNameIdentityToken{
			UserName: "bob",
			Password: []byte("nope"),
		}),
	}, 2)
	require.ErrorIs(t, err, ua.StatusBadUserAccessDenied)

	resp, err := svc.ActivateSession(context.Background(), sc, &ua.ActivateSessionRequest{
		RequestHeader: &ua.RequestHeader{
			RequestHandle:       3,
			AuthenticationToken: cs.AuthenticationToken,
		},
		ClientSignature: &ua.SignatureData{},
		UserIdentityToken: ua.NewExtensionObject(&ua.UserNameIdentityToken{
			UserName: "alice",
			Password: []byte("secret"),
		}),
	}, 3)
	require.NoError(t, err)
	assert.True(t, accepted)
	assert.NotEmpty(t, resp.(*ua.ActivateSessionResponse).ServerNonce)
}

func TestSessionService_CloseSession_ReleasesHistoryCP(t *testing.T) {
	srv := newTestServer()
	released := 0
	srv.historyCPs = newHistoryCPRegistry(func([]byte) { released++ })
	svc := &SessionService{srv: srv}
	sc := scNone()

	// A session that the server does not have.
	_, err := svc.CloseSession(context.Background(), sc, &ua.CloseSessionRequest{
		RequestHeader: &ua.RequestHeader{
			RequestHandle:       1,
			AuthenticationToken: ua.NewNumericNodeID(0, 1),
		},
	}, 1)
	require.ErrorIs(t, err, ua.StatusBadSessionIDInvalid)

	createResp, err := svc.CreateSession(context.Background(), sc, &ua.CreateSessionRequest{
		RequestHeader:           reqHeader(),
		EndpointURL:             "opc.tcp://localhost:4840",
		RequestedSessionTimeout: 5000,
		ClientNonce:             make([]byte, 32),
	}, 1)
	require.NoError(t, err)
	token := createResp.(*ua.CreateSessionResponse).AuthenticationToken
	outer := srv.historyCPs.bind(token.String(), []byte("inner"))

	_, err = svc.CloseSession(context.Background(), sc, &ua.CloseSessionRequest{
		RequestHeader: &ua.RequestHeader{
			RequestHandle:       2,
			AuthenticationToken: token,
		},
		DeleteSubscriptions: true,
	}, 2)
	require.NoError(t, err)
	assert.Equal(t, 1, released)
	_, st := srv.historyCPs.resolve(token.String(), outer)
	assert.Equal(t, ua.StatusBadContinuationPointInvalid, st)
}

func TestSessionService_validateX509UserToken(t *testing.T) {
	srv := newTestServer()
	svc := &SessionService{srv: srv}
	sc := scNone()
	sess := srv.sb.NewSession()
	sess.serverNonce = []byte("server-nonce")

	err := svc.validateX509UserToken(context.Background(), sc, sess, &ua.ActivateSessionRequest{}, &ua.X509IdentityToken{})
	require.ErrorIs(t, err, ua.StatusBadIdentityTokenInvalid)

	err = svc.validateX509UserToken(context.Background(), sc, sess, &ua.ActivateSessionRequest{}, &ua.X509IdentityToken{
		CertificateData: []byte("not-der"),
	})
	require.ErrorIs(t, err, ua.StatusBadIdentityTokenInvalid)

	key, der := testUserCert(t)
	_ = key
	err = svc.validateX509UserToken(context.Background(), sc, sess, &ua.ActivateSessionRequest{}, &ua.X509IdentityToken{
		CertificateData: der,
	})
	require.ErrorIs(t, err, ua.StatusBadIdentityTokenRejected)

	// On a None channel without a token SecurityPolicy there is nothing to
	// prove the key with: the token is rejected even with a validator.
	srv.cfg.x509UserValidator = func([]byte) error { return nil }
	err = svc.validateX509UserToken(context.Background(), sc, sess, &ua.ActivateSessionRequest{}, &ua.X509IdentityToken{
		CertificateData: der,
	})
	require.ErrorIs(t, err, ua.StatusBadIdentityTokenRejected)

	srv.cfg.x509UserValidator = func([]byte) error { return errors.New("nope") }
	err = svc.validateX509UserToken(context.Background(), sc, sess, &ua.ActivateSessionRequest{}, &ua.X509IdentityToken{
		CertificateData: der,
	})
	require.ErrorIs(t, err, ua.StatusBadIdentityTokenRejected)
}

func TestSessionService_validateX509UserToken_Signature(t *testing.T) {
	srv := newTestServer()
	svc := &SessionService{srv: srv}
	serverKey, serverCert := testUserCert(t)
	srv.cfg.certificate = serverCert
	srv.cfg.x509UserValidator = func([]byte) error { return nil }

	userKey, userCert := testUserCert(t)
	nonce := []byte("server-nonce-0123456789abcdef")
	sess := srv.sb.NewSession()
	sess.serverNonce = nonce

	policy := ua.SecurityPolicyURIBasic256Sha256
	srv.endpoints = []*ua.EndpointDescription{{
		EndpointURL: "opc.tcp://localhost:4840",
		UserIdentityTokens: []*ua.UserTokenPolicy{{
			PolicyID:          "x509",
			TokenType:         ua.UserTokenTypeCertificate,
			SecurityPolicyURI: policy,
		}},
	}}

	sc := uasc.NewCryptoChannel(&uasc.Config{
		SecurityMode:      ua.MessageSecurityModeSignAndEncrypt,
		SecurityPolicyURI: policy,
		LocalKey:          serverKey,
		Certificate:       serverCert,
	})

	enc, err := uapolicy.Asymmetric(policy, userKey, &serverKey.PublicKey)
	require.NoError(t, err)
	sig, err := enc.Signature(append(serverCert, nonce...))
	require.NoError(t, err)

	tok := &ua.X509IdentityToken{
		PolicyID:        "x509",
		CertificateData: userCert,
	}
	req := &ua.ActivateSessionRequest{
		UserTokenSignature: &ua.SignatureData{Signature: sig, Algorithm: enc.SignatureURI()},
	}

	require.NoError(t, svc.validateX509UserToken(context.Background(), sc, sess, req, tok))

	// The validator still decides about a token with a valid signature.
	srv.cfg.x509UserValidator = func([]byte) error { return errors.New("nope") }
	require.ErrorIs(t, svc.validateX509UserToken(context.Background(), sc, sess, req, tok), ua.StatusBadIdentityTokenRejected)
	srv.cfg.x509UserValidator = func([]byte) error { return nil }

	// Tampered signature must fail.
	bad := append([]byte(nil), sig...)
	bad[0] ^= 0xff
	req.UserTokenSignature.Signature = bad
	err = svc.validateX509UserToken(context.Background(), sc, sess, req, tok)
	require.ErrorIs(t, err, ua.StatusBadUserSignatureInvalid)

	// Fall back to channel policy when PolicyID is empty.
	tok.PolicyID = ""
	req.UserTokenSignature.Signature = sig
	require.NoError(t, svc.validateX509UserToken(context.Background(), sc, sess, req, tok))

	// Unknown PolicyID keeps the channel policy (still valid).
	tok.PolicyID = "missing"
	require.NoError(t, svc.validateX509UserToken(context.Background(), sc, sess, req, tok))

	// Unsupported token policy URI fails asymmetric setup.
	srv.endpoints[0].UserIdentityTokens[0].PolicyID = "bad-policy"
	srv.endpoints[0].UserIdentityTokens[0].SecurityPolicyURI = "http://example/unsupported"
	tok.PolicyID = "bad-policy"
	err = svc.validateX509UserToken(context.Background(), sc, sess, req, tok)
	require.ErrorIs(t, err, ua.StatusBadIdentityTokenInvalid)

	// A token whose policy resolves to SecurityPolicy#None is rejected: the
	// server only offers certificate tokens under a real SecurityPolicy.
	scNonePol := uasc.NewCryptoChannel(&uasc.Config{
		SecurityMode:      ua.MessageSecurityModeNone,
		SecurityPolicyURI: ua.SecurityPolicyURINone,
	})
	tok.PolicyID = ""
	req.UserTokenSignature.Signature = []byte("ignored")
	require.ErrorIs(t, svc.validateX509UserToken(context.Background(), scNonePol, sess, req, tok), ua.StatusBadIdentityTokenRejected)
	req.UserTokenSignature.Signature = sig

	// Non-RSA user cert fails public-key extraction during signature verify.
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ecTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "ec-user"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	ecDER, err := x509.CreateCertificate(rand.Reader, ecTmpl, ecTmpl, &ecKey.PublicKey, ecKey)
	require.NoError(t, err)
	tok.CertificateData = ecDER
	tok.PolicyID = "x509"
	srv.endpoints[0].UserIdentityTokens[0].PolicyID = "x509"
	srv.endpoints[0].UserIdentityTokens[0].SecurityPolicyURI = policy
	req.UserTokenSignature.Signature = sig
	err = svc.validateX509UserToken(context.Background(), sc, sess, req, tok)
	require.ErrorIs(t, err, ua.StatusBadIdentityTokenInvalid)
}

func testUserCert(t *testing.T) (*rsa.PrivateKey, []byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "user"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return key, der
}

// TestSessionService_CreateSession_ClientNonce: "This number shall have a
// length between 32 and 128 bytes inclusive. The Server shall check the
// length" (Part 4 §5.7.2.2), with Bad_NonceInvalid (§5.7.2.3). Over a
// channel without security a null nonce is accepted (library
// interpretation), but not a short one.
func TestSessionService_CreateSession_ClientNonce(t *testing.T) {
	srv := newTestServer()
	srv.endpoints = []*ua.EndpointDescription{{EndpointURL: "opc.tcp://localhost:4840/"}}
	svc := &SessionService{srv: srv}
	create := func(nonce []byte) ua.StatusCode {
		resp, err := svc.CreateSession(context.Background(), scNone(), &ua.CreateSessionRequest{
			RequestHeader: reqHeader(), EndpointURL: "opc.tcp://localhost:4840", RequestedSessionTimeout: 5000, ClientNonce: nonce,
		}, 1)
		if err != nil {
			var sc ua.StatusCode
			require.ErrorAs(t, err, &sc)
			return sc
		}
		return resp.(*ua.CreateSessionResponse).ResponseHeader.ServiceResult
	}
	for n, want := range map[int]ua.StatusCode{0: ua.StatusOK, 1: ua.StatusBadNonceInvalid, 31: ua.StatusBadNonceInvalid, 32: ua.StatusOK, 128: ua.StatusOK, 129: ua.StatusBadNonceInvalid} {
		require.Equal(t, want, create(make([]byte, n)), "%d bytes", n)
	}
	require.Equal(t, ua.StatusOK, create(nil), "a null nonce over None")

	secure := uasc.NewCryptoChannel(&uasc.Config{SecurityMode: ua.MessageSecurityModeSign, SecurityPolicyURI: ua.SecurityPolicyURIBasic256Sha256})
	for _, n := range []int{0, 31, 129} {
		require.False(t, clientNonceValid(secure, make([]byte, n)), "%d bytes with security", n)
	}
	require.True(t, clientNonceValid(secure, make([]byte, 32)))
	require.True(t, clientNonceValid(nil, nil))
}
