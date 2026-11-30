// SPDX-License-Identifier: MIT

package opcua_test

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// nonceServer is a server whose CreateSession and ActivateSession responses have
// the ServerNonces created and activated, and endpoints.
func nonceServer(t *testing.T, p *testpki.PKI, created, activated []byte, endpoints ...*ua.EndpointDescription) (url string, activations, closed *atomic.Int32) {
	t.Helper()
	activations, closed = new(atomic.Int32), new(atomic.Int32)
	_, url = newScriptedServer(t, map[uint16]server.Handler{
		id.CreateSessionRequestEncodingDefaultBinary: func(_ context.Context, sc *uasc.SecureChannel, r ua.Request, _ uint32) (ua.Response, error) {
			req, sig := r.(*ua.CreateSessionRequest), &ua.SignatureData{}
			if sc.SecurityMode() != ua.MessageSecurityModeNone {
				signer := uasc.NewCryptoChannel(&uasc.Config{SecurityPolicyURI: sc.SecurityPolicyURI(), SecurityMode: sc.SecurityMode(),
					Certificate: p.ServerCert, LocalKey: p.ServerKey, RemoteCertificate: req.ClientCertificate})
				var err error
				if sig.Signature, sig.Algorithm, err = signer.NewCreateSessionSignature(req.ClientCertificate, req.ClientNonce, created); err != nil {
					return nil, err
				}
			}
			return &ua.CreateSessionResponse{
				ResponseHeader: okHeader(r), SessionID: ua.NewStringNodeID(0, "session"), AuthenticationToken: ua.NewStringNodeID(0, "token"),
				RevisedSessionTimeout: 60000, ServerNonce: created, ServerCertificate: p.ServerCert, ServerSignature: sig, ServerEndpoints: endpoints,
			}, nil
		},
		id.ActivateSessionRequestEncodingDefaultBinary: func(_ context.Context, _ *uasc.SecureChannel, r ua.Request, _ uint32) (ua.Response, error) {
			activations.Add(1)
			return &ua.ActivateSessionResponse{ResponseHeader: okHeader(r), ServerNonce: activated}, nil
		},
		id.CloseSessionRequestEncodingDefaultBinary: func(_ context.Context, _ *uasc.SecureChannel, r ua.Request, _ uint32) (ua.Response, error) {
			closed.Add(1)
			return &ua.CloseSessionResponse{ResponseHeader: okHeader(r)}, nil
		},
	}, server.ApplicationIdentity(p.ServerCert, p.ServerKey),
		server.EnableSecurity(ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSign))
	return url, activations, closed
}

// TestServerNonceLength: the ServerNonce "shall have a length between 32 and 128
// bytes inclusive. The Client shall check the length" (Part 4 §5.7.2.2,
// §5.7.3.2).
func TestServerNonceLength(t *testing.T) {
	t.Parallel()
	p, err := testpki.Get()
	require.NoError(t, err)
	ctx := context.Background()
	signed := []opcua.Option{
		opcua.SecurityPolicy(ua.SecurityPolicyURIBasic256Sha256), opcua.SecurityMode(ua.MessageSecurityModeSign),
		opcua.RemoteCertificate(p.ServerCert), opcua.Certificate(p.ClientCert), opcua.PrivateKey(p.ClientKey),
		opcua.TrustedCertificates(p.ServerCertX509), opcua.AuthAnonymous(), opcua.SkipNamespaceUpdate(),
	}
	for n, ok := range map[int]bool{0: false, 31: false, 32: true, 128: true, 129: false} {
		t.Run(fmt.Sprintf("CreateSession %d", n), func(t *testing.T) {
			t.Parallel()
			url, activations, closed := nonceServer(t, p, make([]byte, n), make([]byte, 32))
			err := newCovClient(t, url, signed...).Connect(ctx)
			if ok {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, ua.StatusBadNonceInvalid)
			require.Zero(t, activations.Load())
			require.Equal(t, int32(1), closed.Load())
		})
		t.Run(fmt.Sprintf("ActivateSession %d", n), func(t *testing.T) {
			t.Parallel()
			url, _, _ := nonceServer(t, p, make([]byte, 32), make([]byte, n))
			c := newCovClient(t, url, signed...)
			err := c.Connect(ctx)
			if ok {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, ua.StatusBadNonceInvalid)
			require.Nil(t, c.Session())
		})
	}

	// Without security it matters for a token that is protected with it.
	url, activations, _ := nonceServer(t, p, nil, nil)
	c := newCovClient(t, url, opcua.AuthAnonymous(), opcua.SkipNamespaceUpdate())
	require.NoError(t, c.Connect(ctx))
	require.Equal(t, int32(1), activations.Load())
	s, err := c.CreateSession(ctx, &uasc.SessionConfig{UserIdentityToken: &ua.UserNameIdentityToken{UserName: "u"},
		AuthPassword: "p", AuthPolicyURI: ua.SecurityPolicyURIBasic256Sha256})
	require.NoError(t, err)
	require.ErrorIs(t, c.ActivateSession(ctx, s), ua.StatusBadNonceInvalid)
	require.Equal(t, int32(1), activations.Load())
	s, err = c.CreateSession(ctx, &uasc.SessionConfig{UserIdentityToken: &ua.UserNameIdentityToken{UserName: "u"}, AuthPassword: "p"})
	require.NoError(t, err)
	require.NoError(t, c.ActivateSession(ctx, s), "the policy of the token is None")
}

// TestECCTokenWithoutSecurity: "If the SecurityMode is None, SecurityPolicies
// based on ECC or RSA_DH are not allowed and Clients shall not use
// UserTokenPolicies that require encryption with these SecurityPolicies"
// (Part 4 §7.41).
func TestECCTokenWithoutSecurity(t *testing.T) {
	t.Parallel()
	p, err := testpki.Get()
	require.NoError(t, err)
	ctx := context.Background()
	ecc := &ua.UserTokenPolicy{PolicyID: "ecc", TokenType: ua.UserTokenTypeUserName, SecurityPolicyURI: ua.SecurityPolicyURIECCNistP256}
	url, activations, _ := nonceServer(t, p, make([]byte, 32), make([]byte, 32), &ua.EndpointDescription{
		SecurityPolicyURI: ua.SecurityPolicyURINone, SecurityMode: ua.MessageSecurityModeNone, UserIdentityTokens: []*ua.UserTokenPolicy{ecc},
	})
	c := newCovClient(t, url, opcua.AuthAnonymous(), opcua.SkipNamespaceUpdate())
	require.NoError(t, c.Connect(ctx))
	_, err = c.CreateSession(ctx, &uasc.SessionConfig{UserIdentityToken: &ua.IssuedIdentityToken{}, AuthPolicyURI: ua.SecurityPolicyURIECCNistP256})
	require.ErrorIs(t, err, errors.ErrInvalidSecurityConfig)
	require.ErrorIs(t, c.Impersonate(ctx, opcua.AuthUsername("u", "p")), errors.ErrInvalidSecurityConfig)
	require.Equal(t, int32(1), activations.Load())
}
