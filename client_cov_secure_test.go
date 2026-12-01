// SPDX-License-Identifier: MIT

package opcua_test

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// longPassword is one that the legacy format does not hold.
var longPassword = strings.Repeat("0123456789", 30)

// secureCovServer starts a server with a Basic256Sha256 SignAndEncrypt
// endpoint that accepts user "user"/"secret", "long" with longPassword and the
// PKI's user certificate.
func secureCovServer(t *testing.T) (*testpki.PKI, *ua.EndpointDescription, string) {
	t.Helper()
	p, err := testpki.Get()
	require.NoError(t, err)
	_, url := newScriptedServer(t, nil,
		server.Certificate(p.ServerCert),
		server.PrivateKey(p.ServerKey),
		server.EnableSecurity("Basic256Sha256", ua.MessageSecurityModeSignAndEncrypt),
		server.EnableAuthMode(ua.UserTokenTypeUserName),
		server.EnableAuthMode(ua.UserTokenTypeCertificate),
		server.EnableAuthMode(ua.UserTokenTypeIssuedToken),
		server.WithUsernameValidator(func(user, pass string) error {
			if user == "user" && pass == "secret" || user == "long" && pass == longPassword {
				return nil
			}
			return ua.StatusBadUserAccessDenied
		}),
		server.WithX509UserValidator(func(der []byte) error {
			if bytes.Equal(der, p.UserCert) {
				return nil
			}
			return ua.StatusBadIdentityTokenRejected
		}),
	)
	eps, err := opcua.GetEndpoints(context.Background(), url)
	require.NoError(t, err)
	for _, ep := range eps {
		if ep.SecurityPolicyURI == ua.SecurityPolicyURIBasic256Sha256 && ep.SecurityMode == ua.MessageSecurityModeSignAndEncrypt {
			return p, ep, url
		}
	}
	t.Fatal("no Basic256Sha256 endpoint")
	return nil, nil, ""
}

func secureCovOpts(p *testpki.PKI, ep *ua.EndpointDescription, auth ua.UserTokenType, extra ...opcua.Option) []opcua.Option {
	return append([]opcua.Option{
		opcua.SecurityFromEndpoint(ep, auth),
		opcua.Certificate(p.ClientCert),
		opcua.PrivateKey(p.ClientKey),
		opcua.TrustedCertificates(p.ServerCertX509),
	}, extra...)
}

func TestClientCovSecureUserTokens(t *testing.T) {
	t.Parallel()
	p, ep, url := secureCovServer(t)
	ctx := context.Background()

	t.Run("user name", func(t *testing.T) {
		c := connectCovClient(t, url, secureCovOpts(p, ep, ua.UserTokenTypeUserName, opcua.AuthUsername("user", "secret"))...)
		require.Equal(t, ua.SecurityPolicyURIBasic256Sha256, c.SecurityPolicy())
		require.Equal(t, ua.MessageSecurityModeSignAndEncrypt, c.SecurityMode())
		require.True(t, c.ChannelEncrypted())
		_, err := c.ServerStatus(ctx)
		require.NoError(t, err)

		// the configured token is not changed by encrypting the password
		tok, ok := c.TestingConfiguredUserToken().(*ua.UserNameIdentityToken)
		require.True(t, ok)
		require.Empty(t, tok.EncryptionAlgorithm)
	})

	// more than 64 bytes: an RsaEncryptedSecret (Part 4 §7.40.4)
	t.Run("long password", func(t *testing.T) {
		c := connectCovClient(t, url, secureCovOpts(p, ep, ua.UserTokenTypeUserName, opcua.AuthUsername("long", longPassword))...)
		_, err := c.ServerStatus(ctx)
		require.NoError(t, err)
		c = newCovClient(t, url, secureCovOpts(p, ep, ua.UserTokenTypeUserName, opcua.AuthUsername("long", longPassword+"x"))...)
		require.ErrorIs(t, c.Connect(ctx), ua.StatusBadUserAccessDenied)
	})

	t.Run("wrong password", func(t *testing.T) {
		c := newCovClient(t, url, secureCovOpts(p, ep, ua.UserTokenTypeUserName, opcua.AuthUsername("user", "wrong"))...)
		require.ErrorIs(t, c.Connect(ctx), ua.StatusBadUserAccessDenied)
		require.Equal(t, opcua.Closed, c.State())
	})

	t.Run("user certificate", func(t *testing.T) {
		c := connectCovClient(t, url, secureCovOpts(p, ep, ua.UserTokenTypeCertificate,
			opcua.AuthCertificate(p.UserCert), opcua.AuthPrivateKey(p.UserKey))...)
		_, err := c.ServerStatus(ctx)
		require.NoError(t, err)
	})

	t.Run("untrusted user certificate", func(t *testing.T) {
		c := newCovClient(t, url, secureCovOpts(p, ep, ua.UserTokenTypeCertificate,
			opcua.AuthCertificate(p.StrangerCert), opcua.AuthPrivateKey(p.StrangerKey))...)
		require.ErrorIs(t, c.Connect(ctx), ua.StatusBadIdentityTokenRejected)
	})

	t.Run("issued token", func(t *testing.T) {
		// the server has no validator for issued tokens and rejects them
		c := newCovClient(t, url, secureCovOpts(p, ep, ua.UserTokenTypeIssuedToken, opcua.AuthIssuedToken([]byte("token")))...)
		err := c.Connect(ctx)
		require.Error(t, err)
		var sc ua.StatusCode
		require.ErrorAs(t, err, &sc)
		require.Equal(t, opcua.Closed, c.State())
	})
}

func TestClientCovSecureChannelFailures(t *testing.T) {
	t.Parallel()
	p, ep, url := secureCovServer(t)
	ctx := context.Background()

	t.Run("server certificate not trusted", func(t *testing.T) {
		c := newCovClient(t, url,
			opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeAnonymous),
			opcua.Certificate(p.ClientCert),
			opcua.PrivateKey(p.ClientKey),
		)
		err := c.Connect(ctx)
		require.ErrorContains(t, err, "server certificate validation failed")
		require.Nil(t, c.SecureChannel())
		require.Equal(t, opcua.Closed, c.State())
	})

	t.Run("server certificate not trusted over HTTPS", func(t *testing.T) {
		// Without a handshake the certificate of the endpoint is checked
		// when the channel is made, before anything is sent.
		c := newCovClient(t, "opc.https://localhost:1",
			opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeAnonymous),
			opcua.Certificate(p.ClientCert),
			opcua.PrivateKey(p.ClientKey),
		)
		require.ErrorIs(t, c.Connect(ctx), errors.ErrInvalidCertificate)
		require.Nil(t, c.SecureChannel())
	})

	t.Run("server certificate no longer trusted in CreateSession", func(t *testing.T) {
		c := newCovClient(t, url, secureCovOpts(p, ep, ua.UserTokenTypeAnonymous)...)
		require.NoError(t, c.Dial(ctx))
		c.TestingDistrust()
		_, err := c.CreateSession(ctx, c.TestingSessionConfig())
		require.ErrorContains(t, err, "server certificate validation failed")
	})

	t.Run("server without the policy", func(t *testing.T) {
		// a server that only speaks None cannot open the secure channel
		_, plain := newScriptedServer(t, nil)
		c := newCovClient(t, plain, secureCovOpts(p, ep, ua.UserTokenTypeAnonymous)...)
		require.Error(t, c.Connect(ctx))
		require.Nil(t, c.SecureChannel())
		require.Equal(t, opcua.Closed, c.State())
	})
}
