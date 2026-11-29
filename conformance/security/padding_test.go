// SPDX-License-Identifier: MIT

package security

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
	"github.com/stretchr/testify/require"
)

// TestSecurity_PasswordPadding: "Servers shall reject UserIdentityTokens with
// invalid padding. Administrators shall be able to configure Servers to accept
// UserIdentityTokens with invalid padding" (Part 4 §7.40.2.2).
func TestSecurity_PasswordPadding(t *testing.T) {
	const policy = ua.SecurityPolicyURIBasic256Sha256
	opts := []server.Option{
		server.EnableAuthMode(ua.UserTokenTypeUserName),
		server.WithUsernameValidator(userValidator),
	}
	_, strict := secureServer(t, opts...)
	_, lenient := secureServer(t, append(opts, server.AllowInvalidUserTokenPadding())...)

	for _, tt := range []struct {
		name    string
		url     string
		padding []byte
		want    error
	}{
		{"strict/zero", strict, []byte{0, 0, 0, 0}, nil},
		{"strict/invalid", strict, []byte{4, 4, 4, 4}, ua.StatusBadIdentityTokenInvalid},
		{"lenient/zero", lenient, []byte{0, 0, 0, 0}, nil},
		{"lenient/invalid", lenient, []byte{4, 4, 4, 4}, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ep := endpointFor(t, tt.url, policy, ua.MessageSecurityModeSignAndEncrypt)
			err := activateWithPadding(t, tt.url, ep, "wonderland", tt.padding)
			if tt.want == nil {
				require.NoError(t, err)
				// The option says nothing about the password.
				err = activateWithPadding(t, tt.url, ep, "wrong", tt.padding)
				require.ErrorIs(t, err, ua.StatusBadUserAccessDenied)
				return
			}
			require.ErrorIs(t, err, tt.want)
		})
	}

	// A password of more than 64 bytes is an RsaEncryptedSecret (Part 4
	// §7.40.4), whose padding the option is not about.
	for _, url := range []string{strict, lenient} {
		ep := endpointFor(t, url, policy, ua.MessageSecurityModeSignAndEncrypt)
		_, err := dialClient(t, url, append(secureClientOpts(t, ep, ua.UserTokenTypeUserName),
			opcua.AuthUsername("alice", strings.Repeat("w", 500)))...)
		require.ErrorIs(t, err, ua.StatusBadUserAccessDenied, "decrypted, and not alice's")
	}
}

// activateWithPadding activates a session as alice with the password in the
// legacy format of Part 4 §7.40.2.2, followed by padding.
func activateWithPadding(t *testing.T, url string, ep *ua.EndpointDescription, password string, padding []byte) error {
	t.Helper()
	ctx := context.Background()
	c, err := opcua.NewClient(url, secureClientOpts(t, ep, ua.UserTokenTypeUserName)...)
	require.NoError(t, err)
	require.NoError(t, c.Dial(ctx))
	cleanup.Register(t, func() { _ = c.Close(ctx) })
	sc := c.SecureChannel()

	nonce := make([]byte, 32)
	_, err = rand.Read(nonce)
	require.NoError(t, err)
	var created *ua.CreateSessionResponse
	require.NoError(t, sc.SendRequest(ctx, &ua.CreateSessionRequest{
		ClientDescription: &ua.ApplicationDescription{
			ApplicationURI:  clientAppURI,
			ApplicationName: ua.NewLocalizedText("padding"),
			ApplicationType: ua.ApplicationTypeClient,
		},
		EndpointURL:             url,
		SessionName:             "padding",
		ClientNonce:             nonce,
		ClientCertificate:       pki(t).ClientCert,
		RequestedSessionTimeout: 60_000,
	}, nil, func(r ua.Response) error {
		created = r.(*ua.CreateSessionResponse)
		return nil
	}))

	key, err := uapolicy.CertificatePublicKey(created.ServerCertificate)
	require.NoError(t, err)
	enc, err := uapolicy.AsymmetricKeys(ep.SecurityPolicyURI, nil, key.(*rsa.PublicKey))
	require.NoError(t, err)
	plain := binary.LittleEndian.AppendUint32(nil, uint32(len(password)+len(created.ServerNonce)))
	plain = append(append(append(plain, password...), created.ServerNonce...), padding...)
	secret, err := enc.Encrypt(plain)
	require.NoError(t, err)

	sig, alg, err := sc.NewSessionSignature(created.ServerCertificate, created.ServerNonce)
	require.NoError(t, err)
	return sc.SendRequest(ctx, &ua.ActivateSessionRequest{
		ClientSignature: &ua.SignatureData{Algorithm: alg, Signature: sig},
		UserIdentityToken: ua.NewExtensionObject(&ua.UserNameIdentityToken{
			PolicyID:            userNamePolicyID(t, ep),
			UserName:            "alice",
			Password:            secret,
			EncryptionAlgorithm: enc.EncryptionURI(),
		}),
		UserTokenSignature: &ua.SignatureData{},
	}, created.AuthenticationToken, func(ua.Response) error { return nil })
}

// userNamePolicyID is the PolicyID of the UserName tokens of ep.
func userNamePolicyID(t *testing.T, ep *ua.EndpointDescription) string {
	t.Helper()
	for _, p := range ep.UserIdentityTokens {
		if p.TokenType == ua.UserTokenTypeUserName {
			return p.PolicyID
		}
	}
	t.Fatal("no UserName policy")
	return ""
}
