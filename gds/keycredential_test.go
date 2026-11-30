// SPDX-License-Identifier: MIT

package gds_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/gds"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
)

// TestKeyCredentials: a SecurityAdmin creates a KeyCredential and sets its secret,
// plain inside the encrypted channel and encrypted with the key of
// GetEncryptingKey for an RSA and an ECC SecurityPolicy (OPC 10000-12 §8.6).
func TestKeyCredentials(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	p := pki(t)
	ecc, stranger := p.ECC.Client[testpki.CurveP256], p.ECC.Stranger
	var saved []server.KeyCredential
	_, url := newServer(t, server.PushManagement{TrustList: &ua.TrustListDataType{TrustedCertificates: [][]byte{p.ClientCert, ecc.Cert}}},
		server.ApplicationIdentity(p.ECC.Server[testpki.CurveP256].Cert, p.ECC.Server[testpki.CurveP256].Key),
		server.EnableSecurity(ua.SecurityPolicyURIECCNistP256, ua.MessageSecurityModeSignAndEncrypt),
		server.WithAccessController(server.NewRBACAccessController(nil)), server.WithPubSub(nil),
		server.WithManagedKeyCredentials(func(_ context.Context, creds []server.KeyCredential) error {
			saved = creds
			return nil
		}))
	c, err := dial(t, url, ua.MessageSecurityModeSignAndEncrypt, identity{p.ClientCert, p.ClientKey}, adminUser, adminPass)
	require.NoError(t, err)
	g := gds.New(c)
	_, err = g.CreateKeyCredential(ctx, "c", "urn:r", pubsub.ProfileMQTTUserName, nil)
	require.ErrorIs(t, err, ua.StatusBadInvalidArgument)
	obj, err := g.CreateKeyCredential(ctx, "c", "urn:r", pubsub.ProfileMQTTUserName, []string{"mqtts://broker"})
	require.NoError(t, err)

	k, err := g.GetEncryptingKey(ctx, obj, "", "")
	require.NoError(t, err)
	require.Equal(t, ua.SecurityPolicyURIBasic256Sha256, k.SecurityPolicyURI)
	require.Equal(t, p.ServerCert, k.PublicKey)
	for i, u := range []*gds.KeyCredentialUpdate{
		{},
		{Encrypt: true},
		{Encrypt: true, SecurityPolicyURI: ua.SecurityPolicyURIBasic256Sha256},
		{Encrypt: true, SecurityPolicyURI: ua.SecurityPolicyURIECCNistP256, Certificate: ecc.Cert, Key: ecc.Key},
	} {
		u.CredentialID, u.Secret = "line1", []byte{'s', byte('0' + i)}
		require.NoError(t, g.UpdateKeyCredential(ctx, obj, u), "%+v", u)
		require.Equal(t, "line1", saved[0].CredentialID)
		require.Equal(t, string(u.Secret), saved[0].Secret)
	}
	// Signed by one the server does not trust, and with a key that is none.
	u := &gds.KeyCredentialUpdate{CredentialID: "line1", Secret: []byte("s"), Encrypt: true, SecurityPolicyURI: ua.SecurityPolicyURIECCNistP256, Certificate: stranger.Cert, Key: stranger.Key}
	require.ErrorIs(t, g.UpdateKeyCredential(ctx, obj, u), ua.StatusBadCertificateInvalid)
	u.Key = nil
	require.ErrorIs(t, g.UpdateKeyCredential(ctx, obj, u), errors.ErrInvalidSecurityConfig)
	// The server has another policy than the one asked for.
	u.SecurityPolicyURI = ua.SecurityPolicyURIAes256Sha256RsaPss
	require.ErrorIs(t, g.UpdateKeyCredential(ctx, obj, u), errors.ErrUnsupportedSecurityPolicy)
	require.Equal(t, "s3", saved[0].Secret)
	u.CredentialID = "\x00"
	require.ErrorIs(t, g.UpdateKeyCredential(ctx, obj, u), ua.StatusBadInvalidArgument)

	require.NoError(t, g.DeleteKeyCredential(ctx, obj))
	require.Empty(t, saved)
	require.ErrorIs(t, g.DeleteKeyCredential(ctx, obj), ua.StatusBadNodeIDUnknown)
}

// TestKeyCredentials_Misbehaving: a secret that is to be encrypted is not sent if
// it cannot be.
func TestKeyCredentials_Misbehaving(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	key := out([]byte{}, ua.SecurityPolicyURINone)
	g := gds.New(fakeServer(t, map[uint32]handler{
		id.KeyCredentialConfigurationTypeGetEncryptingKey: func(args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) { return key(args) },
		id.KeyCredentialConfigurationTypeUpdateCredential: func([]*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
			panic("sent")
		},
	}, nil, map[uint32]handler{id.KeyCredentialConfigurationCreateCredential: out("x")}))
	_, err := g.CreateKeyCredential(ctx, "c", "urn:r", "urn:p", []string{"mqtts://broker"})
	require.Error(t, err)
	u := &gds.KeyCredentialUpdate{CredentialID: "u", Secret: []byte("s"), Encrypt: true}
	update := func() error { return g.UpdateKeyCredential(ctx, gds.ServerConfiguration, u) }
	require.ErrorIs(t, update(), errors.ErrUnsupportedSecurityPolicy)
	key = out([]byte("no certificate"), ua.SecurityPolicyURIBasic256Sha256)
	require.Error(t, update())
	key = out(pki(t).ServerCert, ua.SecurityPolicyURIBasic128Rsa15)
	require.ErrorIs(t, update(), errors.ErrObsoleteSecurityPolicy)
	key = out(int32(1))
	require.Error(t, update())
	key = fail(ua.StatusBadUserAccessDenied)
	require.ErrorIs(t, update(), ua.StatusBadUserAccessDenied)
}

// TestEncryptingKey_Encrypt: the nonce has 32 bytes (OPC 10000-4 §7.40.2.3).
func TestEncryptingKey_Encrypt(t *testing.T) {
	t.Parallel()
	p := pki(t)
	k := &gds.EncryptingKey{PublicKey: p.ServerCert, SecurityPolicyURI: ua.SecurityPolicyURIAes256Sha256RsaPss}
	data, thumb, err := k.Encrypt([]byte("s"), nil, nil)
	require.NoError(t, err)
	require.Len(t, thumb, 40)
	s, err := uapolicy.DecryptRSASecret(k.SecurityPolicyURI, p.ServerKey, p.ServerCert, data)
	require.NoError(t, err)
	require.Equal(t, "s", string(s.Secret))
	require.Len(t, s.Nonce, 32)
}
