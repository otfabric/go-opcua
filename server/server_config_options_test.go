// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/url"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// genTestKeyAndCert returns an RSA private key and self-signed DER certificate
// suitable for server config tests.
func genTestKeyAndCert(t *testing.T) (*rsa.PrivateKey, []byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	appURI, _ := url.Parse("urn:test:server")
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test-server"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment | x509.KeyUsageKeyEncipherment | x509.KeyUsageDataEncipherment,
		URIs:         []*url.URL{appURI},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return key, der
}

func TestServerOption_PrivateKey(t *testing.T) {
	key, _ := genTestKeyAndCert(t)
	srv, err := New(InsecureNoSecurity(), PrivateKey(key))
	require.NoError(t, err)
	require.Equal(t, key, srv.cfg.privateKey)
}

func TestServerOption_Certificate(t *testing.T) {
	_, der := genTestKeyAndCert(t)
	srv, err := New(InsecureNoSecurity(), Certificate(der))
	require.NoError(t, err)
	require.Equal(t, der, srv.cfg.certificate)
	require.Equal(t, "urn:test:server", srv.cfg.applicationURI)
}

func TestServerOption_Certificate_InvalidDER(t *testing.T) {
	_, err := New(InsecureNoSecurity(), Certificate([]byte("not-a-cert")))
	require.Error(t, err)
}

func TestServerOption_ListenOn(t *testing.T) {
	srv, err := New(InsecureNoSecurity(), ListenOn("0.0.0.0:4840"))
	require.NoError(t, err)
	require.Equal(t, "opc.tcp://0.0.0.0:4840", srv.cfg.listenAddr)
}

func TestServerOption_WithUsernameValidator(t *testing.T) {
	called := false
	v := UsernameValidator(func(username, password string) error {
		called = true
		return nil
	})
	srv, err := New(InsecureNoSecurity(), WithUsernameValidator(v))
	require.NoError(t, err)
	require.NotNil(t, srv.cfg.usernameValidator)
	_ = srv.cfg.usernameValidator("u", "p")
	require.True(t, called)
}

func TestServerOption_WithX509UserValidator(t *testing.T) {
	called := false
	v := X509UserValidator(func(certDER []byte) error {
		called = true
		return nil
	})
	srv, err := New(InsecureNoSecurity(), WithX509UserValidator(v))
	require.NoError(t, err)
	require.NotNil(t, srv.cfg.x509UserValidator)
	_ = srv.cfg.x509UserValidator(nil)
	require.True(t, called)
}

func TestServerOption_AllowUsernameOnNone(t *testing.T) {
	srv, err := New(InsecureNoSecurity(), AllowUsernameOnNone())
	require.NoError(t, err)
	require.True(t, srv.cfg.allowUsernameOnNone)
}

func TestServerOption_WithRoleMapper(t *testing.T) {
	called := false
	rm := RoleMapper(func(token ua.IdentityToken) []*ua.NodeID {
		called = true
		return nil
	})
	srv, err := New(InsecureNoSecurity(), WithRoleMapper(rm))
	require.NoError(t, err)
	require.NotNil(t, srv.cfg.roleMapper)
	_ = srv.cfg.roleMapper(nil)
	require.True(t, called)
}

func TestServerOption_WithClientCertificateTrustList(t *testing.T) {
	t.Parallel()
	_, caDER := genTestKeyAndCert(t)
	srv, err := New(InsecureNoSecurity(), WithClientCertificateTrustList(caDER))
	require.NoError(t, err)
	require.NotNil(t, srv.cfg.clientCertificateValidator)

	// Empty client cert is allowed (non-certificate channel).
	require.NoError(t, srv.cfg.clientCertificateValidator(nil))

	// Self-signed leaf not under the CA pool is rejected.
	_, leafDER := genTestKeyAndCert(t)
	require.Error(t, srv.cfg.clientCertificateValidator(leafDER))

	_, err = New(InsecureNoSecurity(), WithClientCertificateTrustList([]byte("not-a-cert")))
	require.Error(t, err)
}

// TestServerOption_WithClientCertificateTrustList_Chain: a client that sends
// its certificate chain (leaf followed by issuers, Part 6 §6.7.2) is accepted
// when the leaf chains to the trust list, and an issuer the client sends
// along does not become a trust anchor.
func TestServerOption_WithClientCertificateTrustList_Chain(t *testing.T) {
	t.Parallel()
	newCA := func(cn string) (*rsa.PrivateKey, *x509.Certificate) {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(2),
			Subject:               pkix.Name{CommonName: cn},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().Add(24 * time.Hour),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		require.NoError(t, err)
		cert, err := x509.ParseCertificate(der)
		require.NoError(t, err)
		return key, cert
	}
	leafOf := func(caKey *rsa.PrivateKey, ca *x509.Certificate) []byte {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		appURI, _ := url.Parse("urn:test:client")
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(3),
			Subject:      pkix.Name{CommonName: "test-client"},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment | x509.KeyUsageKeyEncipherment | x509.KeyUsageDataEncipherment,
			URIs:         []*url.URL{appURI},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
		require.NoError(t, err)
		return der
	}

	caKey, ca := newCA("trusted-ca")
	crl, err := testpki.NewCRL(ca, caKey, nil)
	require.NoError(t, err)
	leaf := leafOf(caKey, ca)
	srv, err := New(InsecureNoSecurity(), WithClientCertificateTrustList(ca.Raw))
	require.NoError(t, err)
	require.ErrorIs(t, srv.cfg.clientCertificateValidator(leaf), ua.StatusBadCertificateRevocationUnknown, "no revocation list")
	// The list the server starts with, and one it gets afterwards.
	list := &ua.TrustListDataType{TrustedCertificates: [][]byte{ca.Raw}, TrustedCrls: [][]byte{crl}}
	require.NoError(t, srv.SetClientTrustList(list))
	require.NoError(t, srv.cfg.clientCertificateValidator(leaf))
	srv, err = New(InsecureNoSecurity(), WithClientTrustList(list))
	require.NoError(t, err)
	validate := srv.cfg.clientCertificateValidator

	require.NoError(t, validate(leaf), "single certificate")
	require.NoError(t, validate(append(append([]byte{}, leaf...), ca.Raw...)), "leaf followed by its CA")

	otherKey, other := newCA("other-ca")
	untrusted := append(leafOf(otherKey, other), other.Raw...)
	require.ErrorIs(t, validate(untrusted), ua.StatusBadCertificateUntrusted, "a CA sent along is not trusted")
	require.ErrorIs(t, validate(append(append([]byte{}, leaf...), 0x30, 0x01)), ua.StatusBadCertificateInvalid, "trailing garbage")
}

func TestServerOption_ECCSignLegacyKeyLength(t *testing.T) {
	srv, err := New(InsecureNoSecurity())
	require.NoError(t, err)
	require.False(t, srv.cfg.eccSignLegacyKeyLength)
	require.False(t, newServerChannelBroker(srv.cfg, "").eccSignLegacyKeyLength)

	srv, err = New(InsecureNoSecurity(), ECCSignLegacyKeyLength())
	require.NoError(t, err)
	require.True(t, srv.cfg.eccSignLegacyKeyLength)
	require.True(t, srv.cb.eccSignLegacyKeyLength, "the channel broker copies it onto each SecureChannel")

	// Start builds the channel broker when the server has none.
	srv, err = New(InsecureNoSecurity(), EndPoint("localhost", 0), ECCSignLegacyKeyLength())
	require.NoError(t, err)
	srv.cb = nil
	require.NoError(t, srv.Start(context.Background()))
	cleanup.Register(t, func() { _ = srv.Close() })
	require.True(t, srv.cb.eccSignLegacyKeyLength)
}
