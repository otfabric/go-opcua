// SPDX-License-Identifier: MIT

package uapolicy

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/ua"
)

// issuerCert describes a certificate of the tests of the authority of issuers.
type issuerCert struct {
	ca      bool
	ku      x509.KeyUsage // 0: no keyUsage extension
	eku     []x509.ExtKeyUsage
	uri     string
	rsa     bool
	subject string
}

// make creates the certificate, signed by parent (self-signed without one),
// for a new key or for key.
func (d issuerCert) make(t *testing.T, key crypto.Signer, parent *x509.Certificate, parentKey crypto.Signer) (*x509.Certificate, crypto.Signer) {
	t.Helper()
	if key == nil {
		var err error
		if d.rsa {
			key, err = rsa.GenerateKey(rand.Reader, 2048)
		} else {
			key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		}
		require.NoError(t, err)
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: d.subject},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		BasicConstraintsValid: true, IsCA: d.ca, KeyUsage: d.ku, ExtKeyUsage: d.eku,
	}
	if d.uri != "" {
		u, err := url.Parse(d.uri)
		require.NoError(t, err)
		tmpl.URIs = []*url.URL{u}
	}
	if parent == nil {
		parent, parentKey = tmpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, key.Public(), parentKey)
	require.NoError(t, err)
	c, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return c, key
}

const (
	kuCA     = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	kuECCApp = x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment
	kuRSAApp = kuECCApp | x509.KeyUsageKeyEncipherment | x509.KeyUsageDataEncipherment
	uriApp   = "urn:legacy:application"
	uriOfACA = "urn:example:ca"
)

// TestIssuerAuthority: an issuer needs the authority of a CA, not only the cA
// flag TRUE (OPC 10000-4 §6.1.3 Table 100, OPC 10000-6 §6.2.2 Table 50,
// §6.2.4 Table 52, RFC 5280 §4.2.1.3, §6.1.4).
func TestIssuerAuthority(t *testing.T) {
	both := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	for _, tc := range []struct {
		name string
		cert issuerCert
		why  string // "" when it is a CA
	}{
		{"a CA", issuerCert{ca: true, ku: kuCA | x509.KeyUsageDigitalSignature}, ""},
		{"a CA with a URI", issuerCert{ca: true, ku: kuCA, uri: uriOfACA}, ""},
		{"a CA with serverAuth and clientAuth", issuerCert{ca: true, ku: kuCA, eku: both}, ""},
		{"a CA without keyUsage", issuerCert{ca: true}, ""},
		{"a CA without cRLSign", issuerCert{ca: true, ku: x509.KeyUsageCertSign}, ""},
		{"an RSA CA", issuerCert{ca: true, ku: kuCA, rsa: true}, ""},
		{"not a CA", issuerCert{ku: kuCA}, "cA flag"},
		{"no keyCertSign", issuerCert{ca: true, ku: x509.KeyUsageCRLSign}, "lacks keyCertSign"},
		{"a self-signed ECC application", issuerCert{ca: true, ku: kuECCApp | x509.KeyUsageCertSign, uri: uriApp, eku: both}, "has a URI"},
		{"an application without keyUsage", issuerCert{ca: true, uri: uriApp}, "has a URI"},
		{"a CA with a URI without cRLSign", issuerCert{ca: true, ku: x509.KeyUsageCertSign, uri: uriOfACA}, "has a URI"},
		{"an RSA application", issuerCert{ca: true, ku: kuRSAApp | x509.KeyUsageCertSign, uri: uriApp, rsa: true}, "application key"},
		{"keyEncipherment with the uses of a CA", issuerCert{ca: true, ku: kuCA | x509.KeyUsageKeyEncipherment}, ""},
		{"an RSA application without a URI", issuerCert{ca: true, ku: kuRSAApp | x509.KeyUsageCertSign, rsa: true}, "application key"},
		{"keyAgreement without cRLSign", issuerCert{ca: true, ku: x509.KeyUsageCertSign | x509.KeyUsageKeyAgreement}, "application key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.cert.subject = tc.name
			c, _ := tc.cert.make(t, nil, nil, nil)
			err := issuerAuthority(c)
			if tc.why == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, ua.StatusBadCertificateIssuerUseNotAllowed)
			require.ErrorIs(t, err, errors.ErrInvalidCertificate)
			require.ErrorContains(t, err, tc.why)
		})
	}
}

// TestVerifyIssuerAuthority: a chain runs through issuers with the authority of
// a CA only, whether they are trust anchors or intermediates. An application
// instance certificate with the cA flag TRUE that is trusted is trusted as
// itself.
func TestVerifyIssuerAuthority(t *testing.T) {
	leafOf := func(t *testing.T, parent *x509.Certificate, key crypto.Signer) *x509.Certificate {
		c, _ := issuerCert{subject: "leaf", ku: kuECCApp, uri: "urn:leaf"}.make(t, nil, parent, key)
		return c
	}
	verify := func(certs []*x509.Certificate, anchors ...*x509.Certificate) ([][]*x509.Certificate, error) {
		pool := x509.NewCertPool()
		for _, a := range anchors {
			pool.AddCert(a)
		}
		return VerifyCertificateChains(certs, pool, anchors)
	}

	// A legacy self-signed application instance certificate with the cA flag
	// TRUE (Table 50, backward interoperability).
	app, appKey := issuerCert{subject: "legacy application", ca: true, ku: kuECCApp | x509.KeyUsageCertSign, uri: uriApp}.make(t, nil, nil, nil)
	t.Run("trusted application as itself", func(t *testing.T) {
		chains, err := verify([]*x509.Certificate{app}, app)
		require.NoError(t, err)
		require.Equal(t, [][]*x509.Certificate{{app}}, chains)
	})
	t.Run("trusted application as an issuer", func(t *testing.T) {
		_, err := verify([]*x509.Certificate{leafOf(t, app, appKey)}, app)
		require.ErrorIs(t, err, ua.StatusBadCertificateIssuerUseNotAllowed)
		pool := x509.NewCertPool()
		pool.AddCert(app)
		require.ErrorIs(t, VerifyCertificate([]*x509.Certificate{leafOf(t, app, appKey)}, pool, []*x509.Certificate{app}), ua.StatusBadCertificateIssuerUseNotAllowed)
	})

	root, rootKey := issuerCert{subject: "root", ca: true, ku: kuCA, uri: uriOfACA}.make(t, nil, nil, nil)
	t.Run("a CA with a URI", func(t *testing.T) {
		leaf := leafOf(t, root, rootKey)
		chains, err := verify([]*x509.Certificate{leaf}, root)
		require.NoError(t, err)
		require.Equal(t, [][]*x509.Certificate{{leaf, root}}, chains)
	})
	t.Run("an application certificate with the cA flag TRUE as intermediate", func(t *testing.T) {
		issued, issuedKey := issuerCert{subject: "issued application", ca: true, ku: kuRSAApp | x509.KeyUsageCertSign, uri: uriApp, rsa: true}.make(t, nil, root, rootKey)
		_, err := verify([]*x509.Certificate{leafOf(t, issued, issuedKey), issued}, root)
		require.ErrorIs(t, err, ua.StatusBadCertificateIssuerUseNotAllowed)
	})
	t.Run("an intermediate CA", func(t *testing.T) {
		inter, interKey := issuerCert{subject: "intermediate", ca: true, ku: kuCA}.make(t, nil, root, rootKey)
		leaf := leafOf(t, inter, interKey)
		chains, err := verify([]*x509.Certificate{leaf, inter}, root)
		require.NoError(t, err)
		require.Equal(t, [][]*x509.Certificate{{leaf, inter, root}}, chains)
	})
	t.Run("the chain through a CA of two", func(t *testing.T) {
		// The key of the application is also that of a CA certificate of the
		// same name: the chain through the CA certificate stays.
		ca, _ := issuerCert{subject: "legacy application", ca: true, ku: kuCA}.make(t, appKey, nil, nil)
		leaf := leafOf(t, app, appKey)
		chains, err := verify([]*x509.Certificate{leaf}, app, ca)
		require.NoError(t, err)
		require.Equal(t, [][]*x509.Certificate{{leaf, ca}}, chains)
	})
	t.Run("not verified", func(t *testing.T) {
		_, err := verify([]*x509.Certificate{leafOf(t, root, rootKey)})
		require.Error(t, err)
		require.NotErrorIs(t, err, ua.StatusBadCertificateIssuerUseNotAllowed)
	})
}
