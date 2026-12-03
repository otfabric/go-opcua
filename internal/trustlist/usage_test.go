// SPDX-License-Identifier: MIT

package trustlist

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
)

// Key usages of the tests.
const (
	kuDS     = x509.KeyUsageDigitalSignature
	kuRSA    = x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment | x509.KeyUsageKeyEncipherment | x509.KeyUsageDataEncipherment
	kuCert   = x509.KeyUsageCertSign
	kuCRL    = x509.KeyUsageCRLSign
	kuCA     = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	critical = true
)

var (
	ekuBoth   = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	ekuServer = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	ekuClient = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	ekuCode   = []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}
	ekuAny    = []x509.ExtKeyUsage{x509.ExtKeyUsageAny}
)

// usage are the extensions of a certificate of a test.
type usage struct {
	ku      x509.KeyUsage
	kuCrit  bool
	eku     []x509.ExtKeyUsage
	ekuCrit bool
}

func (u usage) apply(t *testing.T) func(*x509.Certificate) {
	return func(tmpl *x509.Certificate) {
		require.NoError(t, testpki.SetUsage(tmpl, u.ku, u.kuCrit, u.eku, u.ekuCrit))
	}
}

// The shapes of the chains of the tests.
const (
	selfSigned   = iota // a self-signed application instance certificate, trusted
	issued              // an application instance certificate of a trusted CA
	caEntry             // a CA certificate, trusted
	viaIssuer           // an application instance certificate of an issuer CA of a trusted CA
	selfSignedCA        // a self-signed application instance certificate with cA TRUE, trusted
	issuedCA            // an application instance certificate with cA TRUE of a trusted CA
)

// TestCertificateUsage checks the step Certificate Usage of OPC 10000-4 §6.1.3
// Table 100 with the uses of OPC 10000-6 §6.2.2 Table 50 for application
// instance certificates, RSA and ECC, and of RFC 5280 for CA certificates (Table
// 52): a use that a critical extension makes mandatory is refused, the others
// are suppressed and reported.
func TestCertificateUsage(t *testing.T) {
	var (
		useNA    = ua.StatusBadCertificateUseNotAllowed
		issuerNA = ua.StatusBadCertificateIssuerUseNotAllowed
	)
	for _, tc := range []struct {
		name       string
		curve      string // testpki.CurveRSA for RSA
		shape      int
		u          usage
		use        Usage
		want       ua.StatusCode // of the validation
		suppressed ua.StatusCode // of the error suppressed, if any
	}{
		// RSA, self-signed (Table 50: digitalSignature, nonRepudiation,
		// keyEncipherment, dataEncipherment, keyCertSign; serverAuth or
		// clientAuth).
		{"RSA self-signed", curveRSA, selfSigned, usage{kuRSA | kuCert, critical, ekuBoth, false}, UsageApplication, ua.StatusOK, 0},
		{"RSA self-signed, other bits", curveRSA, selfSigned, usage{kuRSA | kuCA | x509.KeyUsageKeyAgreement, critical, ekuBoth, false}, UsageApplication, ua.StatusOK, 0},
		{"RSA self-signed without keyCertSign, critical", curveRSA, selfSigned, usage{kuRSA, critical, ekuBoth, false}, UsageApplication, useNA, 0},
		{"RSA self-signed without keyCertSign, not critical", curveRSA, selfSigned, usage{kuRSA, false, ekuBoth, false}, UsageApplication, ua.StatusOK, useNA},
		{"RSA self-signed without dataEncipherment, critical", curveRSA, selfSigned, usage{kuRSA&^x509.KeyUsageDataEncipherment | kuCert, critical, ekuBoth, false}, UsageApplication, useNA, 0},
		{"RSA self-signed without nonRepudiation, not critical", curveRSA, selfSigned, usage{kuRSA&^x509.KeyUsageContentCommitment | kuCert, false, ekuBoth, false}, UsageApplication, ua.StatusOK, useNA},
		{"RSA self-signed without keyUsage", curveRSA, selfSigned, usage{0, false, ekuBoth, false}, UsageApplication, ua.StatusOK, useNA},
		{"RSA codeSigning, critical", curveRSA, selfSigned, usage{kuRSA | kuCert, critical, ekuCode, critical}, UsageApplication, useNA, 0},
		{"RSA codeSigning, not critical", curveRSA, selfSigned, usage{kuRSA | kuCert, critical, ekuCode, false}, UsageApplication, ua.StatusOK, useNA},
		{"RSA anyExtendedKeyUsage, critical", curveRSA, selfSigned, usage{kuRSA | kuCert, critical, ekuAny, critical}, UsageApplication, ua.StatusOK, 0},
		{"RSA clientAuth, critical", curveRSA, selfSigned, usage{kuRSA | kuCert, critical, ekuClient, critical}, UsageApplication, ua.StatusOK, 0},
		{"RSA without extendedKeyUsage", curveRSA, selfSigned, usage{kuRSA | kuCert, critical, nil, false}, UsageApplication, ua.StatusOK, useNA},
		{"RSA server, serverAuth, critical", curveRSA, selfSigned, usage{kuRSA | kuCert, critical, ekuServer, critical}, UsageServer, ua.StatusOK, 0},
		{"RSA server, clientAuth, critical", curveRSA, selfSigned, usage{kuRSA | kuCert, critical, ekuClient, critical}, UsageServer, useNA, 0},
		{"RSA server, clientAuth, not critical", curveRSA, selfSigned, usage{kuRSA | kuCert, critical, ekuClient, false}, UsageServer, ua.StatusOK, useNA},
		{"RSA self-signed with cA TRUE", curveRSA, selfSignedCA, usage{kuRSA | kuCert, critical, ekuBoth, false}, UsageApplication, ua.StatusOK, 0},
		{"RSA self-signed with cA TRUE without keyCertSign", curveRSA, selfSignedCA, usage{kuRSA | kuCRL, critical, ekuBoth, false}, UsageApplication, useNA, 0},

		// RSA, issued by a CA: no keyCertSign.
		{"RSA issued", curveRSA, issued, usage{kuRSA, critical, ekuBoth, false}, UsageApplication, ua.StatusOK, 0},
		{"RSA issued, digitalSignature only, critical", curveRSA, issued, usage{kuDS, critical, ekuBoth, false}, UsageApplication, useNA, 0},
		{"RSA issued, digitalSignature only, not critical", curveRSA, issued, usage{kuDS, false, ekuBoth, false}, UsageApplication, ua.StatusOK, useNA},

		// ECC (Table 50: digitalSignature; serverAuth and clientAuth are
		// optional). keyEncipherment and dataEncipherment are not asked for.
		{"P-256 self-signed", testpki.CurveP256, selfSigned, usage{kuDS | kuCert, critical, nil, false}, UsageApplication, ua.StatusOK, 0},
		{"P-256 self-signed, codeSigning, critical", testpki.CurveP256, selfSigned, usage{kuDS | kuCert, critical, ekuCode, critical}, UsageServer, ua.StatusOK, 0},
		{"P-256 self-signed without keyCertSign, critical", testpki.CurveP256, selfSigned, usage{kuDS, critical, nil, false}, UsageApplication, useNA, 0},
		{"P-256 issued", testpki.CurveP256, issued, usage{kuDS, critical, nil, false}, UsageApplication, ua.StatusOK, 0},
		{"P-256 issued, keyAgreement only, critical", testpki.CurveP256, issued, usage{x509.KeyUsageKeyAgreement, critical, nil, false}, UsageApplication, useNA, 0},
		{"P-256 issued without keyUsage", testpki.CurveP256, issued, usage{0, false, nil, false}, UsageApplication, ua.StatusOK, useNA},
		{"Ed25519 self-signed", testpki.CurveEd25519, selfSigned, usage{kuDS | kuCert, critical, nil, false}, UsageApplication, ua.StatusOK, 0},
		{"Ed25519 self-signed without digitalSignature, critical", testpki.CurveEd25519, selfSigned, usage{kuCert, critical, nil, false}, UsageApplication, useNA, 0},

		// CA certificates (RFC 5280 §4.2.1.3, §6.1.4 (n)).
		{"CA", testpki.CurveP256, caEntry, usage{kuCA, critical, nil, false}, UsageApplication, ua.StatusOK, 0},
		{"RSA CA", curveRSA, caEntry, usage{kuCA | kuDS, critical, nil, false}, UsageApplication, ua.StatusOK, 0},
		{"CA without keyCertSign, critical", testpki.CurveP256, caEntry, usage{kuCRL | kuDS, critical, nil, false}, UsageApplication, useNA, 0},
		{"CA without keyCertSign, not critical", testpki.CurveP256, caEntry, usage{kuCRL | kuDS, false, nil, false}, UsageApplication, useNA, 0},
		{"CA without cRLSign, critical", testpki.CurveP256, caEntry, usage{kuCert, critical, nil, false}, UsageApplication, useNA, 0},
		{"CA without cRLSign, not critical", testpki.CurveP256, caEntry, usage{kuCert, false, nil, false}, UsageApplication, ua.StatusOK, useNA},
		{"CA without keyUsage", testpki.CurveP256, caEntry, usage{0, false, nil, false}, UsageApplication, ua.StatusOK, useNA},

		// The issuer of a certificate (Bad_CertificateIssuerUseNotAllowed).
		{"issuer", testpki.CurveP256, viaIssuer, usage{kuCA, critical, nil, false}, UsageApplication, ua.StatusOK, 0},
		// crypto/x509 does not build a chain through an issuer whose
		// keyUsage lacks keyCertSign: the step Build Certificate Chain.
		{"issuer without keyCertSign, not critical", testpki.CurveP256, viaIssuer, usage{kuCRL | kuDS, false, nil, false}, UsageApplication, ua.StatusBadCertificateChainIncomplete, 0},
		{"issuer without cRLSign, critical", testpki.CurveP256, viaIssuer, usage{kuCert, critical, nil, false}, UsageApplication, issuerNA, 0},
		{"issuer without keyUsage", testpki.CurveP256, viaIssuer, usage{0, false, nil, false}, UsageApplication, ua.StatusOK, issuerNA},

		// Without the step.
		{"not checked", curveRSA, selfSigned, usage{kuDS, critical, ekuCode, critical}, UsageNone, ua.StatusOK, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			list, leaf := usageChain(t, tc.curve, tc.shape, tc.u)
			for _, suppress := range []bool{true, false} {
				var got []error
				o := Options{
					Usage: tc.use, SuppressUsage: suppress,
					SuppressRevocationUnknown: true, SuppressIssuerRevocationUnknown: true,
					OnSuppressed: func(err error) { got = append(got, err) },
				}
				ok, err := list.VerifyPeer([]*x509.Certificate{leaf}, o)
				want, suppressed := tc.want, tc.suppressed
				if !suppress && suppressed != 0 {
					want, suppressed = suppressed, 0
				}
				if want != ua.StatusOK {
					require.ErrorIs(t, err, want)
					require.False(t, ok)
					continue
				}
				require.NoError(t, err)
				require.True(t, ok)
				var usageErrs []error
				for _, e := range got {
					if errors.Is(e, ua.StatusBadCertificateUseNotAllowed) || errors.Is(e, ua.StatusBadCertificateIssuerUseNotAllowed) {
						usageErrs = append(usageErrs, e)
					}
				}
				if suppressed == 0 {
					require.Empty(t, usageErrs)
				} else {
					require.NotEmpty(t, usageErrs)
					require.ErrorIs(t, usageErrs[0], suppressed)
				}
			}
		})
	}
}

// curveRSA selects an RSA key in usageChain.
const curveRSA = "rsa"

// rsaKeys are made once: RSA keys take long to make.
var (
	rsaKeys    [3]*rsa.PrivateKey
	rsaKeysErr error
	rsaOnce    sync.Once
	rsaNext    atomic.Uint32
)

// rsaKey returns one of three RSA keys, each time the next.
func rsaKey(t *testing.T) crypto.Signer {
	t.Helper()
	rsaOnce.Do(func() {
		for i := range rsaKeys {
			if rsaKeys[i], rsaKeysErr = rsa.GenerateKey(rand.Reader, 2048); rsaKeysErr != nil {
				return
			}
		}
	})
	require.NoError(t, rsaKeysErr)
	return rsaKeys[rsaNext.Add(1)%uint32(len(rsaKeys))]
}

// usageChain returns a trust list and the certificate of the shape with the
// uses u; the CAs it needs have the uses of RFC 5280.
func usageChain(t *testing.T, curve string, shape int, u usage) (*List, *x509.Certificate) {
	t.Helper()
	newCert := func(tmplOf func() *x509.Certificate, issuer *testpki.Identity, change func(*x509.Certificate)) *testpki.Identity {
		tmpl := tmplOf()
		if change != nil {
			change(tmpl)
		}
		key := rsaKey(t)
		if curve != curveRSA {
			k, err := testpki.NewKey(curve)
			require.NoError(t, err)
			key = k
		}
		parent, signer := tmpl, key
		if issuer != nil {
			parent, signer = issuer.X509, issuer.Key
		}
		der, err := uapolicy.CreateCertificate(rand.Reader, tmpl, parent, key.Public(), signer)
		require.NoError(t, err)
		c, err := uapolicy.ParseCertificate(der)
		require.NoError(t, err)
		return &testpki.Identity{Cert: der, Key: key, X509: c}
	}
	appTmpl := func() *x509.Certificate { return testpki.CertTemplate("app", appURI) }
	caTmpl := func() *x509.Certificate {
		tmpl := testpki.CertTemplate("ca", "")
		tmpl.IsCA, tmpl.KeyUsage = true, kuCA
		return tmpl
	}
	var trusted, issuers, crls [][]byte
	var leaf *testpki.Identity
	switch shape {
	case selfSigned, selfSignedCA:
		leaf = newCert(appTmpl, nil, func(c *x509.Certificate) {
			c.IsCA = shape == selfSignedCA
			u.apply(t)(c)
		})
		trusted = [][]byte{leaf.Cert}
	case issued, issuedCA:
		ca := newCert(caTmpl, nil, nil)
		leaf = newCert(appTmpl, ca, func(c *x509.Certificate) {
			c.IsCA = shape == issuedCA
			u.apply(t)(c)
		})
		crl, err := testpki.NewCRL(ca.X509, ca.Key, nil)
		require.NoError(t, err)
		trusted, crls = [][]byte{ca.Cert}, [][]byte{crl}
	case caEntry:
		leaf = newCert(caTmpl, nil, u.apply(t))
		trusted = [][]byte{leaf.Cert}
	case viaIssuer:
		root := newCert(caTmpl, nil, nil)
		inter := newCert(func() *x509.Certificate {
			tmpl := caTmpl()
			tmpl.Subject.CommonName = "intermediate"
			return tmpl
		}, root, u.apply(t))
		leaf = newCert(appTmpl, inter, nil)
		trusted, issuers = [][]byte{root.Cert}, [][]byte{inter.Cert}
	}
	l, sc := New(&ua.TrustListDataType{TrustedCertificates: trusted, IssuerCertificates: issuers, TrustedCrls: crls})
	require.Equal(t, ua.StatusOK, sc)
	return l, leaf.X509
}

// TestCheckUsageSelfIssuer: a chain that repeats its self-signed certificate
// does not check it as its own issuer.
func TestCheckUsageSelfIssuer(t *testing.T) {
	list, leaf := usageChain(t, testpki.CurveP256, selfSigned, usage{kuDS | kuCert, critical, nil, false})
	require.NotNil(t, list)
	suppressed, err := checkUsage([]*x509.Certificate{leaf, leaf}, Options{Usage: UsageApplication}, true)
	require.NoError(t, err)
	require.Empty(t, suppressed)
}

// TestIsCA: the cA flag of a CA certificate (OPC 10000-6 §6.2.4), and of a
// self-signed application instance certificate with one (§6.2.2).
func TestIsCA(t *testing.T) {
	uri := []*url.URL{{Scheme: "urn", Opaque: "x"}}
	require.False(t, IsCA(&x509.Certificate{RawIssuer: []byte{1}, RawSubject: []byte{1}, BasicConstraintsValid: true}))
	require.True(t, IsCA(&x509.Certificate{RawIssuer: []byte{1}, RawSubject: []byte{1}, BasicConstraintsValid: true, IsCA: true}))
	require.True(t, IsCA(&x509.Certificate{RawIssuer: []byte{1}, RawSubject: []byte{2}, BasicConstraintsValid: true, IsCA: true, URIs: uri}))
	_, self := usageChain(t, testpki.CurveP256, selfSignedCA, usage{kuDS | kuCert, critical, nil, false})
	require.False(t, IsCA(self))
}

func TestUsageNames(t *testing.T) {
	require.Equal(t, []string{"digitalSignature", "keyCertSign", "decipherOnly"},
		keyUsageNames(x509.KeyUsageDigitalSignature|x509.KeyUsageCertSign|x509.KeyUsageDecipherOnly))
	require.Equal(t, []string{"serverAuth", "clientAuth"}, extKeyUsageNames(ekuBoth))
}
