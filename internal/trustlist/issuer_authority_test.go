// SPDX-License-Identifier: MIT

package trustlist

import (
	"crypto/rand"
	"crypto/x509"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
)

// issueP256 issues a certificate of tmpl for a new P-256 key, self-signed
// without an issuer.
func issueP256(t *testing.T, tmpl *x509.Certificate, issuer *testpki.Identity) *testpki.Identity {
	t.Helper()
	key, err := testpki.NewKey(testpki.CurveP256)
	require.NoError(t, err)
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

// TestIssuerAuthorityOfTheTrustList: a certificate of the trust list issues
// certificates only with the authority of a CA (OPC 10000-6 §6.2.2 Table 50,
// §6.2.4 Table 52). A trusted application instance certificate with the cA
// flag TRUE is trusted as itself; IssuerCertificates are no trust anchors.
func TestIssuerAuthorityOfTheTrustList(t *testing.T) {
	appTmpl := testpki.CertTemplate("legacy application", "urn:legacy:application")
	appTmpl.IsCA = true
	appTmpl.KeyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment | x509.KeyUsageCertSign
	app := issueP256(t, appTmpl, nil)
	minted := issueP256(t, testpki.CertTemplate("minted", "urn:other:application"), app)

	rootTmpl := testpki.CertTemplate("root CA", "urn:example:ca") // a CA may have a URI
	rootTmpl.IsCA = true
	rootTmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	rootTmpl.ExtKeyUsage = nil
	root := issueP256(t, rootTmpl, nil)
	interTmpl := testpki.CertTemplate("intermediate CA", "")
	interTmpl.IsCA = true
	interTmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	inter := issueP256(t, interTmpl, root)
	leaf := issueP256(t, testpki.CertTemplate("leaf", "urn:leaf"), inter)

	crl := func(ca *testpki.Identity) []byte {
		der, err := testpki.NewCRL(ca.X509, ca.Key, nil)
		require.NoError(t, err)
		return der
	}
	all := Options{SuppressRevocationUnknown: true, SuppressIssuerRevocationUnknown: true, SuppressUsage: true, Usage: UsageApplication}
	for _, tc := range []struct {
		name    string
		list    *ua.TrustListDataType
		certs   []*x509.Certificate
		opts    Options
		trusted bool
		want    ua.StatusCode
	}{
		{name: "the application as itself", list: &ua.TrustListDataType{TrustedCertificates: [][]byte{app.Cert}},
			certs: []*x509.Certificate{app.X509}, trusted: true},
		{name: "the application as an issuer", list: &ua.TrustListDataType{TrustedCertificates: [][]byte{app.Cert}},
			certs: []*x509.Certificate{minted.X509}, want: ua.StatusBadCertificateIssuerUseNotAllowed},
		{name: "the application as an issuer, everything suppressed", list: &ua.TrustListDataType{TrustedCertificates: [][]byte{app.Cert}},
			certs: []*x509.Certificate{minted.X509}, opts: all, want: ua.StatusBadCertificateIssuerUseNotAllowed},
		{name: "the application as an issuer, untrusted accepted", list: &ua.TrustListDataType{},
			certs: []*x509.Certificate{minted.X509, app.X509}, opts: Options{AcceptUntrusted: true, SuppressRevocationUnknown: true},
			want: ua.StatusBadCertificateIssuerUseNotAllowed},
		{name: "the application as an issuer of the list", list: &ua.TrustListDataType{IssuerCertificates: [][]byte{app.Cert}, TrustedCertificates: [][]byte{minted.Cert}},
			certs: []*x509.Certificate{minted.X509}, want: ua.StatusBadCertificateIssuerUseNotAllowed},
		{name: "a chain of CAs", list: &ua.TrustListDataType{TrustedCertificates: [][]byte{root.Cert}, TrustedCrls: [][]byte{crl(root)},
			IssuerCertificates: [][]byte{inter.Cert}, IssuerCrls: [][]byte{crl(inter)}},
			certs: []*x509.Certificate{leaf.X509}, trusted: true},
		{name: "a chain of CAs presented", list: &ua.TrustListDataType{TrustedCertificates: [][]byte{root.Cert}, TrustedCrls: [][]byte{crl(root), crl(inter)}},
			certs: []*x509.Certificate{leaf.X509, inter.X509}, opts: all, trusted: true},
		{name: "issuers are no trust anchors", list: &ua.TrustListDataType{IssuerCertificates: [][]byte{root.Cert, inter.Cert}, IssuerCrls: [][]byte{crl(root), crl(inter)}},
			certs: []*x509.Certificate{leaf.X509}, want: ua.StatusBadCertificateUntrusted},
		{name: "a trusted intermediate", list: &ua.TrustListDataType{TrustedCertificates: [][]byte{inter.Cert}, TrustedCrls: [][]byte{crl(inter)},
			IssuerCertificates: [][]byte{root.Cert}, IssuerCrls: [][]byte{crl(root)}},
			certs: []*x509.Certificate{leaf.X509}, trusted: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, sc := New(tc.list)
			require.Equal(t, ua.StatusOK, sc)
			trusted, err := l.VerifyPeer(tc.certs, tc.opts)
			if tc.want != ua.StatusOK {
				require.ErrorIs(t, err, tc.want)
				require.False(t, trusted)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.trusted, trusted)
		})
	}
	// The peer is told the StatusCode of the step Certificate Usage (OPC
	// 10000-4 §6.1.3 Table 100).
	require.Equal(t, ua.StatusBadCertificateIssuerUseNotAllowed, ServiceStatus(ua.StatusBadCertificateIssuerUseNotAllowed))
}
