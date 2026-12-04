// SPDX-License-Identifier: MIT

package security

import (
	"context"
	"crypto/x509"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil/conformkit"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// issuerPKI is a legacy application instance certificate with the cA flag
// TRUE, a certificate its key signed, and a root CA with a URI and a
// certificate it issued, for a client and a server.
type issuerPKI struct {
	app, root                  *testpki.Identity
	mintedServer, mintedClient *testpki.Identity
	issuedServer, issuedClient *testpki.Identity
}

func newIssuerPKI(t *testing.T) *issuerPKI {
	t.Helper()
	appTmpl := testpki.CertTemplate("legacy application", "urn:legacy:application")
	appTmpl.IsCA = true
	appTmpl.KeyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment | x509.KeyUsageCertSign
	rootTmpl := testpki.CertTemplate("root CA", "urn:example:ca")
	rootTmpl.IsCA = true
	rootTmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	p := &issuerPKI{app: issueP256(t, appTmpl, nil), root: issueP256(t, rootTmpl, nil)}
	p.mintedServer = issueP256(t, testpki.CertTemplate("minted server", serverAppURI), p.app)
	p.mintedClient = issueP256(t, testpki.CertTemplate("minted client", clientAppURI), p.app)
	p.issuedServer = issueP256(t, testpki.CertTemplate("issued server", serverAppURI), p.root)
	p.issuedClient = issueP256(t, testpki.CertTemplate("issued client", clientAppURI), p.root)
	return p
}

// TestSecurity_IssuerAuthority: the server and the client accept a certificate
// that a CA issued, also a CA with a URI in its subjectAltName, and refuse one
// that a trusted application instance certificate with the cA flag TRUE signed
// (Bad_CertificateIssuerUseNotAllowed, OPC 10000-4 §6.1.3 Table 100, OPC
// 10000-6 §6.2.2 Table 50, §6.2.4 Table 52), whatever validation errors are
// suppressed.
func TestSecurity_IssuerAuthority(t *testing.T) {
	p := newIssuerPKI(t)
	suppress := ua.TrustListValidationOptionsSuppressRevocationStatusUnknown | ua.TrustListValidationOptionsSuppressIssuerRevocationStatusUnknown
	srvID := conformkit.PKI(t).ECC.Server[testpki.CurveP256]

	t.Run("server", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			client *testpki.Identity
			list   *ua.TrustListDataType
			want   ua.StatusCode
		}{
			{"the legacy application as itself", p.app, &ua.TrustListDataType{TrustedCertificates: [][]byte{p.app.Cert}}, ua.StatusOK},
			{"signed by the legacy application", p.mintedClient, &ua.TrustListDataType{TrustedCertificates: [][]byte{p.app.Cert}}, ua.StatusBadCertificateIssuerUseNotAllowed},
			{"issued by a CA with a URI", p.issuedClient, &ua.TrustListDataType{TrustedCertificates: [][]byte{p.root.Cert}}, ua.StatusOK},
		} {
			t.Run(tc.name, func(t *testing.T) {
				_, u := newServer(t,
					server.ApplicationIdentity(srvID.Cert, srvID.Key),
					server.EnableSecurity(ua.SecurityPolicyURIECCNistP256, ua.MessageSecurityModeSignAndEncrypt),
					server.WithClientTrustList(tc.list), server.WithTrustListValidation(suppress),
					// The legacy application has the cA flag TRUE and its revocation
					// is not checked: CAFlagAccept accepts it as itself (Table 50)
					// and gives it no authority to issue.
					server.WithClientCertificateCAFlag(server.CAFlagAccept))
				ep := endpointFor(t, u, ua.SecurityPolicyURIECCNistP256, ua.MessageSecurityModeSignAndEncrypt)
				c, err := dialClient(t, u, opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeAnonymous),
					opcua.Certificate(tc.client.Cert), opcua.PrivateKeySigner(tc.client.Key), opcua.TrustedCertificates(srvID.X509))
				if tc.want != ua.StatusOK {
					require.ErrorIs(t, err, tc.want)
					return
				}
				require.NoError(t, err)
				require.NoError(t, c.Close(context.Background()))
			})
		}
	})

	t.Run("client", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			id   *testpki.Identity
			opts []opcua.Option
			want ua.StatusCode
		}{
			{"signed by a trusted legacy application", p.mintedServer, []opcua.Option{opcua.TrustedCertificates(p.app.X509)}, ua.StatusBadCertificateIssuerUseNotAllowed},
			{"signed by a legacy application of the trust list", p.mintedServer,
				[]opcua.Option{opcua.TrustList(&ua.TrustListDataType{TrustedCertificates: [][]byte{p.app.Cert}}), opcua.TrustListValidation(suppress)},
				ua.StatusBadCertificateIssuerUseNotAllowed},
			{"signed by a legacy application, untrusted", p.mintedServer,
				[]opcua.Option{opcua.InsecureAcceptAnyValidCertificate(), opcua.TrustedCertificates(p.root.X509)},
				ua.StatusBadCertificateIssuerUseNotAllowed},
			{"issued by a trusted CA with a URI", p.issuedServer, []opcua.Option{opcua.TrustedCertificates(p.root.X509)}, ua.StatusOK},
			{"issued by a CA with a URI of the trust list", p.issuedServer,
				[]opcua.Option{opcua.TrustList(&ua.TrustListDataType{TrustedCertificates: [][]byte{p.root.Cert}}), opcua.TrustListValidation(suppress)}, ua.StatusOK},
		} {
			t.Run(tc.name, func(t *testing.T) {
				// The server presents its chain: the certificate and the
				// one that signed it.
				_, u := newServer(t,
					server.ApplicationIdentity(tc.id.Cert, tc.id.Key), server.IssuerCertificates(p.app.Cert),
					server.EnableSecurity(ua.SecurityPolicyURIECCNistP256, ua.MessageSecurityModeSignAndEncrypt))
				ep := endpointFor(t, u, ua.SecurityPolicyURIECCNistP256, ua.MessageSecurityModeSignAndEncrypt)
				c, err := dialClient(t, u, trustClientOpts(t, ep, tc.opts...)...)
				if tc.want != ua.StatusOK {
					require.ErrorIs(t, err, tc.want)
					return
				}
				require.NoError(t, err)
				require.NoError(t, c.Close(context.Background()))
			})
		}
	})
}
