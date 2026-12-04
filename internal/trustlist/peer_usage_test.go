// SPDX-License-Identifier: MIT

package trustlist

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
)

// usageErrors returns the errors of the step Certificate Usage in errs.
func usageErrors(errs []error) []error {
	var out []error
	for _, e := range errs {
		if errors.Is(e, ua.StatusBadCertificateUseNotAllowed) || errors.Is(e, ua.StatusBadCertificateIssuerUseNotAllowed) {
			out = append(out, e)
		}
	}
	return out
}

// TestPeerCertificateUsage checks the application instance certificate a
// peer presents (Options.Peer) against each row of OPC 10000-6 §6.2.2 Table
// 50, for RSA and ECC keys, self-signed and issued by a CA, of a Client and
// of a Server, in the step Certificate Usage of OPC 10000-4 §6.1.3 Table 100:
// "This error may be suppressed unless the Certificate indicates that the
// usage is mandatory". A use the SecureChannel makes of the key
// (digitalSignature; RSA keyEncipherment, OPC 10000-6 §6.7.4) is mandatory
// whether the keyUsage is critical or not.
func TestPeerCertificateUsage(t *testing.T) {
	useNA := ua.StatusBadCertificateUseNotAllowed
	// full is the keyUsage Table 50 asks of the key and shape.
	full := func(isRSA, self bool) x509.KeyUsage {
		ku := kuDS
		if isRSA {
			ku = kuRSA
		}
		if self {
			ku |= kuCert
		}
		return ku
	}
	own := func(role Usage) []x509.ExtKeyUsage {
		if role == UsageClient {
			return ekuClient
		}
		return ekuServer
	}
	other := func(role Usage) []x509.ExtKeyUsage {
		if role == UsageClient {
			return ekuServer
		}
		return ekuClient
	}
	type result struct{ want, suppressed ua.StatusCode }
	ok, refused, suppressed := result{ua.StatusOK, 0}, result{useNA, 0}, result{ua.StatusOK, useNA}
	rsaOnly := func(isRSA bool, r result) result {
		if isRSA {
			return r
		}
		return ok
	}
	selfOnly := func(self bool, r result) result {
		if self {
			return r
		}
		return ok
	}
	for _, tc := range []struct {
		name   string
		u      func(isRSA, self bool, role Usage) usage
		expect func(isRSA, self bool) result
	}{
		{"the uses of Table 50",
			func(r, s bool, role Usage) usage { return usage{full(r, s), critical, own(role), false} },
			func(bool, bool) result { return ok }},
		{"the uses of Table 50, critical extendedKeyUsage",
			func(r, s bool, role Usage) usage { return usage{full(r, s), critical, own(role), critical} },
			func(bool, bool) result { return ok }},
		{"serverAuth and clientAuth",
			func(r, s bool, _ Usage) usage { return usage{full(r, s), critical, ekuBoth, critical} },
			func(bool, bool) result { return ok }},
		{"anyExtendedKeyUsage",
			func(r, s bool, _ Usage) usage { return usage{full(r, s), critical, ekuAny, critical} },
			func(bool, bool) result { return ok }},
		{"other keyUsage bits",
			func(r, s bool, role Usage) usage {
				return usage{full(r, s) | x509.KeyUsageKeyAgreement | kuCRL, critical, own(role), false}
			},
			func(bool, bool) result { return ok }},
		{"no keyUsage",
			func(_, _ bool, role Usage) usage { return usage{0, false, own(role), false} },
			func(bool, bool) result { return suppressed }},
		{"without nonRepudiation, critical",
			func(r, s bool, role Usage) usage {
				return usage{full(r, s) &^ x509.KeyUsageContentCommitment, critical, own(role), false}
			},
			func(r, _ bool) result { return rsaOnly(r, refused) }},
		{"without nonRepudiation, not critical",
			func(r, s bool, role Usage) usage {
				return usage{full(r, s) &^ x509.KeyUsageContentCommitment, false, own(role), false}
			},
			func(r, _ bool) result { return rsaOnly(r, suppressed) }},
		{"without dataEncipherment, critical",
			func(r, s bool, role Usage) usage {
				return usage{full(r, s) &^ x509.KeyUsageDataEncipherment, critical, own(role), false}
			},
			func(r, _ bool) result { return rsaOnly(r, refused) }},
		{"without dataEncipherment, not critical",
			func(r, s bool, role Usage) usage {
				return usage{full(r, s) &^ x509.KeyUsageDataEncipherment, false, own(role), false}
			},
			func(r, _ bool) result { return rsaOnly(r, suppressed) }},
		{"without keyEncipherment, not critical",
			func(r, s bool, role Usage) usage {
				return usage{full(r, s) &^ x509.KeyUsageKeyEncipherment, false, own(role), false}
			},
			func(r, _ bool) result { return rsaOnly(r, refused) }},
		{"without digitalSignature, not critical",
			func(r, s bool, role Usage) usage {
				return usage{full(r, s)&^kuDS | x509.KeyUsageKeyAgreement, false, own(role), false}
			},
			func(bool, bool) result { return refused }},
		{"without keyCertSign, critical",
			func(r, s bool, role Usage) usage { return usage{full(r, s) &^ kuCert, critical, own(role), false} },
			func(_, s bool) result { return selfOnly(s, refused) }},
		{"without keyCertSign, not critical",
			func(r, s bool, role Usage) usage { return usage{full(r, s) &^ kuCert, false, own(role), false} },
			func(_, s bool) result { return selfOnly(s, suppressed) }},
		{"extendedKeyUsage of the other role, critical",
			func(r, s bool, role Usage) usage { return usage{full(r, s), critical, other(role), critical} },
			func(r, _ bool) result { return rsaOnly(r, refused) }},
		{"extendedKeyUsage of the other role, not critical",
			func(r, s bool, role Usage) usage { return usage{full(r, s), critical, other(role), false} },
			func(r, _ bool) result { return rsaOnly(r, suppressed) }},
		{"no extendedKeyUsage",
			func(r, s bool, _ Usage) usage { return usage{full(r, s), critical, nil, false} },
			func(r, _ bool) result { return rsaOnly(r, suppressed) }},
	} {
		for _, curve := range []string{curveRSA, testpki.CurveP256, testpki.CurveEd25519} {
			for _, shape := range []int{selfSigned, issued} {
				for _, role := range []Usage{UsageClient, UsageServer} {
					isRSA, self := curve == curveRSA, shape == selfSigned
					name := fmt.Sprintf("%s/%s/self-signed=%v/role=%d", tc.name, curve, self, role)
					t.Run(name, func(t *testing.T) {
						list, leaf := usageChain(t, curve, shape, tc.u(isRSA, self, role))
						exp := tc.expect(isRSA, self)
						for _, suppress := range []bool{true, false} {
							var got []error
							trusted, err := list.VerifyPeer([]*x509.Certificate{leaf}, Options{
								Peer: true, Usage: role, SuppressUsage: suppress,
								OnSuppressed: func(err error) { got = append(got, err) },
							})
							want, sup := exp.want, exp.suppressed
							if !suppress && sup != 0 {
								want, sup = sup, 0
							}
							if want != ua.StatusOK {
								require.ErrorIs(t, err, want, "suppress %v", suppress)
								require.False(t, trusted)
								continue
							}
							require.NoError(t, err, "suppress %v", suppress)
							require.True(t, trusted)
							if sup == 0 {
								require.Empty(t, usageErrors(got))
							} else {
								require.NotEmpty(t, usageErrors(got))
								require.ErrorIs(t, usageErrors(got)[0], sup)
							}
						}
					})
				}
			}
		}
	}
}

// TestPeerCAFlag: an application instance certificate with the cA flag TRUE
// "shall be accepted to ensure backward interoperability [...] if revocation
// checks are enabled. If revocation checks are disabled then a Certificate
// with the cA flag set to TRUE should not be accepted. It should be possible
// to disable backward interoperability in configuration" (OPC 10000-6 §6.2.2
// Table 50).
func TestPeerCAFlag(t *testing.T) {
	useNA := ua.StatusBadCertificateUseNotAllowed
	for _, shape := range []int{selfSigned, selfSignedCA, issued, issuedCA} {
		for _, curve := range []string{curveRSA, testpki.CurveP256} {
			isRSA := curve == curveRSA
			ku := kuDS
			if isRSA {
				ku = kuRSA
			}
			if shape == selfSigned || shape == selfSignedCA {
				ku |= kuCert
			}
			list, leaf := usageChain(t, curve, shape, usage{ku, critical, ekuBoth, false})
			flagged := shape == selfSignedCA || shape == issuedCA
			require.Equal(t, flagged, HasCAFlag(leaf))
			for _, policy := range []CAFlag{CAFlagAcceptWithRevocation, CAFlagAccept, CAFlagRefuse} {
				for _, revocation := range []bool{true, false} {
					t.Run(fmt.Sprintf("shape=%d/%s/policy=%d/revocation=%v", shape, curve, policy, revocation), func(t *testing.T) {
						o := Options{Peer: true, Usage: UsageServer, CAFlag: policy, SuppressRevocationUnknown: !revocation}
						_, err := list.VerifyPeer([]*x509.Certificate{leaf}, o)
						switch {
						case !flagged:
							require.NoError(t, err)
						case policy == CAFlagRefuse:
							require.ErrorIs(t, err, useNA)
							require.ErrorContains(t, err, "backward interoperability is disabled")
						case policy == CAFlagAcceptWithRevocation && !revocation:
							require.ErrorIs(t, err, useNA)
							require.ErrorContains(t, err, "revocation is not checked")
						default:
							require.NoError(t, err)
						}
						// CheckChains has no revocation lists.
						err = CheckChains([][]*x509.Certificate{{leaf}}, o)
						if flagged && policy != CAFlagAccept {
							require.ErrorIs(t, err, useNA)
						} else if shape == selfSigned || shape == selfSignedCA {
							require.NoError(t, err)
						}
					})
				}
			}
		}
	}

	// Not a peer: the cA flag is that of a CA certificate in a trust list
	// (OPC 10000-12 §7.8.2.5), checked as before.
	list, leaf := usageChain(t, testpki.CurveP256, selfSignedCA, usage{kuDS | kuCert, critical, nil, false})
	_, err := list.VerifyPeer([]*x509.Certificate{leaf}, Options{Usage: UsageApplication, CAFlag: CAFlagRefuse, SuppressRevocationUnknown: true})
	require.NoError(t, err)
}

// selfSignedApp makes a self-signed application instance certificate of key
// with the cA flag ca and the uses Table 50 asks of it (keyCertSign, no
// cRLSign): it may sign itself, but has not the authority of a CA.
func selfSignedApp(t *testing.T, key crypto.Signer, cn, uri string, ca bool) *testpki.Identity {
	t.Helper()
	tmpl := testpki.CertTemplate(cn, uri)
	tmpl.IsCA = ca
	tmpl.KeyUsage = kuDS | kuCert
	der, err := uapolicy.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	require.NoError(t, err)
	c, err := uapolicy.ParseCertificate(der)
	require.NoError(t, err)
	return &testpki.Identity{Cert: der, Key: key, X509: c}
}

// issueApp issues an application instance certificate of a new P-256 key
// with issuer, with the uses of an application (no cRLSign).
func issueApp(t *testing.T, cn, uri string, ca bool, issuer *testpki.Identity) *testpki.Identity {
	t.Helper()
	key, err := testpki.NewKey(testpki.CurveP256)
	require.NoError(t, err)
	tmpl := testpki.CertTemplate(cn, uri)
	tmpl.IsCA = ca
	tmpl.KeyUsage = kuDS | kuCert
	der, err := uapolicy.CreateCertificate(rand.Reader, tmpl, issuer.X509, key.Public(), issuer.Key)
	require.NoError(t, err)
	c, err := uapolicy.ParseCertificate(der)
	require.NoError(t, err)
	return &testpki.Identity{Cert: der, Key: key, X509: c}
}

// TestApplicationCertificateIsNoIssuer: accepting an application instance
// certificate with the cA flag TRUE never makes it a trusted issuer. A
// certificate that it signs is refused with Bad_CertificateIssuerUseNotAllowed,
// whatever the options: its use is Application, not CA (OPC 10000-4 §6.1.3
// Table 100, Certificate Usage).
func TestApplicationCertificateIsNoIssuer(t *testing.T) {
	issuerNA := ua.StatusBadCertificateIssuerUseNotAllowed
	key, err := testpki.NewKey(testpki.CurveP256)
	require.NoError(t, err)
	app := selfSignedApp(t, key, "legacy app", "urn:legacy:app", true)
	minted := issueApp(t, "minted", "urn:minted:app", false, app)

	rootKey, err := testpki.NewKey(testpki.CurveP256)
	require.NoError(t, err)
	rootTmpl := testpki.CertTemplate("root", "")
	rootTmpl.IsCA, rootTmpl.KeyUsage = true, kuCA
	rootDER, err := uapolicy.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, rootKey.Public(), rootKey)
	require.NoError(t, err)
	rootX, err := uapolicy.ParseCertificate(rootDER)
	require.NoError(t, err)
	root := &testpki.Identity{Cert: rootDER, Key: rootKey, X509: rootX}
	issuedApp := issueApp(t, "issued legacy app", "urn:issued:app", true, root)
	mintedBelow := issueApp(t, "minted below", "urn:minted:below", false, issuedApp)
	rootCRL, err := testpki.NewCRL(rootX, rootKey, nil)
	require.NoError(t, err)
	// An application instance certificate has no cRLSign and issues no
	// revocation list: the chains below are refused before revocation.

	for _, tc := range []struct {
		name  string
		list  *ua.TrustListDataType
		certs []*x509.Certificate
	}{
		{"a trusted self-signed application certificate", &ua.TrustListDataType{TrustedCertificates: [][]byte{app.Cert}}, []*x509.Certificate{minted.X509}},
		{"a self-signed application certificate presented", &ua.TrustListDataType{TrustedCertificates: [][]byte{app.Cert}}, []*x509.Certificate{minted.X509, app.X509}},
		{"an issued application certificate, trusted", &ua.TrustListDataType{
			TrustedCertificates: [][]byte{issuedApp.Cert}, IssuerCertificates: [][]byte{rootDER}, IssuerCrls: [][]byte{rootCRL},
		}, []*x509.Certificate{mintedBelow.X509}},
		{"an issued application certificate of a trusted CA", &ua.TrustListDataType{
			TrustedCertificates: [][]byte{rootDER}, TrustedCrls: [][]byte{rootCRL},
		}, []*x509.Certificate{mintedBelow.X509, issuedApp.X509}},
	} {
		l, sc := New(tc.list)
		require.Equal(t, ua.StatusOK, sc)
		for _, o := range []Options{
			{Peer: true, Usage: UsageClient, SuppressUsage: true, CAFlag: CAFlagAccept},
			{Peer: true, Usage: UsageServer, SuppressUsage: true, CAFlag: CAFlagAccept},
			{Usage: UsageApplication, SuppressUsage: true},
			{}, // UsageNone: the trust lists of users and of HTTPS
		} {
			o.SuppressRevocationUnknown, o.SuppressIssuerRevocationUnknown = true, true
			_, err := l.VerifyPeer(tc.certs, o)
			require.ErrorIs(t, err, issuerNA, "%s, %+v", tc.name, o)
			require.ErrorContains(t, err, "is not a CA certificate")
		}
	}

	// The certificate itself is accepted, with the warning of the caller.
	l, _ := New(&ua.TrustListDataType{TrustedCertificates: [][]byte{app.Cert}})
	trusted, err := l.VerifyPeer([]*x509.Certificate{app.X509}, Options{Peer: true, Usage: UsageClient, CAFlag: CAFlagAcceptWithRevocation})
	require.NoError(t, err)
	require.True(t, trusted)
	require.True(t, HasCAFlag(app.X509))
	// CheckChains: as an issuer in a chain verified without a trust list.
	require.ErrorIs(t, CheckChains([][]*x509.Certificate{{minted.X509, app.X509}}, Options{Usage: UsageServer, Peer: true, CAFlag: CAFlagAccept}), issuerNA)
}

// TestCheckChains: the step Certificate Usage of chains verified without a
// trust list, where revocation is not checked.
func TestCheckChains(t *testing.T) {
	require.ErrorIs(t, CheckChains(nil, Options{}), ua.StatusBadCertificateChainIncomplete)

	_, good := usageChain(t, testpki.CurveP256, selfSigned, usage{kuDS | kuCert, critical, nil, false})
	_, lax := usageChain(t, testpki.CurveP256, selfSigned, usage{kuDS | kuCert, false, nil, false})
	_, bad := usageChain(t, testpki.CurveP256, selfSigned, usage{kuDS, critical, nil, false})
	_, noKU := usageChain(t, testpki.CurveP256, selfSigned, usage{0, false, nil, false})
	o := Options{Peer: true, Usage: UsageServer, SuppressUsage: true}
	var got []error
	o.OnSuppressed = func(err error) { got = append(got, err) }

	require.NoError(t, CheckChains([][]*x509.Certificate{{good}}, o))
	require.NoError(t, CheckChains([][]*x509.Certificate{{lax}}, o))
	require.Empty(t, got)
	require.ErrorIs(t, CheckChains([][]*x509.Certificate{{bad}}, o), ua.StatusBadCertificateUseNotAllowed)

	// A chain without errors is preferred to one with suppressed errors.
	require.NoError(t, CheckChains([][]*x509.Certificate{{noKU}, {good}}, o))
	require.Empty(t, got)
	require.NoError(t, CheckChains([][]*x509.Certificate{{bad}, {noKU}}, o))
	require.Len(t, got, 1)
	require.ErrorIs(t, got[0], ua.StatusBadCertificateUseNotAllowed)

	o.SuppressUsage = false
	require.ErrorIs(t, CheckChains([][]*x509.Certificate{{noKU}}, o), ua.StatusBadCertificateUseNotAllowed)
}

// TestVerifyPeerIdentity: the steps Host Name and URI come after the Trust
// List Check and before Certificate Usage (OPC 10000-4 §6.1.3 Table 100).
func TestVerifyPeerIdentity(t *testing.T) {
	list, bad := usageChain(t, testpki.CurveP256, selfSigned, usage{kuDS, critical, nil, false})
	uriErr := fmt.Errorf("uri: %w", ua.StatusBadCertificateURIInvalid)
	calls := 0
	o := Options{Peer: true, Usage: UsageServer, Identity: func(leaf *x509.Certificate) error {
		calls++
		require.True(t, leaf.Equal(bad))
		return uriErr
	}}
	_, err := list.VerifyPeer([]*x509.Certificate{bad}, o)
	require.ErrorIs(t, err, ua.StatusBadCertificateURIInvalid)
	require.Equal(t, 1, calls)

	o.Identity = func(*x509.Certificate) error { return nil }
	_, err = list.VerifyPeer([]*x509.Certificate{bad}, o)
	require.ErrorIs(t, err, ua.StatusBadCertificateUseNotAllowed)

	// Not for a certificate that is not trusted.
	other, _ := usageChain(t, testpki.CurveP256, selfSigned, usage{kuDS | kuCert, critical, nil, false})
	calls = 0
	o.Identity = func(*x509.Certificate) error { calls++; return uriErr }
	_, err = other.VerifyPeer([]*x509.Certificate{bad}, o)
	require.ErrorIs(t, err, ua.StatusBadCertificateUntrusted)
	require.Zero(t, calls)
}
