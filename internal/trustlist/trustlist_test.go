// SPDX-License-Identifier: MIT

package trustlist

import (
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
)

const appURI = "urn:test:trustlist"

// newCA creates a CA certificate, self-signed without an issuer.
func newCA(t testing.TB, curve, cn string, issuer *testpki.Identity, change func(*x509.Certificate)) *testpki.Identity {
	t.Helper()
	tmpl := testpki.CertTemplate(cn, "")
	tmpl.IsCA = true
	tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	return newCert(t, curve, tmpl, issuer, change)
}

// newLeaf creates an application instance certificate.
func newLeaf(t testing.TB, curve, cn string, issuer *testpki.Identity, change func(*x509.Certificate)) *testpki.Identity {
	t.Helper()
	tmpl := testpki.CertTemplate(cn, appURI)
	tmpl.KeyUsage = x509.KeyUsageDigitalSignature
	return newCert(t, curve, tmpl, issuer, change)
}

func newCert(t testing.TB, curve string, tmpl *x509.Certificate, issuer *testpki.Identity, change func(*x509.Certificate)) *testpki.Identity {
	t.Helper()
	if change != nil {
		change(tmpl)
	}
	key, err := testpki.NewKey(curve)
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

// newCRL creates a revocation list of ca.
func newCRL(t testing.TB, ca *testpki.Identity, change func(*x509.RevocationList), revoked ...*testpki.Identity) []byte {
	t.Helper()
	tmpl := &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: time.Now().Add(-time.Hour), NextUpdate: time.Now().Add(time.Hour)}
	for _, c := range revoked {
		tmpl.RevokedCertificateEntries = append(tmpl.RevokedCertificateEntries,
			x509.RevocationListEntry{SerialNumber: c.X509.SerialNumber, RevocationTime: time.Now().Add(-time.Minute)})
	}
	if change != nil {
		change(tmpl)
	}
	der, err := uapolicy.CreateRevocationList(rand.Reader, tmpl, ca.X509, ca.Key)
	require.NoError(t, err)
	return der
}

func ders(ids ...*testpki.Identity) (out [][]byte) {
	for _, c := range ids {
		out = append(out, c.Cert)
	}
	return out
}

func chain(ids ...*testpki.Identity) (out []*x509.Certificate) {
	for _, c := range ids {
		out = append(out, c.X509)
	}
	return out
}

func newList(t *testing.T, d *ua.TrustListDataType) *List {
	t.Helper()
	l, sc := New(d)
	require.Equal(t, ua.StatusOK, sc)
	return l
}

func criticalExtension(id ...int) []pkix.Extension {
	return []pkix.Extension{{Id: asn1.ObjectIdentifier(id), Critical: true, Value: []byte{0x30, 0x00}}}
}

func TestNew(t *testing.T) {
	ca := newCA(t, testpki.CurveP256, "ca", nil, nil)
	leaf := newLeaf(t, testpki.CurveP256, "leaf", ca, nil)
	l := newList(t, &ua.TrustListDataType{TrustedCertificates: ders(leaf), IssuerCertificates: ders(ca), IssuerCrls: [][]byte{newCRL(t, ca, nil)}})
	require.Equal(t, []*x509.Certificate{leaf.X509}, l.Trusted())
	require.Equal(t, []*x509.Certificate{ca.X509}, l.Issuers())

	junk := [][]byte{{0x30, 0x00}}
	for name, d := range map[string]*ua.TrustListDataType{
		"trusted":    {TrustedCertificates: junk},
		"issuer":     {IssuerCertificates: junk},
		"trustedCRL": {TrustedCrls: junk},
		"issuerCRL":  {IssuerCrls: junk},
		"two":        {TrustedCertificates: [][]byte{append(append([]byte{}, leaf.Cert...), ca.Cert...)}},
	} {
		_, sc := New(d)
		require.Equal(t, ua.StatusBadCertificateInvalid, sc, name)
	}
	_, sc := New(&ua.TrustListDataType{IssuerCrls: make([][]byte, MaxEntries+1)})
	require.Equal(t, ua.StatusBadEncodingLimitsExceeded, sc)
}

// TestVerifyPeer: the steps of Part 4 §6.1.3 Table 100 that need the lists,
// with the StatusCode of each.
func TestVerifyPeer(t *testing.T) {
	const p256 = testpki.CurveP256
	expired := func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Minute) }
	root := newCA(t, p256, "root", nil, nil)
	inter := newCA(t, p256, "intermediate", root, nil)
	leaf := newLeaf(t, p256, "leaf", inter, nil)
	direct := newLeaf(t, p256, "direct", root, nil)
	self := newLeaf(t, p256, "self-signed", nil, nil)
	stranger := newLeaf(t, p256, "stranger", newCA(t, p256, "stranger CA", nil, nil), nil)
	rootCRL, interCRL := newCRL(t, root, nil), newCRL(t, inter, nil)
	noCRLSign := newCA(t, p256, "no cRLSign", nil, func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageCertSign })
	noCRLLeaf := newLeaf(t, p256, "leaf of no cRLSign", noCRLSign, nil)
	// A CA of the same name with another key, as after a key change.
	otherRoot := newCA(t, p256, "root", nil, nil)
	oldCA := newCA(t, p256, "old", nil, expired)

	all := &ua.TrustListDataType{
		TrustedCertificates: ders(root), TrustedCrls: [][]byte{rootCRL},
		IssuerCertificates: ders(inter), IssuerCrls: [][]byte{interCRL},
	}
	with := func(change func(d *ua.TrustListDataType)) *ua.TrustListDataType {
		d := *all
		change(&d)
		return &d
	}
	crls := func(trusted, issuer []byte) *ua.TrustListDataType {
		return with(func(d *ua.TrustListDataType) {
			d.TrustedCrls, d.IssuerCrls = nil, nil
			if trusted != nil {
				d.TrustedCrls = [][]byte{trusted}
			}
			if issuer != nil {
				d.IssuerCrls = [][]byte{issuer}
			}
		})
	}

	for _, tt := range []struct {
		name  string
		list  *ua.TrustListDataType
		certs []*x509.Certificate
		opts  Options
		want  ua.StatusCode // OK: trusted
	}{
		{name: "trusted root, issuer of the list", list: all, certs: chain(leaf)},
		{name: "presented issuer", list: with(func(d *ua.TrustListDataType) { d.IssuerCertificates = nil }), certs: chain(leaf, inter)},
		{name: "trusted intermediate, presented root", list: &ua.TrustListDataType{TrustedCertificates: ders(inter), TrustedCrls: [][]byte{interCRL, rootCRL}}, certs: chain(leaf, root)},
		{name: "trusted certificate", list: &ua.TrustListDataType{TrustedCertificates: ders(leaf), IssuerCertificates: ders(inter, root), IssuerCrls: [][]byte{interCRL, rootCRL}}, certs: chain(leaf)},
		{name: "trusted self-signed", list: &ua.TrustListDataType{TrustedCertificates: ders(self)}, certs: chain(self)},
		{name: "trusted by option", list: &ua.TrustListDataType{}, certs: chain(self), opts: Options{Trusted: chain(self)}},
		{name: "CRL without nextUpdate", list: crls(newCRL(t, root, nil), withoutNextUpdate(t, inter)), certs: chain(leaf)},

		{name: "unknown issuer", list: with(func(d *ua.TrustListDataType) { d.IssuerCertificates = nil }), certs: chain(leaf), want: ua.StatusBadCertificateChainIncomplete},
		{name: "unknown root", list: &ua.TrustListDataType{TrustedCertificates: ders(inter), TrustedCrls: [][]byte{interCRL}}, certs: chain(leaf), want: ua.StatusBadCertificateChainIncomplete},
		{name: "unknown issuer of a trusted certificate", list: &ua.TrustListDataType{TrustedCertificates: ders(leaf)}, certs: chain(leaf), want: ua.StatusBadCertificateChainIncomplete},
		{name: "untrusted self-signed", list: all, certs: chain(self), want: ua.StatusBadCertificateUntrusted},
		{name: "issuer certificates are not trusted", list: &ua.TrustListDataType{IssuerCertificates: ders(root, inter)}, certs: chain(leaf), want: ua.StatusBadCertificateUntrusted},

		{name: "expired", list: all, certs: chain(newLeaf(t, p256, "expired", inter, expired)), want: ua.StatusBadCertificateTimeInvalid},
		{name: "not yet valid", list: all, certs: chain(newLeaf(t, p256, "future", inter, func(c *x509.Certificate) { c.NotBefore = time.Now().Add(time.Hour) })), want: ua.StatusBadCertificateTimeInvalid},
		{name: "expired issuer", list: &ua.TrustListDataType{TrustedCertificates: ders(oldCA)}, certs: chain(newLeaf(t, p256, "of old", oldCA, nil)), want: ua.StatusBadCertificateIssuerTimeInvalid},
		{name: "critical extension", list: all, certs: chain(newLeaf(t, p256, "critical", inter, func(c *x509.Certificate) { c.ExtraExtensions = criticalExtension(1, 2, 3, 4) })), want: ua.StatusBadCertificateInvalid},

		{name: "revoked", list: crls(rootCRL, newCRL(t, inter, nil, leaf)), certs: chain(leaf), want: ua.StatusBadCertificateRevoked},
		{name: "issuer revoked", list: crls(newCRL(t, root, nil, inter), interCRL), certs: chain(leaf), want: ua.StatusBadCertificateIssuerRevoked},
		{name: "issuer revoked, no CRL of the issuer", list: crls(newCRL(t, root, nil, inter), nil), certs: chain(leaf), want: ua.StatusBadCertificateIssuerRevoked},
		{name: "trusted certificate revoked", list: &ua.TrustListDataType{TrustedCertificates: ders(direct), IssuerCertificates: ders(root), IssuerCrls: [][]byte{newCRL(t, root, nil, direct)}}, certs: chain(direct), want: ua.StatusBadCertificateRevoked},
		{name: "revoked by a presented issuer", list: with(func(d *ua.TrustListDataType) {
			d.IssuerCertificates, d.IssuerCrls = nil, [][]byte{newCRL(t, inter, nil, leaf)}
		}), certs: chain(leaf, inter), want: ua.StatusBadCertificateRevoked},
		{name: "revoked is not suppressed", list: crls(rootCRL, newCRL(t, inter, nil, leaf)), certs: chain(leaf), opts: Options{SuppressRevocationUnknown: true, SuppressIssuerRevocationUnknown: true}, want: ua.StatusBadCertificateRevoked},
		{name: "revoked is not accepted", list: &ua.TrustListDataType{IssuerCertificates: ders(root), IssuerCrls: [][]byte{newCRL(t, root, nil, direct)}}, certs: chain(direct), opts: Options{AcceptUntrusted: true}, want: ua.StatusBadCertificateRevoked},
		{name: "revoked by an outdated CRL", list: crls(rootCRL, newCRL(t, inter, outdated, leaf)), certs: chain(leaf), want: ua.StatusBadCertificateRevoked},

		{name: "no CRL", list: crls(rootCRL, nil), certs: chain(leaf), want: ua.StatusBadCertificateRevocationUnknown},
		{name: "no CRL, suppressed", list: crls(rootCRL, nil), certs: chain(leaf), opts: Options{SuppressRevocationUnknown: true}},
		{name: "no CRL of the root", list: crls(nil, interCRL), certs: chain(leaf), want: ua.StatusBadCertificateIssuerRevocationUnknown},
		{name: "no CRL of the root, suppressed for the leaf", list: crls(nil, interCRL), certs: chain(leaf), opts: Options{SuppressRevocationUnknown: true}, want: ua.StatusBadCertificateIssuerRevocationUnknown},
		{name: "no CRL of the root, suppressed", list: crls(nil, interCRL), certs: chain(leaf), opts: Options{SuppressIssuerRevocationUnknown: true}},
		{name: "outdated CRL", list: crls(rootCRL, newCRL(t, inter, outdated)), certs: chain(leaf), want: ua.StatusBadCertificateRevocationUnknown},
		{name: "partial CRL", list: crls(rootCRL, newCRL(t, inter, func(l *x509.RevocationList) { l.ExtraExtensions = criticalExtension(2, 5, 29, 28) })), certs: chain(leaf), want: ua.StatusBadCertificateRevocationUnknown},
		{name: "indirect CRL", list: crls(rootCRL, newCRL(t, inter, func(l *x509.RevocationList) {
			l.RevokedCertificateEntries[0].ExtraExtensions = criticalExtension(2, 5, 29, 29)
		}, self)), certs: chain(leaf), want: ua.StatusBadCertificateRevocationUnknown},
		{name: "CRL of another key", list: &ua.TrustListDataType{TrustedCertificates: ders(root), TrustedCrls: [][]byte{newCRL(t, otherRoot, nil, direct)}}, certs: chain(direct), want: ua.StatusBadCertificateRevocationUnknown},
		{name: "issuer may not sign CRLs", list: &ua.TrustListDataType{TrustedCertificates: ders(noCRLSign)}, certs: chain(noCRLLeaf), want: ua.StatusBadCertificateRevocationUnknown},
	} {
		t.Run(tt.name, func(t *testing.T) {
			trusted, err := newList(t, tt.list).VerifyPeer(tt.certs, tt.opts)
			if tt.want == ua.StatusOK {
				require.NoError(t, err)
				require.True(t, trusted)
				return
			}
			require.ErrorIs(t, err, tt.want)
			require.False(t, trusted)
		})
	}

	// A certificate that is valid but not trusted.
	for _, certs := range [][]*x509.Certificate{chain(self), chain(direct)} {
		trusted, err := newList(t, &ua.TrustListDataType{IssuerCertificates: ders(root), IssuerCrls: [][]byte{rootCRL}}).VerifyPeer(certs, Options{AcceptUntrusted: true})
		require.NoError(t, err)
		require.False(t, trusted)
	}
	// Its issuer is needed, and its revocation list.
	_, err := newList(t, all).VerifyPeer(chain(stranger), Options{AcceptUntrusted: true})
	require.ErrorIs(t, err, ua.StatusBadCertificateChainIncomplete)
	_, err = newList(t, &ua.TrustListDataType{}).VerifyPeer(chain(direct, root), Options{AcceptUntrusted: true})
	require.ErrorIs(t, err, ua.StatusBadCertificateRevocationUnknown)

	// A self-signed certificate whose signature does not verify is no root,
	// unless it is in a list as it is.
	forged := *self.X509
	forged.Signature = append([]byte{}, forged.Signature...)
	forged.Signature[len(forged.Signature)-1] ^= 1
	_, err = newList(t, &ua.TrustListDataType{}).VerifyPeer([]*x509.Certificate{&forged}, Options{AcceptUntrusted: true})
	require.ErrorIs(t, err, ua.StatusBadCertificateChainIncomplete)
}

func outdated(l *x509.RevocationList) {
	l.ThisUpdate, l.NextUpdate = time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour)
}

// withoutNextUpdate is a CRL of ca without the nextUpdate field, which
// crypto/x509 does not create.
func withoutNextUpdate(t *testing.T, ca *testpki.Identity) []byte {
	t.Helper()
	crl, err := uapolicy.ParseRevocationList(newCRL(t, ca, nil))
	require.NoError(t, err)
	// The TBSCertList of RFC 5280 §5.1 without revoked certificates.
	type tbsCertList struct {
		Version    int
		Signature  pkix.AlgorithmIdentifier
		Issuer     asn1.RawValue
		ThisUpdate time.Time
		NextUpdate time.Time        `asn1:"optional"`
		Extensions []pkix.Extension `asn1:"tag:0,explicit"`
	}
	var outer struct {
		TBS       tbsCertList
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}
	_, err = asn1.Unmarshal(crl.Raw, &outer)
	require.NoError(t, err)
	outer.TBS.NextUpdate = time.Time{}
	tbs, err := asn1.Marshal(outer.TBS)
	require.NoError(t, err)
	digest := sha256.Sum256(tbs)
	sig, err := ca.Key.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err)
	der, err := asn1.Marshal(struct {
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}{asn1.RawValue{FullBytes: tbs}, outer.Algorithm, asn1.BitString{Bytes: sig, BitLength: 8 * len(sig)}})
	require.NoError(t, err)
	return der
}

// TestVerifyPeer_Curves: the same with the key types crypto/x509 lacks.
func TestVerifyPeer_Curves(t *testing.T) {
	for _, curve := range []string{testpki.CurveEd25519, testpki.CurveEd448, testpki.CurveBrainpoolP256r1} {
		t.Run(curve, func(t *testing.T) {
			ca := newCA(t, curve, "ca", nil, nil)
			leaf := newLeaf(t, curve, "leaf", ca, nil)
			self := newLeaf(t, curve, "self", nil, nil)
			expired := newLeaf(t, curve, "expired", ca, func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Minute) })
			d := &ua.TrustListDataType{TrustedCertificates: ders(ca, self), TrustedCrls: [][]byte{newCRL(t, ca, nil)}}
			for _, c := range []*testpki.Identity{leaf, self} {
				trusted, err := newList(t, d).VerifyPeer(chain(c), Options{})
				require.NoError(t, err)
				require.True(t, trusted)
			}
			_, err := newList(t, d).VerifyPeer(chain(expired), Options{})
			require.ErrorIs(t, err, ua.StatusBadCertificateTimeInvalid)
			d.TrustedCrls = [][]byte{newCRL(t, ca, nil, leaf)}
			_, err = newList(t, d).VerifyPeer(chain(leaf), Options{})
			require.ErrorIs(t, err, ua.StatusBadCertificateRevoked)
			_, err = newList(t, &ua.TrustListDataType{}).VerifyPeer(chain(leaf, ca), Options{})
			require.ErrorIs(t, err, ua.StatusBadCertificateUntrusted)
			trusted, err := newList(t, &ua.TrustListDataType{}).VerifyPeer(chain(self), Options{AcceptUntrusted: true})
			require.NoError(t, err)
			require.False(t, trusted)
		})
	}
}

// TestVerifyPeer_WithoutRevocationLists: an administrator can do without
// revocation lists, not without what they say.
func TestVerifyPeer_WithoutRevocationLists(t *testing.T) {
	const p256 = testpki.CurveP256
	root := newCA(t, p256, "root", nil, nil)
	inter := newCA(t, p256, "intermediate", root, nil)
	leaf := newLeaf(t, p256, "leaf", inter, nil)
	verify := func(d *ua.TrustListDataType) error {
		_, err := newList(t, d).VerifyPeer(chain(leaf), Options{SuppressRevocationUnknown: true, SuppressIssuerRevocationUnknown: true})
		return err
	}
	d := &ua.TrustListDataType{TrustedCertificates: ders(root), IssuerCertificates: ders(inter)}
	require.NoError(t, verify(d))
	require.ErrorIs(t, verify(&ua.TrustListDataType{IssuerCertificates: ders(root, inter)}), ua.StatusBadCertificateUntrusted)
	d.IssuerCrls = [][]byte{newCRL(t, inter, nil, leaf)}
	require.ErrorIs(t, verify(d), ua.StatusBadCertificateRevoked)
	d.IssuerCrls, d.TrustedCrls = nil, [][]byte{newCRL(t, root, nil, inter)}
	require.ErrorIs(t, verify(d), ua.StatusBadCertificateIssuerRevoked)
}

// TestVerifyPeer_Suppressed: the options report what they suppress, with the
// StatusCode of the step, for the chain that is accepted.
func TestVerifyPeer_Suppressed(t *testing.T) {
	const p256 = testpki.CurveP256
	root := newCA(t, p256, "root", nil, nil)
	inter := newCA(t, p256, "intermediate", root, nil)
	leaf := newLeaf(t, p256, "leaf", inter, nil)
	rootCRL, interCRL := newCRL(t, root, nil), newCRL(t, inter, nil)
	both := Options{SuppressRevocationUnknown: true, SuppressIssuerRevocationUnknown: true}
	verify := func(d *ua.TrustListDataType, o Options) (codes []ua.StatusCode, _ error) {
		o.OnSuppressed = func(err error) {
			var sc ua.StatusCode
			require.ErrorAs(t, err, &sc)
			codes = append(codes, sc)
		}
		_, err := newList(t, d).VerifyPeer(chain(leaf), o)
		return codes, err
	}
	list := func(crls ...[]byte) *ua.TrustListDataType {
		return &ua.TrustListDataType{TrustedCertificates: ders(root), IssuerCertificates: ders(inter), IssuerCrls: crls}
	}
	for name, tt := range map[string]struct {
		crls [][]byte
		want []ua.StatusCode
	}{
		"nothing to suppress": {crls: [][]byte{rootCRL, interCRL}},
		"of the certificate":  {crls: [][]byte{rootCRL}, want: []ua.StatusCode{ua.StatusBadCertificateRevocationUnknown}},
		"of the issuer":       {crls: [][]byte{interCRL}, want: []ua.StatusCode{ua.StatusBadCertificateIssuerRevocationUnknown}},
		"of both":             {want: []ua.StatusCode{ua.StatusBadCertificateRevocationUnknown, ua.StatusBadCertificateIssuerRevocationUnknown}},
	} {
		t.Run(name, func(t *testing.T) {
			codes, err := verify(list(tt.crls...), both)
			require.NoError(t, err)
			require.Equal(t, tt.want, codes)
		})
	}
	// A refused certificate reports its error only.
	codes, err := verify(list(), Options{SuppressRevocationUnknown: true})
	require.ErrorIs(t, err, ua.StatusBadCertificateIssuerRevocationUnknown)
	require.Empty(t, codes)
	// A chain that needs no suppression is preferred: the intermediate also
	// has a certificate of another root, which has a revocation list.
	other := newCA(t, p256, "other root", nil, nil)
	tmpl := testpki.CertTemplate("intermediate", "")
	tmpl.IsCA, tmpl.KeyUsage, tmpl.SubjectKeyId = true, x509.KeyUsageCertSign|x509.KeyUsageCRLSign, inter.X509.SubjectKeyId
	der, err := uapolicy.CreateCertificate(rand.Reader, tmpl, other.X509, inter.Key.Public(), other.Key)
	require.NoError(t, err)
	d := list(interCRL, newCRL(t, other, nil))
	d.TrustedCertificates = append(d.TrustedCertificates, other.Cert)
	d.IssuerCertificates = append(d.IssuerCertificates, der)
	codes, err = verify(d, both)
	require.NoError(t, err)
	require.Empty(t, codes)
	// The first of several chains with suppressed errors counts.
	d.IssuerCrls = [][]byte{interCRL}
	codes, err = verify(d, both)
	require.NoError(t, err)
	require.Len(t, codes, 1)
}

func TestParseValidation(t *testing.T) {
	for v, want := range map[ua.TrustListValidationOptions]Options{
		ua.TrustListValidationOptionsNone:                                  {},
		ua.TrustListValidationOptionsCheckRevocationStatusOffline:          {},
		ua.TrustListValidationOptionsSuppressRevocationStatusUnknown:       {SuppressRevocationUnknown: true},
		ua.TrustListValidationOptionsSuppressIssuerRevocationStatusUnknown: {SuppressIssuerRevocationUnknown: true},
		SupportedValidation: {SuppressRevocationUnknown: true, SuppressIssuerRevocationUnknown: true},
	} {
		got, err := ParseValidation(v)
		require.NoError(t, err)
		require.Equal(t, want, got)
	}
	_, err := ParseValidation(ua.TrustListValidationOptionsSuppressCertificateExpired | SupportedValidation)
	require.ErrorContains(t, err, "SuppressCertificateExpired")
}

// TestServiceStatus: Table 100 says for which steps the client is told
// Bad_SecurityChecksFailed.
func TestServiceStatus(t *testing.T) {
	for _, sc := range []ua.StatusCode{
		ua.StatusBadCertificateInvalid, ua.StatusBadCertificateChainIncomplete, ua.StatusBadCertificatePolicyCheckFailed,
		ua.StatusBadCertificateUntrusted, ua.StatusBadCertificateRevocationUnknown, ua.StatusBadCertificateIssuerRevocationUnknown,
		ua.StatusBadCertificateRevoked, ua.StatusBadCertificateIssuerRevoked,
	} {
		require.Equal(t, ua.StatusBadSecurityChecksFailed, ServiceStatus(sc), sc.Error())
	}
	for _, sc := range []ua.StatusCode{
		ua.StatusOK, ua.StatusBadCertificateTimeInvalid, ua.StatusBadCertificateIssuerTimeInvalid, ua.StatusBadCertificateHostNameInvalid,
		ua.StatusBadCertificateURIInvalid, ua.StatusBadCertificateUseNotAllowed, ua.StatusBadCertificateIssuerUseNotAllowed,
		ua.StatusBadUserAccessDenied,
	} {
		require.Equal(t, sc, ServiceStatus(sc), sc.Error())
	}
}

func TestChainStatus(t *testing.T) {
	leaf := newLeaf(t, testpki.CurveP256, "leaf", nil, nil).X509
	require.Equal(t, ua.StatusBadCertificateIssuerTimeInvalid, chainStatus(leaf, x509.CertificateInvalidError{Reason: x509.Expired}, time.Now()))
	require.Equal(t, ua.StatusBadCertificateChainIncomplete, chainStatus(leaf, x509.UnknownAuthorityError{}, time.Now()))
	require.Equal(t, ua.StatusBadCertificateInvalid, chainStatus(leaf, errors.New("other"), time.Now()))
}

// TestVerifyPeer_SuppressValidityPeriod: the validity periods of the
// certificate and its issuers are ignored, nothing else.
func TestVerifyPeer_SuppressValidityPeriod(t *testing.T) {
	expired := func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Minute) }
	o := Options{SuppressValidityPeriod: true, SuppressRevocationUnknown: true, SuppressIssuerRevocationUnknown: true}
	for _, curve := range []string{testpki.CurveP256, testpki.CurveEd448, testpki.CurveBrainpoolP256r1} {
		root := newCA(t, curve, "root", nil, expired)
		inter := newCA(t, curve, "intermediate", root, expired)
		leaf := newLeaf(t, curve, "leaf", inter, expired)
		self := newLeaf(t, curve, "self-signed", nil, expired)
		d := &ua.TrustListDataType{TrustedCertificates: ders(root, self), IssuerCertificates: ders(inter)}
		for _, c := range []*testpki.Identity{leaf, self} {
			_, err := newList(t, d).VerifyPeer(chain(c), Options{})
			require.ErrorIs(t, err, ua.StatusBadCertificateTimeInvalid)
			trusted, err := newList(t, d).VerifyPeer(chain(c), o)
			require.NoError(t, err)
			require.True(t, trusted)
			require.True(t, c.X509.NotAfter.Before(time.Now()), "the certificate is not changed")
		}
		_, err := newList(t, &ua.TrustListDataType{IssuerCertificates: ders(root, inter, self)}).VerifyPeer(chain(self), o)
		require.ErrorIs(t, err, ua.StatusBadCertificateUntrusted)
		_, err = newList(t, &ua.TrustListDataType{TrustedCertificates: ders(root)}).VerifyPeer(chain(leaf), o)
		require.ErrorIs(t, err, ua.StatusBadCertificateChainIncomplete)
		valid := newLeaf(t, curve, "valid", inter, nil)
		_, err = newList(t, d).VerifyPeer(chain(valid), Options{})
		require.ErrorIs(t, err, ua.StatusBadCertificateIssuerTimeInvalid)
		d.IssuerCrls = [][]byte{newCRL(t, inter, nil, leaf)}
		_, err = newList(t, d).VerifyPeer(chain(leaf), o)
		require.ErrorIs(t, err, ua.StatusBadCertificateRevoked)
	}
}

// TestVerifyPeer_Now: the validity periods and the revocation lists are those
// at the given time.
func TestVerifyPeer_Now(t *testing.T) {
	const p256 = testpki.CurveP256
	ca := newCA(t, p256, "ca", nil, func(c *x509.Certificate) { c.NotAfter = time.Now().Add(6 * time.Hour) })
	leaf := newLeaf(t, p256, "leaf", ca, func(c *x509.Certificate) { c.NotAfter = time.Now().Add(4 * time.Hour) })
	late := newLeaf(t, p256, "late", ca, nil)
	l := newList(t, &ua.TrustListDataType{TrustedCertificates: ders(ca), TrustedCrls: [][]byte{newCRL(t, ca, nil)}}) // for an hour
	at := func(c *testpki.Identity, d time.Duration) error {
		_, err := l.VerifyPeer(chain(c), Options{Now: time.Now().Add(d)})
		return err
	}
	require.NoError(t, at(leaf, 0))
	require.ErrorIs(t, at(leaf, 2*time.Hour), ua.StatusBadCertificateRevocationUnknown)
	require.ErrorIs(t, at(leaf, 5*time.Hour), ua.StatusBadCertificateTimeInvalid)
	require.ErrorIs(t, at(late, 7*time.Hour), ua.StatusBadCertificateIssuerTimeInvalid)

	soon := newCRL(t, ca, func(l *x509.RevocationList) { l.ThisUpdate = time.Now().Add(30 * time.Minute) })
	l = newList(t, &ua.TrustListDataType{TrustedCertificates: ders(ca), TrustedCrls: [][]byte{soon}})
	require.ErrorIs(t, at(leaf, 0), ua.StatusBadCertificateRevocationUnknown, "the list is not yet valid")
	require.NoError(t, at(leaf, 40*time.Minute))
}

// TestSameCertificate: the issuers that may follow a certificate are not part
// of it.
func TestSameCertificate(t *testing.T) {
	t.Parallel()
	p, err := testpki.Get()
	require.NoError(t, err)
	chain := slices.Concat(p.IssuedCert, p.CACert)
	require.True(t, SameCertificate(chain, p.IssuedCert))
	require.True(t, SameCertificate(p.IssuedCert, chain))
	require.True(t, SameCertificate(nil, nil))
	require.False(t, SameCertificate(p.IssuedCert, p.ClientCert))
	require.False(t, SameCertificate(chain, p.CACert))
	require.False(t, SameCertificate(p.IssuedCert, nil))
	require.False(t, SameCertificate(nil, p.IssuedCert))
}
