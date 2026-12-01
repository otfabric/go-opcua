// SPDX-License-Identifier: MIT

package uapolicy

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/asn1"
	"math/big"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/errors"
)

// sha1Signed returns c, which is signed with SHA-256, with a signature with
// SHA-1 of the RSA key.
func sha1Signed(t *testing.T, c *x509.Certificate, key *rsa.PrivateKey) *x509.Certificate {
	t.Helper()
	sha256WithRSA, err := asn1.Marshal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11})
	require.NoError(t, err)
	sha1WithRSA, err := asn1.Marshal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 5})
	require.NoError(t, err)
	tbs := bytes.ReplaceAll(c.RawTBSCertificate, sha256WithRSA, sha1WithRSA)
	sum := sha1.Sum(tbs)
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA1, sum[:])
	require.NoError(t, err)
	parts, err := splitCertificate(c.Raw)
	require.NoError(t, err)
	der, err := asn1.Marshal(struct {
		TBS, Algorithm asn1.RawValue
		Signature      asn1.BitString
	}{
		asn1.RawValue{FullBytes: tbs},
		asn1.RawValue{FullBytes: bytes.ReplaceAll(parts.algorithm, sha256WithRSA, sha1WithRSA)},
		asn1.BitString{Bytes: sig, BitLength: 8 * len(sig)},
	})
	require.NoError(t, err)
	out, err := ParseCertificate(der)
	require.NoError(t, err)
	require.Equal(t, x509.SHA1WithRSA, out.SignatureAlgorithm)
	require.NoError(t, checkCertificateSignature(out, &x509.Certificate{PublicKeyAlgorithm: x509.RSA, PublicKey: key.Public()}))
	return out
}

// TestVerifyCertificateChains_Mixed: crypto/x509 verifies the chains without
// Ed448 signatures, whatever certificates come with them, and neither kind of
// chain has a signature with SHA-1.
func TestVerifyCertificateChains_Mixed(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	root := newTestCert(t, caTemplate("rsa root"), rsaKey, nil)
	leaf := newTestCert(t, certTemplate("leaf"), newEd448Key(t), root)
	other := newTestCert(t, caTemplate("other"), newEd448Key(t), nil)
	old := sha1Signed(t, leaf.cert, rsaKey)
	anchors := []*x509.Certificate{root.cert}

	for _, certs := range [][]*x509.Certificate{{leaf.cert}, {leaf.cert, other.cert}} {
		chains, err := VerifyCertificateChains(certs, poolOf(anchors...), anchors)
		require.NoError(t, err)
		require.Equal(t, [][]*x509.Certificate{{leaf.cert, root.cert}}, chains)
	}
	for _, certs := range [][]*x509.Certificate{{old}, {old, other.cert}} {
		_, err := VerifyCertificateChains(certs, poolOf(anchors...), anchors)
		require.Error(t, err)
		require.Error(t, VerifyCertificate(certs, poolOf(anchors...), anchors))
	}

	// The CA has a second certificate, which an Ed448 CA issued.
	edRoot := newTestCert(t, caTemplate("ed448 root"), newEd448Key(t), nil)
	cross := newTestCert(t, caTemplate("rsa root"), rsaKey, edRoot)
	both := []*x509.Certificate{root.cert, edRoot.cert}
	chains, err := VerifyCertificateChains([]*x509.Certificate{leaf.cert, cross.cert}, poolOf(both...), both)
	require.NoError(t, err)
	require.Equal(t, [][]*x509.Certificate{{leaf.cert, root.cert}, {leaf.cert, cross.cert, edRoot.cert}}, chains)
	_, err = VerifyCertificateChains([]*x509.Certificate{old, cross.cert}, poolOf(both...), both)
	require.Error(t, err)

	// An anchor is a chain of its own, once.
	chains, err = VerifyCertificateChains([]*x509.Certificate{edRoot.cert}, poolOf(both...), both)
	require.NoError(t, err)
	require.Equal(t, [][]*x509.Certificate{{edRoot.cert}}, chains)
}

// TestVerifyCertificate_Limits: the number of certificates and the size of
// their RSA keys are bounded.
func TestVerifyCertificate_Limits(t *testing.T) {
	ca := newTestCert(t, caTemplate("ca"), newEd448Key(t), nil)
	leaf := newTestCert(t, certTemplate("leaf"), newEd448Key(t), ca)
	anchors := []*x509.Certificate{ca.cert}
	certs := slices.Repeat([]*x509.Certificate{leaf.cert}, maxCertificates)
	require.NoError(t, VerifyCertificate(certs, poolOf(anchors...), anchors))
	err := VerifyCertificate(append(certs, leaf.cert), poolOf(anchors...), anchors)
	require.ErrorIs(t, err, errors.ErrInvalidCertificate)

	large := func(name string, bits uint) *x509.Certificate {
		n := new(big.Int).Lsh(big.NewInt(1), bits-1)
		tmpl := caTemplate(name)
		der, err := CreateCertificate(nil, tmpl, ca.cert, &rsa.PublicKey{N: n.SetBit(n, 0, 1), E: 65537}, ca.key)
		require.NoError(t, err)
		c, err := ParseCertificate(der)
		require.NoError(t, err)
		return c
	}
	require.NoError(t, VerifyCertificate([]*x509.Certificate{large("leaf", maxRSABits)}, poolOf(anchors...), anchors))
	require.ErrorIs(t, VerifyCertificate([]*x509.Certificate{large("leaf", maxRSABits+1)}, poolOf(anchors...), anchors), errLargeKey)

	// One among the other certificates is no issuer.
	require.NoError(t, VerifyCertificate([]*x509.Certificate{leaf.cert, large("ca", maxRSABits+1)}, poolOf(anchors...), anchors))
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	issued := newTestCert(t, certTemplate("leaf"), newEd448Key(t), newTestCert(t, caTemplate("rsa"), rsaKey, nil))
	issuer := large("rsa", maxRSABits+1)
	require.ErrorIs(t, checkCertificateSignature(issued.cert, issuer), errLargeKey)
	require.Error(t, VerifyCertificate([]*x509.Certificate{issued.cert, issuer}, poolOf(anchors...), anchors))
}
