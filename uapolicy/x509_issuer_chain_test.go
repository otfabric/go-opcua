// SPDX-License-Identifier: MIT

package uapolicy_test

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"fmt"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/uapolicy"
)

func issue(t *testing.T, key crypto.Signer, cn string, ca bool, issuer *testpki.Identity) *testpki.Identity {
	t.Helper()
	c, err := testpki.Issue(key, cn, "urn:chain", ca, issuer)
	require.NoError(t, err)
	return c
}

func newKey(t *testing.T, curve string) crypto.Signer {
	t.Helper()
	k, err := testpki.NewKey(curve)
	require.NoError(t, err)
	return k
}

// TestCertificateChain: the certificate, then its issuer, the root CA last
// (OPC 10000-6 §6.2.6).
func TestCertificateChain(t *testing.T) {
	for _, curve := range []string{testpki.CurveP256, testpki.CurveEd25519, testpki.CurveBrainpoolP256r1, testpki.CurveEd448} {
		t.Run(curve, func(t *testing.T) {
			root := issue(t, newKey(t, curve), "root", true, nil)
			inter := issue(t, newKey(t, curve), "intermediate", true, root)
			leaf := issue(t, newKey(t, curve), "leaf", false, inter)
			// The names of the issuers, not their keys, and no CA.
			impostor := issue(t, newKey(t, curve), "intermediate", true, root)
			noCA := issue(t, inter.Key, "intermediate", false, root)
			// The root, renewed for its key, issues the intermediate too.
			renewed := issue(t, root.Key, "root", true, nil)
			all := []*x509.Certificate{nil, impostor.X509, noCA.X509, root.X509, renewed.X509, inter.X509, leaf.X509}

			chain := func(certificate []byte, issuers ...*x509.Certificate) []byte {
				out, err := uapolicy.CertificateChain(certificate, issuers)
				require.NoError(t, err)
				return out
			}
			require.Equal(t, slices.Concat(leaf.Cert, inter.Cert, root.Cert), chain(leaf.Cert, all...))
			require.Equal(t, slices.Concat(leaf.Cert, inter.Cert), chain(leaf.Cert, inter.X509), "a partial chain")
			require.Equal(t, leaf.Cert, chain(leaf.Cert, root.X509), "the intermediate is missing")
			require.Equal(t, leaf.Cert, chain(leaf.Cert))
			require.Equal(t, root.Cert, chain(root.Cert, all...), "a root has no issuer")
			require.Equal(t, slices.Concat(leaf.Cert, inter.Cert), chain(slices.Concat(leaf.Cert, root.Cert), inter.X509), "only the leaf of a chain is taken")

			parsed, err := uapolicy.ParseCertificates(chain(leaf.Cert, all...))
			require.NoError(t, err)
			require.Len(t, parsed, 3)
			require.NoError(t, uapolicy.VerifyCertificate(parsed[:2], poolOf(root.X509), []*x509.Certificate{root.X509}))
		})
	}
	for _, der := range [][]byte{nil, {1}} {
		_, err := uapolicy.CertificateChain(der, nil)
		require.Error(t, err)
	}
}

// TestCertificateChain_Bounds: CAs that issued each other end the chain, and
// its length is bounded.
func TestCertificateChain_Bounds(t *testing.T) {
	ka, kb := newKey(t, testpki.CurveP256), newKey(t, testpki.CurveP256)
	a := issue(t, ka, "a", true, nil)
	b := issue(t, kb, "b", true, a)
	a2 := issue(t, ka, "a", true, b) // a, issued by b
	leaf := issue(t, newKey(t, testpki.CurveP256), "leaf", false, b)
	out, err := uapolicy.CertificateChain(leaf.Cert, []*x509.Certificate{a2.X509, b.X509})
	require.NoError(t, err)
	require.Equal(t, slices.Concat(leaf.Cert, b.Cert, a2.Cert), out)

	ca := a
	var cas []*x509.Certificate
	for i := range 40 {
		ca = issue(t, newKey(t, testpki.CurveP256), fmt.Sprint("ca", i), true, ca)
		cas = append(cas, ca.X509)
	}
	leaf = issue(t, newKey(t, testpki.CurveP256), "leaf", false, ca)
	out, err = uapolicy.CertificateChain(leaf.Cert, cas)
	require.NoError(t, err)
	require.True(t, bytes.HasPrefix(out, leaf.Cert))
	parsed, err := uapolicy.ParseCertificates(out)
	require.NoError(t, err)
	require.Less(t, len(parsed), 40)
	require.Greater(t, len(parsed), 2)
}

func poolOf(certs ...*x509.Certificate) *x509.CertPool {
	p := x509.NewCertPool()
	for _, c := range certs {
		p.AddCert(c)
	}
	return p
}
