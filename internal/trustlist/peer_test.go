// SPDX-License-Identifier: MIT

package trustlist

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
)

// rsaCertificate returns a certificate for an RSA key of bits bits.
func rsaCertificate(t *testing.T, bits uint) []byte {
	t.Helper()
	ca := newCA(t, testpki.CurveP256, "ca", nil, nil)
	n := new(big.Int).Lsh(big.NewInt(1), bits-1)
	key := &rsa.PublicKey{N: n.SetBit(n, 0, 1), E: 65537}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), NotAfter: time.Now().Add(time.Hour)}
	der, err := uapolicy.CreateCertificate(nil, tmpl, ca.X509, key, ca.Key)
	require.NoError(t, err)
	return der
}

// TestParsePeer: the limits of the certificates a peer presents.
func TestParsePeer(t *testing.T) {
	ca := newCA(t, testpki.CurveP256, "ca", nil, nil)
	leaf := newLeaf(t, testpki.CurveP256, "leaf", ca, nil)

	certs, err := ParsePeer(append(bytes.Clone(leaf.Cert), bytes.Repeat(ca.Cert, maxPresented-1)...))
	require.NoError(t, err)
	require.Len(t, certs, maxPresented)
	require.True(t, certs[0].Equal(leaf.X509))

	certs, err = ParsePeer(append(bytes.Clone(leaf.Cert), rsaCertificate(t, maxPresentedRSABits)...))
	require.NoError(t, err)
	require.Len(t, certs, 2)

	for name, der := range map[string][]byte{
		"none":        nil,
		"many":        append(bytes.Clone(leaf.Cert), bytes.Repeat(ca.Cert, maxPresented)...),
		"key":         append(bytes.Clone(leaf.Cert), rsaCertificate(t, maxPresentedRSABits+1)...),
		"incomplete":  leaf.Cert[:len(leaf.Cert)-1],
		"certificate": {0x30, 0x00},
	} {
		_, err := ParsePeer(der)
		require.ErrorIs(t, err, ua.StatusBadCertificateInvalid, name)
	}
}
