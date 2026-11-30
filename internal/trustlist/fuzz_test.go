// SPDX-License-Identifier: MIT

package trustlist

import (
	"crypto/x509"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
)

// FuzzVerifyPeer: no list and peer certificate panic, and an empty list trusts
// no certificate.
func FuzzVerifyPeer(f *testing.F) {
	f.Add([]byte{}, []byte{}, []byte{})
	f.Add([]byte{0x30, 0x00}, []byte{0x30, 0x00}, []byte{0x30, 0x00})
	ca := newCA(f, testpki.CurveP256, "CA", nil, nil)
	leaf := newLeaf(f, testpki.CurveP256, "leaf", ca, nil)
	f.Add(ca.Cert, newCRL(f, ca, nil), leaf.Cert)
	f.Add(ca.Cert, newCRL(f, ca, nil, leaf), leaf.Cert)
	f.Fuzz(func(t *testing.T, ca, crl, peer []byte) {
		l, sc := New(&ua.TrustListDataType{TrustedCertificates: [][]byte{ca}, TrustedCrls: [][]byte{crl}, IssuerCertificates: [][]byte{ca}})
		if sc != ua.StatusOK && l != nil {
			t.Fatalf("a list with %v", sc)
		}
		c, err := uapolicy.ParseCertificate(peer)
		if err != nil {
			return
		}
		o := Options{Now: time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)}
		if l != nil {
			_, _ = l.VerifyPeer([]*x509.Certificate{c}, o)
		}
		empty, _ := New(&ua.TrustListDataType{})
		if trusted, err := empty.VerifyPeer([]*x509.Certificate{c}, o); trusted && err == nil {
			t.Fatal("trusted by an empty list")
		}
	})
}
