// SPDX-License-Identifier: MIT

package server

import (
	"crypto/rand"
	"crypto/x509"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/internal/trustlist"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
)

// TestClientUsageOptions: WithClientCertificateCAFlag and
// WithStrictClientCertificateUsage set the step Certificate Usage of the
// validation of a client application instance certificate (OPC 10000-4 §6.1.3
// Table 100), which a ClientCertificateValidator makes for itself.
func TestClientUsageOptions(t *testing.T) {
	t.Parallel()
	trust := WithClientCertificateTrustList(pushPKI(t).ClientCert)
	for _, tc := range []struct {
		name string
		opts []Option
		want trustlist.Options
	}{
		{"default", []Option{trust}, trustlist.Options{Peer: true, Usage: trustlist.UsageClient, SuppressUsage: true}},
		{"strict", []Option{trust, WithStrictClientCertificateUsage()}, trustlist.Options{Peer: true, Usage: trustlist.UsageClient}},
		{"refuse", []Option{trust, WithClientCertificateCAFlag(CAFlagRefuse)},
			trustlist.Options{Peer: true, Usage: trustlist.UsageClient, SuppressUsage: true, CAFlag: trustlist.CAFlagRefuse}},
		{"accept", []Option{WithClientCertificateCAFlag(CAFlagAccept)},
			trustlist.Options{Peer: true, Usage: trustlist.UsageClient, SuppressUsage: true, CAFlag: trustlist.CAFlagAccept}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, err := New(tc.opts...)
			require.NoError(t, err)
			o := s.cfg.clientOptions()
			o.OnSuppressed = nil
			require.Equal(t, tc.want, o)
		})
	}
	for _, o := range []Option{WithClientCertificateCAFlag(CAFlagAccept), WithStrictClientCertificateUsage()} {
		_, err := New(WithClientCertificateValidator(func([]byte) error { return nil }), o)
		require.ErrorContains(t, err, "ClientCertificateValidator decides for itself")
		_, err = New(WithInsecureAcceptUntrustedClientCertificates(), o)
		require.Error(t, err)
		_, err = New(WithPushManagement(PushManagement{}), o)
		require.NoError(t, err)
	}
	_, err := New(WithClientCertificateCAFlag(CAFlagRefuse + 1))
	require.ErrorContains(t, err, "CAFlagPolicy 3")
}

// TestPushClientCAFlag: the DefaultApplicationGroup of push management
// validates the certificate of a client with its cA flag (OPC 10000-6 §6.2.2
// Table 50); VerifyGroupCertificate, for a certificate of no known role, does
// not.
func TestPushClientCAFlag(t *testing.T) {
	key, err := testpki.NewKey(testpki.CurveP256)
	require.NoError(t, err)
	tmpl := testpki.CertTemplate("legacy client", "urn:legacy:client")
	tmpl.IsCA = true
	tmpl.KeyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment | x509.KeyUsageCertSign
	der, err := uapolicy.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	require.NoError(t, err)

	pm := PushManagement{TrustList: &ua.TrustListDataType{TrustedCertificates: [][]byte{der}}}
	s := newPushServer(t, pm, WithTrustListValidation(ua.TrustListValidationOptionsSuppressRevocationStatusUnknown))
	require.ErrorIs(t, s.push.validateClient(der), ua.StatusBadCertificateUseNotAllowed, "its revocation is not checked")
	require.NoError(t, s.VerifyGroupCertificate(defaultGroup, der))

	s = newPushServer(t, pm)
	require.NoError(t, s.push.validateClient(der))
	c := s.push.checkClient(der)
	require.True(t, c.caFlag)
}
