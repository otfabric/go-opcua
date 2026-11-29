// SPDX-License-Identifier: MIT

package opcua

import (
	"crypto/x509"
	"net"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/ua"
)

func TestHasHostName(t *testing.T) {
	t.Parallel()
	c := &x509.Certificate{DNSNames: []string{"Server.example", "192.0.2.7"}, IPAddresses: []net.IP{net.ParseIP("192.0.2.1"), net.ParseIP("2001:db8::1")}}
	for endpoint, want := range map[string]bool{
		"opc.tcp://server.EXAMPLE:4840/path": true,
		"opc.tcp://192.0.2.1:4840":           true,
		"opc.tcp://[2001:db8:0::1]:4840":     true,
		"opc.tcp://192.0.2.7:4840":           true,
		"opc.tcp://192.0.2.2:4840":           false,
		"opc.tcp://other.example:4840":       false,
		"opc.tcp://a.server.example":         false,
		"opc.tcp://":                         false,
		"":                                   false,
		"opc.tcp://%zz":                      false,
	} {
		require.Equal(t, want, hasHostName(c, endpoint), endpoint)
	}
}

func TestTrustListOptions(t *testing.T) {
	t.Parallel()
	for name, opt := range map[string]Option{
		"no list":       TrustList(nil),
		"bad list":      TrustList(&ua.TrustListDataType{IssuerCrls: [][]byte{{1}}}),
		"online":        TrustListValidation(ua.TrustListValidationOptionsCheckRevocationStatusOnline),
		"expired":       TrustListValidation(ua.TrustListValidationOptionsSuppressCertificateExpired),
		"host and more": TrustListValidation(ua.TrustListValidationOptionsSuppressHostNameInvalid | ua.TrustListValidationOptionsCheckRevocationStatusOffline),
	} {
		_, err := NewClient("opc.tcp://localhost:4840", InsecureNoSecurity(), opt)
		require.ErrorIs(t, err, errors.ErrInvalidSecurityConfig, name)
	}
	c, err := NewClient("opc.tcp://localhost:4840", InsecureNoSecurity(), TrustList(&ua.TrustListDataType{}), InsecureSkipVerify())
	require.NoError(t, err)
	require.ErrorIs(t, c.SetTrustList(&ua.TrustListDataType{TrustedCertificates: [][]byte{{1}}}), errors.ErrInvalidSecurityConfig)
	require.NoError(t, c.SetTrustList(&ua.TrustListDataType{}))
	require.Equal(t, `opcua: server certificate validation failed: "" is not trusted`, (&untrustedCertificateError{chain: []*x509.Certificate{{}}}).Error())
}
