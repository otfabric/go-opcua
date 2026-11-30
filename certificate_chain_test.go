// SPDX-License-Identifier: MIT

package opcua_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
)

// TestIssuerCertificates_Refused: options NewClient refuses.
func TestIssuerCertificates_Refused(t *testing.T) {
	t.Parallel()
	p, err := testpki.Get()
	require.NoError(t, err)
	for name, opts := range map[string][]opcua.Option{
		"no certificate": {opcua.IssuerCertificates(p.CACert)},
		"not a CA":       {opcua.Certificate(p.IssuedCert), opcua.PrivateKey(p.IssuedKey), opcua.IssuerCertificates(p.StrangerCert)},
		"garbage":        {opcua.Certificate(p.IssuedCert), opcua.PrivateKey(p.IssuedKey), opcua.IssuerCertificates([]byte{1})},
		"another CA":     {opcua.Certificate(p.IssuedCert), opcua.PrivateKey(p.IssuedKey), opcua.IssuerCertificates(p.ECC.CACert)},
	} {
		_, err := opcua.NewClient("opc.tcp://localhost:4840", append(opts, opcua.InsecureNoSecurity())...)
		require.Error(t, err, name)
		if name != "no certificate" {
			require.ErrorIs(t, err, errors.ErrInvalidCertificate, name)
		}
	}
	_, err = opcua.NewClient("opc.tcp://localhost:4840", opcua.InsecureNoSecurity(), opcua.IssuerCertificates())
	require.NoError(t, err)
}
