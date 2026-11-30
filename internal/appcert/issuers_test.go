// SPDX-License-Identifier: MIT

package appcert

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
)

func TestParseIssuers(t *testing.T) {
	p, err := testpki.Get()
	require.NoError(t, err)
	out, err := ParseIssuers(nil)
	require.NoError(t, err)
	require.Empty(t, out)
	ecc := p.ECC.CACert
	out, err = ParseIssuers([][]byte{p.CACert, slices.Concat(ecc, p.CACert)})
	require.NoError(t, err)
	require.Len(t, out, 3)
	require.Equal(t, ecc, out[1].Raw)
	for _, der := range [][]byte{nil, {1}, p.IssuedCert, slices.Concat(p.CACert, []byte{1})} {
		_, err := ParseIssuers([][]byte{p.CACert, der})
		require.ErrorIs(t, err, errors.ErrInvalidCertificate)
	}
}
