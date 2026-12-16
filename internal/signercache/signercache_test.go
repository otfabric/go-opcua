// SPDX-License-Identifier: MIT

package signercache

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"io"
	"testing"

	"github.com/stretchr/testify/require"
)

type countingSigner struct {
	crypto.Signer
	n int
}

func (c *countingSigner) Public() crypto.PublicKey { c.n++; return c.Signer.Public() }

func (c *countingSigner) Sign(r io.Reader, d []byte, o crypto.SignerOpts) ([]byte, error) {
	return c.Signer.Sign(r, d, o)
}

func TestWrap(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	require.Same(t, k, Wrap(k), "a key of the standard library")
	require.Nil(t, Wrap(nil))
	app := &countingSigner{Signer: k}
	w := Wrap(app)
	require.Equal(t, 1, app.n)
	require.Equal(t, k.Public(), w.Public())
	require.Equal(t, 1, app.n, "read once")
	require.Same(t, w, Wrap(w), "wrapped once")
	sig, err := w.Sign(rand.Reader, make([]byte, 32), crypto.SHA256)
	require.NoError(t, err)
	require.NotEmpty(t, sig)
}
