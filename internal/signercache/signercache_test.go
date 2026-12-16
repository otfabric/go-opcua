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

// noPublic has no public key yet, or panics when asked for it.
type noPublic struct {
	crypto.Signer
	panics bool
}

func (n *noPublic) Public() crypto.PublicKey {
	if n.panics {
		panic("not connected")
	}
	return nil
}

// A key without a public key, or one that panics, is not cached: it is
// asked where it is used.
func TestWrapNoPublic(t *testing.T) {
	for _, k := range []*noPublic{{}, {panics: true}} {
		require.Same(t, crypto.Signer(k), Wrap(k))
	}
}
