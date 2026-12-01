// SPDX-License-Identifier: MIT

package uapolicy

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
)

// Every block of a ciphertext is decrypted, also those after one that fails.
func TestDecryptBlocks(t *testing.T) {
	first := errors.New("first")
	var blocks []string
	_, err := decryptBlocks([]byte("aabbcc"), 2, func(b []byte) ([]byte, error) {
		blocks = append(blocks, string(b))
		if string(b) != "bb" {
			return nil, errors.Join(first, errors.New(string(b)))
		}
		return b, nil
	})
	require.ErrorIs(t, err, first)
	require.ErrorContains(t, err, "aa")
	require.Equal(t, []string{"aa", "bb", "cc"}, blocks)

	key, err := generatePrivateKey(2048)
	require.NoError(t, err)
	a := &PKCS1v15{PublicKey: &key.PublicKey, PrivateKey: key}
	plain := bytes.Repeat([]byte("0123456789"), 60) // three blocks
	b, err := a.Encrypt(plain)
	require.NoError(t, err)
	got, err := a.Decrypt(b)
	require.NoError(t, err)
	require.Equal(t, plain, got)
	for _, at := range []int{0, 256, 512} {
		bad := bytes.Clone(b)
		clear(bad[at : at+256])
		got, err = a.Decrypt(bad)
		require.ErrorIs(t, err, rsa.ErrDecryption)
		require.Nil(t, got)
	}
	_, err = a.Decrypt(b[:len(b)-1])
	require.ErrorIs(t, err, rsa.ErrDecryption)
}

// The nonces of an RSA policy have its SecureChannelNonceLength.
func TestKeyExchangeNonceLength(t *testing.T) {
	for uri, p := range policies {
		if p.ecc != nil {
			continue
		}
		k, err := NewKeyExchange(uri, RoleServer)
		require.NoError(t, err)
		for _, n := range []int{0, len(k.Nonce()) - 1, len(k.Nonce()), len(k.Nonce()) + 1} {
			remote := make([]byte, max(n, 0))
			_, _ = rand.Read(remote)
			_, err := k.Symmetric(remote)
			if n == len(k.Nonce()) || uri == ua.SecurityPolicyURINone {
				require.NoError(t, err, uri)
			} else {
				require.ErrorIs(t, err, ua.StatusBadNonceInvalid, uri)
			}
		}
	}
}
