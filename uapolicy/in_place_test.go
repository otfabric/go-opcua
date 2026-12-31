// SPDX-License-Identifier: MIT

package uapolicy

import (
	"bytes"
	"crypto"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
)

// EncryptInPlace and DecryptInPlace give what Encrypt and Decrypt do, in the
// memory of their argument if the policy can.
func TestInPlace(t *testing.T) {
	a, b := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	plain := bytes.Repeat([]byte("0123456789abcdef"), 4)
	for _, uri := range []string{ua.SecurityPolicyURINone, ua.SecurityPolicyURIBasic256Sha256, ua.SecurityPolicyURIAes128Sha256RsaOaep} {
		from, err := Symmetric(uri, a, b)
		require.NoError(t, err)
		to, err := Symmetric(uri, b, a)
		require.NoError(t, err)
		want, err := from.Encrypt(plain)
		require.NoError(t, err)

		buf := bytes.Clone(plain)
		sealed, err := from.EncryptInPlace(buf)
		require.NoError(t, err)
		require.Equal(t, want, sealed)
		if uri != ua.SecurityPolicyURINone {
			require.Same(t, &buf[0], &sealed[0])
		}
		opened, err := to.DecryptInPlace(sealed)
		require.NoError(t, err)
		require.Equal(t, plain, opened)
		if uri != ua.SecurityPolicyURINone {
			require.Same(t, &sealed[0], &opened[0])
			_, err = from.EncryptInPlace(buf[:5])
			require.Error(t, err)
			_, err = to.DecryptInPlace(buf[:5])
			require.Error(t, err)
		}
	}
}

// The HMAC of a SecurityToken may be used by many goroutines at once.
func TestHMACStates(t *testing.T) {
	shared := newHMAC(crypto.SHA256, []byte("key"))
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Go(func() {
			for i := range 200 {
				msg := bytes.Repeat([]byte{byte(g)}, i)
				want, err := (&HMAC{Hash: crypto.SHA256, Secret: []byte("key")}).Signature(msg)
				if err != nil {
					t.Error(err)
				}
				if err := shared.Verify(msg, want); err != nil {
					t.Errorf("%d %d: %v", g, i, err)
				}
			}
		})
	}
	wg.Wait()
}
