// SPDX-License-Identifier: MIT

package uapolicy

import (
	"testing"

	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// TestNonePolicy_DerivedSignatureKeyLengthZero: the ConformanceUnit
// SecurtyPolicy_None_Limits of OPC 10000-7 is "DerivedSignatureKeyLength: 0".
// SecurityPolicy None derives no keys (OPC 10000-6 §6.7.6: the SigningKeyLength
// comes from the DerivedSignatureKeyLength of the policy), so whatever nonces the
// two sides exchange, the symmetric algorithm has no signing key, signs with
// zero bytes, accepts any signature and leaves the plaintext as it is. The
// symmetric algorithm of a policy with keys is shown for contrast: its
// signature has the length of its derived signing key.
func TestNonePolicy_DerivedSignatureKeyLengthZero(t *testing.T) {
	msg := []byte("opc ua message")
	nonces := map[string][2][]byte{
		"nil nonces":   {nil, nil},
		"empty nonces": {{}, {}},
		"32 byte nonces": {
			make([]byte, 32),
			[]byte("0123456789abcdef0123456789abcdef"),
		},
	}
	for name, n := range nonces {
		t.Run(name, func(t *testing.T) {
			algos := map[string]*EncryptionAlgorithm{}
			sym, err := Symmetric(ua.SecurityPolicyURINone, n[0], n[1])
			require.NoError(t, err)
			algos["Symmetric"] = sym

			ex, err := NewKeyExchange(ua.SecurityPolicyURINone, RoleClient)
			require.NoError(t, err)
			require.Empty(t, ex.Nonce(), "None needs no nonce")
			viaExchange, next, err := ex.SymmetricChained(n[1], []byte("previous"))
			require.NoError(t, err)
			require.Nil(t, next, "None chains no key material")
			algos["KeyExchange"] = viaExchange

			for how, algo := range algos {
				require.Zero(t, algo.SignatureLength(), "%s: DerivedSignatureKeyLength 0", how)
				require.Zero(t, algo.RemoteSignatureLength(), how)
				require.Zero(t, algo.NonceLength(), how)
				require.IsType(t, &None{}, algo.signature, "%s: no signing key", how)
				require.IsType(t, &None{}, algo.verifySignature, how)
				sig, err := algo.Signature(msg)
				require.NoError(t, err)
				require.Empty(t, sig, how)
				require.NoError(t, algo.VerifySignature(msg, []byte("anything")), how)
				enc, err := algo.Encrypt(msg)
				require.NoError(t, err)
				require.Equal(t, msg, enc, how)
			}
		})
	}

	keyed, err := Symmetric(ua.SecurityPolicyURIBasic256Sha256, make([]byte, 32), make([]byte, 32))
	require.NoError(t, err)
	require.Equal(t, 32, keyed.SignatureLength(), "Basic256Sha256: DerivedSignatureKeyLength 256 bits")
}
