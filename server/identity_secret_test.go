// SPDX-License-Identifier: MIT

package server

import (
	"encoding/binary"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
	"github.com/otfabric/go-opcua/uasc"
)

// TestRSASecretsOfIdentityTokens: "This token shall be encrypted by the Client
// if required by the SecurityPolicy of the UserTokenPolicy" (Part 4 §7.40.4,
// §7.40.6); an issued token "shall use the EncryptedSecret format".
//
// Regression: under an RSA policy issued tokens were taken as they came and
// passwords in clear text were accepted.
func TestRSASecretsOfIdentityTokens(t *testing.T) {
	t.Parallel()
	key, cert := testUserCert(t)
	_, otherCert := testUserCert(t)
	srv := newTestServer()
	srv.cfg.certificate = cert
	srv.cfg.privateKey = key
	svc := &SessionService{srv: srv}
	nonce := []byte("0123456789abcdef0123456789abcdef")
	none := ua.SecurityPolicyURINone
	b256, aes256 := ua.SecurityPolicyURIBasic256Sha256, ua.SecurityPolicyURIAes256Sha256RsaPss
	channel := func(policy string, mode ua.MessageSecurityMode) *uasc.SecureChannel {
		return uasc.NewCryptoChannel(&uasc.Config{SecurityPolicyURI: policy, SecurityMode: mode, Certificate: cert, LocalKey: key})
	}
	sealed := func(policy string, cert, nonce []byte) []byte {
		data, err := uapolicy.EncryptRSASecret(policy, cert, nonce, []byte("s3cret"), time.Now())
		require.NoError(t, err)
		return data
	}
	// An endpoint whose token policy names a policy: over HTTPS.
	srv.endpoints = append(srv.endpoints, &ua.EndpointDescription{UserIdentityTokens: []*ua.UserTokenPolicy{
		nil, {PolicyID: "named", SecurityPolicyURI: aes256},
	}})
	sign, none0 := channel(b256, ua.MessageSecurityModeSign), channel(none, ua.MessageSecurityModeNone)
	encrypted := channel(b256, ua.MessageSecurityModeSignAndEncrypt)
	noKey := uasc.NewCryptoChannel(&uasc.Config{SecurityPolicyURI: b256, SecurityMode: ua.MessageSecurityModeSign})

	for _, tc := range []struct {
		name   string
		sc     *uasc.SecureChannel
		policy string // PolicyId
		data   []byte
		ok     bool
	}{
		{"clear, Sign", sign, "", []byte("s3cret"), false},
		{"clear, SignAndEncrypt", encrypted, "", []byte("s3cret"), false},
		{"clear, None", none0, "", []byte("s3cret"), true},
		{"clear, without a channel", nil, "", []byte("s3cret"), true},
		{"clear, None, token policy with a SecurityPolicy", none0, "named", []byte("s3cret"), false},
		{"secret, Sign", sign, "", sealed(b256, cert, nonce), true},
		{"secret, SignAndEncrypt", encrypted, "", sealed(b256, cert, nonce), true},
		{"secret, the key of the server", noKey, "", sealed(b256, cert, nonce), true},
		{"secret, token policy with a SecurityPolicy", none0, "named", sealed(aes256, cert, nonce), true},
		{"secret, of the policy of the channel instead", sign, "named", sealed(b256, cert, nonce), false},
		{"secret, another policy", sign, "", sealed(aes256, cert, nonce), false},
		{"secret, another nonce", sign, "", sealed(b256, cert, []byte("another nonce")), false},
		{"secret, another certificate", sign, "", sealed(b256, otherCert, nonce), false},
		{"empty", sign, "", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data, st := svc.decryptIssuedToken(tc.sc, &session{}, &ua.IssuedIdentityToken{PolicyID: tc.policy, TokenData: tc.data}, nonce)
			password, pst := svc.decryptUserPassword(tc.sc, &session{}, &ua.UserNameIdentityToken{PolicyID: tc.policy, Password: tc.data}, nonce)
			if !tc.ok {
				require.Equal(t, ua.StatusBadIdentityTokenInvalid, st)
				require.Equal(t, ua.StatusBadIdentityTokenInvalid, pst)
				return
			}
			require.Equal(t, ua.StatusOK, st)
			require.Equal(t, "s3cret", string(data))
			require.Equal(t, ua.StatusOK, pst)
			require.Equal(t, "s3cret", string(password))
		})
	}

	// A legacy secret is for passwords only.
	legacy, alg, err := sign.EncryptUserPassword("", "s3cret", cert, nonce)
	require.NoError(t, err)
	password, st := svc.decryptUserPassword(sign, &session{}, &ua.UserNameIdentityToken{Password: legacy, EncryptionAlgorithm: alg}, nonce)
	require.Equal(t, ua.StatusOK, st)
	require.Equal(t, "s3cret", string(password))
	_, st = svc.decryptIssuedToken(sign, &session{}, &ua.IssuedIdentityToken{TokenData: legacy, EncryptionAlgorithm: alg}, nonce)
	require.Equal(t, ua.StatusBadIdentityTokenInvalid, st)
	// An algorithm without a policy that has one.
	_, st = svc.decryptUserPassword(none0, &session{}, &ua.UserNameIdentityToken{Password: legacy, EncryptionAlgorithm: alg}, nonce)
	require.Equal(t, ua.StatusBadIdentityTokenInvalid, st)
	// A server without a key.
	srv.cfg.privateKey = nil
	_, st = svc.decryptIssuedToken(noKey, &session{}, &ua.IssuedIdentityToken{TokenData: sealed(b256, cert, nonce)}, nonce)
	require.Equal(t, ua.StatusBadIdentityTokenInvalid, st)
}

// TestLegacyPasswordPadding: "Servers shall reject UserIdentityTokens with
// invalid padding. Administrators shall be able to configure Servers to accept
// UserIdentityTokens with invalid padding" (Part 4 §7.40.2.2).
//
// Regression: what followed the secret was not looked at.
func TestLegacyPasswordPadding(t *testing.T) {
	t.Parallel()
	key, cert := testUserCert(t)
	srv := newTestServer()
	srv.cfg.certificate = cert
	srv.cfg.privateKey = key
	svc := &SessionService{srv: srv}
	policy := ua.SecurityPolicyURIBasic256Sha256
	sc := uasc.NewCryptoChannel(&uasc.Config{SecurityPolicyURI: policy, SecurityMode: ua.MessageSecurityModeSign, Certificate: cert, LocalKey: key})
	enc, err := uapolicy.AsymmetricKeys(policy, nil, &key.PublicKey)
	require.NoError(t, err)
	nonce := []byte("0123456789abcdef0123456789abcdef")
	token := func(password string, padding []byte) *ua.UserNameIdentityToken {
		plain := binary.LittleEndian.AppendUint32(nil, uint32(len(password)+len(nonce)))
		plain = append(append(append(plain, password...), nonce...), padding...)
		data, err := enc.Encrypt(plain)
		require.NoError(t, err)
		return &ua.UserNameIdentityToken{Password: data, EncryptionAlgorithm: enc.EncryptionURI()}
	}
	decrypt := func(tok *ua.UserNameIdentityToken) (string, ua.StatusCode) {
		password, st := svc.decryptUserPassword(sc, &session{}, tok, nonce)
		return string(password), st
	}
	for _, padding := range [][]byte{nil, {0}, make([]byte, 50)} {
		password, st := decrypt(token("s3cret", padding))
		require.Equal(t, ua.StatusOK, st)
		require.Equal(t, "s3cret", password)
	}
	invalid := [][]byte{{1}, {0, 0, 7, 0}, append(make([]byte, 50), 1), []byte("\x04\x04\x04\x04")}
	for _, padding := range invalid {
		_, st := decrypt(token("s3cret", padding))
		require.Equal(t, ua.StatusBadIdentityTokenInvalid, st, "%x", padding)
	}

	// The longest secret of the legacy format that is decrypted.
	block := key.Size() - 42 // OAEP with SHA-1
	long := strings.Repeat("a", maxLegacySecretBlocks*block-4-len(nonce))
	password, st := decrypt(token(long, nil))
	require.Equal(t, ua.StatusOK, st, "a password of %d bytes", len(long))
	require.Equal(t, long, password)
	_, st = decrypt(token(long+"a", nil))
	require.Equal(t, ua.StatusBadIdentityTokenInvalid, st)

	require.NoError(t, AllowInvalidUserTokenPadding()(srv.cfg))
	for _, padding := range invalid {
		password, st := decrypt(token("s3cret", padding))
		require.Equal(t, ua.StatusOK, st, "%x", padding)
		require.Equal(t, "s3cret", password)
	}
}

// TestPasswordsOfClients: the passwords as the client of this library sends
// them, in the legacy format and, for more than 64 bytes, as an
// RsaEncryptedSecret (Part 4 §7.40.4).
func TestPasswordsOfClients(t *testing.T) {
	key, cert := testUserCert(t)
	srv := newTestServer()
	srv.cfg.certificate = cert
	srv.cfg.privateKey = key
	svc := &SessionService{srv: srv}
	nonce := []byte("0123456789abcdef0123456789abcdef")
	for _, policy := range []string{ua.SecurityPolicyURIBasic256Sha256, ua.SecurityPolicyURIAes128Sha256RsaOaep, ua.SecurityPolicyURIAes256Sha256RsaPss} {
		sc := uasc.NewCryptoChannel(&uasc.Config{SecurityPolicyURI: policy, SecurityMode: ua.MessageSecurityModeSign, Certificate: cert, LocalKey: key})
		for _, n := range []int{0, 1, 64, 65, 256, 10000} {
			want := strings.Repeat("p", n)
			data, alg, err := sc.EncryptUserPassword("", want, cert, nonce)
			require.NoError(t, err)
			got, st := svc.decryptUserPassword(sc, &session{}, &ua.UserNameIdentityToken{Password: data, EncryptionAlgorithm: alg}, nonce)
			require.Equal(t, ua.StatusOK, st, "%s, %d bytes", policy, n)
			require.Equal(t, want, string(got))
		}
	}
}
