// SPDX-License-Identifier: MIT

package uasc

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
	"github.com/stretchr/testify/require"
)

func testRSACert(t *testing.T) (*rsa.PrivateKey, []byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "go-opcua-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return key, der
}

func TestSecureChannelCrypto_SessionSignatureRoundTrip(t *testing.T) {
	localKey, localCert := testRSACert(t)
	remoteKey, remoteCert := testRSACert(t)
	nonce := []byte("session-nonce-0123456789abcdef")

	local := &SecureChannel{cfg: &Config{
		SecurityMode:      ua.MessageSecurityModeSignAndEncrypt,
		SecurityPolicyURI: ua.SecurityPolicyURIBasic256Sha256,
		LocalKey:          localKey,
		Certificate:       localCert,
	}}
	remote := &SecureChannel{cfg: &Config{
		SecurityMode:      ua.MessageSecurityModeSignAndEncrypt,
		SecurityPolicyURI: ua.SecurityPolicyURIBasic256Sha256,
		LocalKey:          remoteKey,
		Certificate:       remoteCert,
	}}

	sig, alg, err := local.NewSessionSignature(remoteCert, nonce)
	require.NoError(t, err)
	require.NotEmpty(t, sig)
	require.NotEmpty(t, alg)
	require.NoError(t, remote.VerifySessionSignature(localCert, nonce, sig))

	tampered := append([]byte(nil), sig...)
	tampered[0] ^= 0xff
	require.Error(t, remote.VerifySessionSignature(localCert, nonce, tampered))
}

func TestSecureChannelCrypto_InvalidCertErrors(t *testing.T) {
	key, cert := testRSACert(t)
	sc := &SecureChannel{cfg: &Config{
		SecurityMode:      ua.MessageSecurityModeSign,
		SecurityPolicyURI: ua.SecurityPolicyURIBasic256Sha256,
		LocalKey:          key,
		UserKey:           key,
		Certificate:       cert,
	}}
	bad := []byte("not-a-certificate")
	_, _, err := sc.NewSessionSignature(bad, []byte("n"))
	require.Error(t, err)
	require.Error(t, sc.VerifySessionSignature(bad, []byte("n"), []byte("sig")))
	_, _, err = sc.EncryptUserPassword(ua.SecurityPolicyURIBasic256Sha256, "pw", bad, []byte("n"))
	require.Error(t, err)
	_, _, err = sc.NewUserTokenSignature(ua.SecurityPolicyURIBasic256Sha256, bad, []byte("n"))
	require.Error(t, err)
}

// TestSecureChannelCrypto_SecretsOfTokens: an issued token is an
// RsaEncryptedSecret under an RSA policy (Part 4 §7.40.6), and a secret whose
// token policy is None is not sent over a channel that only signs (§7.40.4,
// Table 189: "Invalid configuration shall be rejected").
//
// Regression: both were sent in clear text.
func TestSecureChannelCrypto_SecretsOfTokens(t *testing.T) {
	key, cert := testRSACert(t)
	none, b256 := ua.SecurityPolicyURINone, ua.SecurityPolicyURIBasic256Sha256
	nonce := []byte("0123456789abcdef0123456789abcdef")
	for _, tc := range []struct {
		name    string
		channel string
		mode    ua.MessageSecurityMode
		direct  bool
		token   string // SecurityPolicy of the UserTokenPolicy
		clear   bool
		err     error
	}{
		{"None", none, ua.MessageSecurityModeNone, false, "", true, nil},
		{"None, None", none, ua.MessageSecurityModeNone, false, none, true, nil},
		{"None, RSA", none, ua.MessageSecurityModeNone, false, b256, false, nil},
		{"Sign", b256, ua.MessageSecurityModeSign, false, "", false, nil},
		{"Sign, RSA", b256, ua.MessageSecurityModeSign, false, ua.SecurityPolicyURIAes256Sha256RsaPss, false, nil},
		{"Sign, None", b256, ua.MessageSecurityModeSign, false, none, false, errors.ErrInvalidSecurityConfig},
		{"None over TLS, None", none, ua.MessageSecurityModeNone, true, none, true, nil},
		{"Sign over TLS", b256, ua.MessageSecurityModeSign, true, "", false, nil},
		{"Sign over TLS, RSA", b256, ua.MessageSecurityModeSign, true, ua.SecurityPolicyURIAes256Sha256RsaPss, false, nil},
		{"Sign over TLS, None", b256, ua.MessageSecurityModeSign, true, none, false, errors.ErrInvalidSecurityConfig},
		{"SignAndEncrypt", b256, ua.MessageSecurityModeSignAndEncrypt, false, "", false, nil},
		{"SignAndEncrypt, None", b256, ua.MessageSecurityModeSignAndEncrypt, false, none, true, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sc := &SecureChannel{cfg: &Config{SecurityPolicyURI: tc.channel, SecurityMode: tc.mode}}
			if tc.direct {
				sc.direct = &directTransport{}
			}
			data, err := sc.EncryptIssuedToken(tc.token, []byte("token"), cert, nonce)
			password, _, perr := sc.EncryptUserPassword(tc.token, "token", cert, nonce)
			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)
				require.ErrorIs(t, perr, tc.err)
				return
			}
			require.NoError(t, err)
			require.NoError(t, perr)
			require.Equal(t, tc.clear, string(data) == "token")
			require.Equal(t, tc.clear, string(password) == "token")
			if tc.clear {
				return
			}
			policy := tc.token
			if policy == "" {
				policy = tc.channel
			}
			secret, err := uapolicy.DecryptRSASecret(policy, key, cert, data)
			require.NoError(t, err)
			require.Equal(t, "token", string(secret.Secret))
			require.Equal(t, nonce, secret.Nonce)
		})
	}
	_, err := (&SecureChannel{cfg: &Config{SecurityPolicyURI: b256}}).EncryptIssuedToken("", []byte("token"), []byte("no certificate"), nonce)
	require.Error(t, err)
}

// TestSecureChannelCrypto_LongPassword: "When using an RSA based SecurityPolicy
// and the password exceeds 64 bytes, it is encrypted and serialized as described
// in 7.40.2.4" (Part 4 §7.40.4); the bytes are those of the UTF-8 string.
//
// Regression: every password was sent in the legacy format.
func TestSecureChannelCrypto_LongPassword(t *testing.T) {
	key, cert := testRSACert(t)
	nonce := []byte("0123456789abcdef0123456789abcdef")
	for _, policy := range []string{
		ua.SecurityPolicyURIBasic128Rsa15, ua.SecurityPolicyURIBasic256, ua.SecurityPolicyURIBasic256Sha256,
		ua.SecurityPolicyURIAes128Sha256RsaOaep, ua.SecurityPolicyURIAes256Sha256RsaPss,
	} {
		for _, tc := range []struct {
			password string
			secret   bool
		}{
			{"", false},
			{strings.Repeat("a", 64), false},
			{strings.Repeat("a", 65), true},
			{strings.Repeat("é", 32), false},
			{strings.Repeat("é", 33), true},
			{strings.Repeat("a", 5000), true},
		} {
			sc := &SecureChannel{cfg: &Config{SecurityPolicyURI: policy, SecurityMode: ua.MessageSecurityModeSign, ObsoleteSecurityPolicies: []string{policy}}}
			data, alg, err := sc.EncryptUserPassword("", tc.password, cert, nonce)
			require.NoError(t, err)
			require.Equal(t, tc.secret, uapolicy.IsRSASecret(data), "%s, %d bytes", policy, len(tc.password))
			// "EncryptionAlgorithm: The URI of the AsymmetricEncryptionAlgorithm" (Table 188).
			enc, err := uapolicy.AsymmetricKeys(policy, key, &key.PublicKey)
			require.NoError(t, err)
			require.Equal(t, enc.EncryptionURI(), alg)
			if !tc.secret {
				continue
			}
			secret, err := uapolicy.DecryptRSASecret(policy, key, cert, data)
			require.NoError(t, err)
			require.Equal(t, tc.password, string(secret.Secret))
			require.Equal(t, nonce, secret.Nonce)
		}
	}
}

func TestSecureChannelCrypto_EncryptUserPassword_RoundTrip(t *testing.T) {
	localKey, localCert := testRSACert(t)
	remoteKey, remoteCert := testRSACert(t)
	nonce := []byte("user-nonce")

	sc := &SecureChannel{cfg: &Config{
		SecurityMode:      ua.MessageSecurityModeSignAndEncrypt,
		SecurityPolicyURI: ua.SecurityPolicyURIBasic256Sha256,
		LocalKey:          localKey,
		Certificate:       localCert,
	}}

	cipher, alg, err := sc.EncryptUserPassword("", "s3cret", remoteCert, nonce)
	require.NoError(t, err)
	require.NotEmpty(t, cipher)
	require.NotEmpty(t, alg)

	enc, err := uapolicy.Asymmetric(ua.SecurityPolicyURIBasic256Sha256, remoteKey, &localKey.PublicKey)
	require.NoError(t, err)
	plain, err := enc.Decrypt(cipher)
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(plain), 4)
	n := binary.LittleEndian.Uint32(plain[:4])
	require.Equal(t, uint32(len("s3cret")+len(nonce)), n)
	require.Equal(t, append([]byte("s3cret"), nonce...), plain[4:])
}

func TestSecureChannelCrypto_NewUserTokenSignature(t *testing.T) {
	userKey, userCert := testRSACert(t)
	_, peerCert := testRSACert(t)
	nonce := []byte("tok-nonce")

	sc := &SecureChannel{cfg: &Config{
		SecurityMode:      ua.MessageSecurityModeSignAndEncrypt,
		SecurityPolicyURI: ua.SecurityPolicyURIBasic256Sha256,
		UserKey:           userKey,
		Certificate:       userCert,
	}}

	sig, alg, err := sc.NewUserTokenSignature("", peerCert, nonce)
	require.NoError(t, err)
	require.NotEmpty(t, sig)
	require.NotEmpty(t, alg)

	// Verify with peer-side asymmetric VerifySignature over cert||nonce.
	enc, err := uapolicy.Asymmetric(ua.SecurityPolicyURIBasic256Sha256, nil, &userKey.PublicKey)
	require.NoError(t, err)
	require.NoError(t, enc.VerifySignature(append(peerCert, nonce...), sig))
}
