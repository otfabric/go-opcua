// SPDX-License-Identifier: MIT

package server

import (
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
