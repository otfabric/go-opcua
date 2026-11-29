// SPDX-License-Identifier: MIT

package uasc

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uacp"
)

// TestObsoleteSecurityPolicies: every way to use an obsolete policy as a
// client needs its URI in the Config: the SecureChannel of each transport,
// and the secret and the signature of a user identity token.
func TestObsoleteSecurityPolicies(t *testing.T) {
	t.Parallel()
	p, err := testpki.Get()
	require.NoError(t, err)
	nonce := make([]byte, 32)
	for _, policy := range []string{ua.SecurityPolicyURIBasic128Rsa15, ua.SecurityPolicyURIBasic256} {
		config := func(channel string, allowed ...string) *Config {
			mode := ua.MessageSecurityModeSignAndEncrypt
			if channel == ua.SecurityPolicyURINone {
				mode = ua.MessageSecurityModeNone
			}
			return &Config{SecurityPolicyURI: channel, SecurityMode: mode, Certificate: p.ClientCert, LocalKey: p.ClientKey,
				UserKey: p.ClientKey, RemoteCertificate: p.ServerCert, ObsoleteSecurityPolicies: allowed, Logger: testLogger}
		}
		for name, use := range map[string]func(cfg *Config) error{
			"uacp": func(cfg *Config) error {
				_, err := NewSecureChannel("opc.tcp://localhost:4840", &uacp.Conn{}, cfg, make(chan error, 1))
				return err
			},
			"https": func(cfg *Config) error {
				_, err := NewHTTPSChannel("opc.https://localhost:443", nil, cfg, make(chan error, 1))
				return err
			},
			"https json": func(cfg *Config) error {
				_, err := NewHTTPSJSONChannel("opc.https://localhost:443", nil, cfg, make(chan error, 1))
				return err
			},
			"password of the channel policy": func(cfg *Config) error {
				_, _, err := NewCryptoChannel(cfg).EncryptUserPassword("", "secret", p.ServerCert, nonce)
				return err
			},
			"issued token of the channel policy": func(cfg *Config) error {
				_, err := NewCryptoChannel(cfg).EncryptIssuedToken("", []byte("token"), p.ServerCert, nonce)
				return err
			},
			"user signature of the channel policy": func(cfg *Config) error {
				_, _, err := NewCryptoChannel(cfg).NewSessionUserTokenSignature("", p.ServerCert, nonce, nonce)
				return err
			},
		} {
			require.ErrorIs(t, use(config(policy)), errors.ErrObsoleteSecurityPolicy, name)
			require.ErrorIs(t, use(config(policy, ua.SecurityPolicyURIBasic256Sha256)), errors.ErrObsoleteSecurityPolicy, name)
			require.NoError(t, use(config(policy, policy)), name)
			require.NoError(t, use(config(ua.SecurityPolicyURIBasic256Sha256)), name)
		}

		// The policy of the token, on a channel with another one.
		for _, channel := range []string{ua.SecurityPolicyURINone, ua.SecurityPolicyURIBasic256Sha256} {
			for _, allowed := range [][]string{nil, {policy}} {
				s := NewCryptoChannel(config(channel, allowed...))
				_, _, errPassword := s.EncryptUserPassword(policy, "secret", p.ServerCert, nonce)
				_, _, errSignature := s.NewUserTokenSignature(policy, p.ServerCert, nonce)
				if allowed != nil {
					require.NoError(t, errPassword)
					require.NoError(t, errSignature)
					continue
				}
				require.ErrorIs(t, errPassword, errors.ErrObsoleteSecurityPolicy)
				require.ErrorIs(t, errSignature, errors.ErrObsoleteSecurityPolicy)
			}
		}

		// A Config that changes after the channel was made.
		cfg := config(ua.SecurityPolicyURIBasic256Sha256)
		s, err := NewSecureChannel("opc.tcp://localhost:4840", &uacp.Conn{}, cfg, make(chan error, 1))
		require.NoError(t, err)
		cfg.SecurityPolicyURI = policy
		require.ErrorIs(t, s.Open(context.Background()), errors.ErrObsoleteSecurityPolicy)
	}
}
