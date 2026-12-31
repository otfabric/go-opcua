// SPDX-License-Identifier: MIT

package uasc

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"io"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
	"github.com/stretchr/testify/require"
)

// hsmSigner is a custom crypto.Signer: it signs with key, unless sign
// replaces it.
type hsmSigner struct {
	key   crypto.Signer
	calls atomic.Int32
	sign  func(digest []byte) ([]byte, error)
}

func (h *hsmSigner) Public() crypto.PublicKey { return h.key.Public() }

func (h *hsmSigner) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	h.calls.Add(1)
	if h.sign != nil {
		return h.sign(digest)
	}
	return h.key.Sign(r, digest, opts)
}

// A custom signer opens and renews the channel of every ECC policy (the RSA
// ones decrypt with the key: it is an *rsa.PrivateKey), on a goroutine of
// its own.
func TestCustomSignerOpensAndRenews(t *testing.T) {
	for _, pol := range covPolicies {
		if pol.curve == "" {
			continue
		}
		t.Run(pol.name, func(t *testing.T) {
			h := &hsmSigner{}
			p := newCovPair(t, pol, covOpts{tweakClient: func(c *Config) {
				h.key = c.LocalPrivateKey
				c.LocalPrivateKey = h
			}})
			require.NoError(t, p.client.Renew(context.Background()))
			p.read(t, 1)
			require.GreaterOrEqual(t, h.calls.Load(), int32(2))
		})
	}
}

// A custom signer that fails, panics, exits its goroutine, returns a wrong
// signature or does not return fails the opening of the channel, bounded.
func TestCustomSignerFailures(t *testing.T) {
	for name, tc := range map[string]struct {
		sign    func(h *hsmSigner, release chan struct{}) func([]byte) ([]byte, error)
		timeout time.Duration
		want    error
	}{
		"panics": {sign: func(*hsmSigner, chan struct{}) func([]byte) ([]byte, error) {
			return func([]byte) ([]byte, error) { panic("hsm") }
		}},
		"exits": {sign: func(*hsmSigner, chan struct{}) func([]byte) ([]byte, error) {
			return func([]byte) ([]byte, error) { runtime.Goexit(); return nil, nil }
		}},
		"wrong signature": {sign: func(*hsmSigner, chan struct{}) func([]byte) ([]byte, error) {
			return func([]byte) ([]byte, error) { return make([]byte, 64), nil }
		}},
		"blocks": {sign: func(_ *hsmSigner, release chan struct{}) func([]byte) ([]byte, error) {
			return func([]byte) ([]byte, error) { <-release; return nil, io.EOF }
		}, timeout: 50 * time.Millisecond, want: ua.StatusBadTimeout},
	} {
		t.Run(name, func(t *testing.T) {
			release := make(chan struct{})
			defer close(release)
			h := &hsmSigner{}
			p := newCovPair(t, covECC, covOpts{noOpen: true, tweakClient: func(c *Config) {
				h.key = c.LocalPrivateKey
				c.LocalPrivateKey = h
				if tc.timeout > 0 {
					c.RequestTimeout = tc.timeout
				}
			}})
			h.sign = tc.sign(h, release)
			err := p.client.Open(context.Background())
			require.ErrorIs(t, err, ua.StatusBadSecurityChecksFailed)
			if tc.want != nil {
				require.ErrorIs(t, err, tc.want)
				// The signer that has not returned keeps the next one out.
				err = p.client.Open(context.Background())
				require.ErrorIs(t, err, ua.StatusBadResourceUnavailable)
			}
		})
	}
}

// A custom signer that returns after its limit reads the message it was given,
// not what the channel writes to the buffer afterwards.
func TestCustomSignerKeepsItsMessage(t *testing.T) {
	pol := covCurve25519 // its signer gets the message itself
	h := &hsmSigner{}
	p := newCovPair(t, pol, covOpts{noOpen: true, tweakClient: func(c *Config) {
		h.key = c.LocalPrivateKey
		c.LocalPrivateKey = h
		c.RequestTimeout = time.Millisecond
	}})
	release, got := make(chan struct{}), make(chan string, 1)
	h.sign = func(msg []byte) ([]byte, error) {
		<-release
		got <- string(msg)
		return nil, io.EOF
	}
	algo, err := uapolicy.AsymmetricKeys(pol.uri, h, nil)
	require.NoError(t, err)
	buf := []byte("chunk")
	_, err = p.client.signAsymmetric(algo, buf)
	require.ErrorIs(t, err, ua.StatusBadTimeout)
	copy(buf, "other")
	close(release)
	require.Equal(t, "chunk", <-got)
}

// Without a RequestTimeout a custom signer is waited for defaultSignLimit.
func TestCustomSignerDefaultLimit(t *testing.T) {
	h := &hsmSigner{}
	p := newCovPair(t, covECC, covOpts{noOpen: true, tweakClient: func(c *Config) {
		h.key = c.LocalPrivateKey
		c.LocalPrivateKey = h
	}})
	p.client.cfg.RequestTimeout = 0
	algo, err := uapolicy.AsymmetricKeys(covECC.uri, h, nil)
	require.NoError(t, err)
	// The chunks of one message are signed back to back: the channel is
	// free for the next as soon as a signature is returned.
	for range 50 {
		sig, err := p.client.signAsymmetric(algo, []byte("chunk"))
		require.NoError(t, err)
		require.NotEmpty(t, sig)
	}
}

// A custom signer's signature is checked with the certificate: one by
// another key, and any when the certificate or the policy is unusable,
// fails.
func TestCustomSignerVerification(t *testing.T) {
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	h := &hsmSigner{sign: func(digest []byte) ([]byte, error) { return other.Sign(rand.Reader, digest, crypto.SHA256) }}
	p := newCovPair(t, covECC, covOpts{noOpen: true, tweakClient: func(c *Config) {
		h.key = c.LocalPrivateKey
		c.LocalPrivateKey = h
	}})
	err = p.client.Open(context.Background())
	require.ErrorIs(t, err, ua.StatusBadSecurityChecksFailed)
	require.ErrorContains(t, err, "the certificate does not verify")

	h.sign = nil
	algo, err := uapolicy.AsymmetricKeys(covECC.uri, h, nil)
	require.NoError(t, err)
	cert := p.client.cfg.Certificate
	p.client.cfg.Certificate = []byte("not a certificate")
	_, err = p.client.signAsymmetric(algo, []byte("chunk"))
	require.Error(t, err)
	p.client.cfg.Certificate = cert
	p.client.cfg.SecurityPolicyURI = "urn:unknown"
	_, err = p.client.signAsymmetric(algo, []byte("chunk"))
	require.Error(t, err)
}
