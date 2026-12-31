// SPDX-License-Identifier: MIT

package uasc

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"fmt"
	"time"

	"github.com/cloudflare/circl/sign/ed448"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
)

// defaultSignLimit bounds a custom signer when the channel has no
// RequestTimeout.
const defaultSignLimit = 10 * time.Second

// customSigner reports whether key is application code: a crypto.Signer
// that is none of the keys of the standard library and of the library's
// Ed448, such as a key in an HSM or a key agent.
func customSigner(key crypto.PrivateKey) bool {
	switch key.(type) {
	case nil, *rsa.PrivateKey, *ecdsa.PrivateKey, ed25519.PrivateKey, ed448.PrivateKey:
		return false
	}
	return true
}

// signAsymmetric signs data, a chunk of an OpenSecureChannel message, with
// algo. A custom signer (customSigner) runs on a goroutine of its own, one
// at a time per channel, and is waited for at most the RequestTimeout of
// the channel: the renewal that signs holds the send gate, and requests
// wait for it. Its panic and runtime.Goexit are contained, and its
// signature is verified with the public key of the certificate before it
// is used.
//
// signAndEncrypt signs nothing with MessageSecurityModeNone, so a custom key
// configured with the None policy never comes here.
func (s *SecureChannel) signAsymmetric(algo *uapolicy.EncryptionAlgorithm, data []byte) ([]byte, error) {
	if !customSigner(s.cfg.localKey()) {
		return algo.Signature(data)
	}
	if !s.signing.CompareAndSwap(false, true) {
		return nil, fmt.Errorf("sechan: the signer has not returned from its last call: %w", ua.StatusBadResourceUnavailable)
	}
	type result struct {
		sig []byte
		err error
	}
	done := make(chan result, 1)
	// The signer may still read what it signs after its limit, when the
	// channel has the buffer of the message back for another one.
	data = bytes.Clone(data)
	go func() {
		r := result{err: fmt.Errorf("sechan: the signer exited its goroutine: %w", errors.ErrInvalidSecurityConfig)}
		defer func() {
			if v := recover(); v != nil {
				s.log.Error("the signer of the channel panicked", "channel_id", s.c.ID(), "panic_type", fmt.Sprintf("%T", v))
				r = result{err: fmt.Errorf("sechan: the signer panicked (%T): %w", v, errors.ErrInvalidSecurityConfig)}
			}
			// Free before the result is seen: the next chunk signs at once.
			s.signing.Store(false)
			done <- r
		}()
		sig, err := algo.Signature(data)
		r = result{sig, err}
	}()
	limit := s.cfg.RequestTimeout
	if limit <= 0 {
		limit = defaultSignLimit
	}
	t := time.NewTimer(limit)
	defer t.Stop()
	var r result
	select {
	case r = <-done:
	case <-t.C:
		s.log.Error("the signer of the channel did not return in time", "channel_id", s.c.ID(), "limit", limit)
		return nil, fmt.Errorf("sechan: the signer did not return within %v: %w", limit, ua.StatusBadTimeout)
	}
	if r.err != nil {
		return nil, r.err
	}
	pub, err := uapolicy.CertificatePublicKey(s.cfg.Certificate)
	if err != nil {
		return nil, err
	}
	verifier, err := uapolicy.AsymmetricKeys(s.cfg.SecurityPolicyURI, nil, pub)
	if err != nil {
		return nil, err
	}
	if err := verifier.VerifySignature(data, r.sig); err != nil {
		return nil, fmt.Errorf("sechan: the signer returned a signature the certificate does not verify: %w", err)
	}
	return r.sig, nil
}
