// SPDX-License-Identifier: MIT

// Package signercache keeps the public key of a crypto.Signer of the
// application, read once where the application configures the key, so that
// the library never calls its Public method again (callback isolation §4.1:
// the key of an HSM or a key agent is application code).
package signercache

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"

	"github.com/cloudflare/circl/sign/ed448"
)

// Signer is a crypto.Signer of the application with its public key.
type Signer struct {
	crypto.Signer
	pub crypto.PublicKey
}

// Public returns the public key read by Wrap.
func (s *Signer) Public() crypto.PublicKey { return s.pub }

// Wrap returns key itself when it is a key of the standard library or the
// library's Ed448 key, or nil; otherwise a Signer with its public key, read
// now, on the caller's goroutine.
func Wrap(key crypto.Signer) crypto.Signer {
	switch key.(type) {
	case nil, *rsa.PrivateKey, *ecdsa.PrivateKey, ed25519.PrivateKey, ed448.PrivateKey, *Signer:
		return key
	}
	pub := publicOf(key)
	if pub == nil {
		// A key that has none yet (a token not connected) or panics is
		// asked again where it is used, as before.
		return key
	}
	return &Signer{Signer: key, pub: pub}
}

// publicOf returns key.Public(), nil if it panics.
func publicOf(key crypto.Signer) (pub crypto.PublicKey) {
	defer func() {
		if recover() != nil {
			pub = nil
		}
	}()
	return key.Public()
}
