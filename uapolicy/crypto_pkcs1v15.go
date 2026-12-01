// SPDX-License-Identifier: MIT

package uapolicy

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"

	// Force compilation of required hashing algorithms, although we don't directly use the packages.
	_ "crypto/sha1"
	_ "crypto/sha256"

	"github.com/otfabric/go-opcua/ua"
)

const PKCS1v15MinPadding = 11

type PKCS1v15 struct {
	Hash       crypto.Hash
	PublicKey  *rsa.PublicKey
	PrivateKey *rsa.PrivateKey
}

func (s *PKCS1v15) Decrypt(src []byte) ([]byte, error) {
	if s.PrivateKey == nil {
		return nil, ua.StatusBadSecurityChecksFailed
	}

	return decryptBlocks(src, s.PrivateKey.Size(), func(block []byte) ([]byte, error) {
		//lint:ignore SA1019 required by SecurityPolicy Basic128Rsa15
		return rsa.DecryptPKCS1v15(rand.Reader, s.PrivateKey, block) //nolint:staticcheck // SA1019: required by SecurityPolicy Basic128Rsa15
	})
}

// decryptBlocks decrypts every block of src, also those after one that fails: the
// work does not tell which one it was. The error is that of the first.
func decryptBlocks(src []byte, size int, decrypt func(block []byte) ([]byte, error)) ([]byte, error) {
	var plaintext []byte
	var failed error
	for len(src) > 0 {
		n := min(size, len(src))
		p, err := decrypt(src[:n])
		if err != nil && failed == nil {
			failed = err
		}
		plaintext = append(plaintext, p...)
		src = src[n:]
	}
	if failed != nil {
		return nil, failed
	}
	return plaintext, nil
}

func (s *PKCS1v15) Encrypt(src []byte) ([]byte, error) {
	if s.PublicKey == nil {
		return nil, ua.StatusBadSecurityChecksFailed
	}

	rng := rand.Reader

	var ciphertext []byte

	maxBlock := s.PublicKey.Size() - PKCS1v15MinPadding
	srcRemaining := len(src)
	start := 0
	for srcRemaining > 0 {
		end := start + maxBlock
		if end > len(src) {
			end = len(src)
		}

		// RSA PKCS #1 v1.5 encryption is what the (deprecated, off by
		// default) SecurityPolicy Basic128Rsa15 specifies; there is no
		// substitute within that policy.
		//lint:ignore SA1019 required by SecurityPolicy Basic128Rsa15
		c, err := rsa.EncryptPKCS1v15(rng, s.PublicKey, src[start:end]) //nolint:staticcheck // SA1019: required by SecurityPolicy Basic128Rsa15
		if err != nil {
			return nil, err
		}

		ciphertext = append(ciphertext, c...)
		start = end
		srcRemaining = len(src) - start
	}

	return ciphertext, nil
}

func (s *PKCS1v15) Signature(msg []byte) ([]byte, error) {
	if s.PrivateKey == nil {
		return nil, ua.StatusBadSecurityChecksFailed
	}

	rng := rand.Reader

	h := s.Hash.New()
	if _, err := h.Write(msg); err != nil {
		return nil, err
	}
	hashed := h.Sum(nil)

	return rsa.SignPKCS1v15(rng, s.PrivateKey, s.Hash, hashed[:])
}

func (s *PKCS1v15) Verify(msg, signature []byte) error {
	if s.PublicKey == nil {
		return ua.StatusBadSecurityChecksFailed
	}

	h := s.Hash.New()
	if _, err := h.Write(msg); err != nil {
		return err
	}
	hashed := h.Sum(nil)
	return rsa.VerifyPKCS1v15(s.PublicKey, s.Hash, hashed[:], signature)
}
