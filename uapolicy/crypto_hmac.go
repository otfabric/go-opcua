// SPDX-License-Identifier: MIT

package uapolicy

import (
	"crypto"
	"crypto/hmac"
	"hash"
	"sync"

	"github.com/otfabric/go-opcua/errors"
)

type HMAC struct {
	Hash   crypto.Hash
	Secret []byte

	// states has the hash.Hash of an HMAC of newHMAC, whose fields do not
	// change: one that is used again does not hash the key again.
	states *sync.Pool
}

// newHMAC returns the HMAC of the messages of a SecurityToken.
func newHMAC(h crypto.Hash, secret []byte) *HMAC {
	return &HMAC{Hash: h, Secret: secret, states: &sync.Pool{New: func() any { return hmac.New(h.New, secret) }}}
}

// sum returns the MAC of msg. Write of a hash.Hash never returns an error.
func (s *HMAC) sum(msg []byte) []byte {
	if s.states == nil {
		h := hmac.New(s.Hash.New, s.Secret)
		_, _ = h.Write(msg)
		return h.Sum(nil)
	}
	h := s.states.Get().(hash.Hash)
	defer s.states.Put(h)
	h.Reset()
	_, _ = h.Write(msg)
	return h.Sum(nil)
}

func (s *HMAC) Signature(msg []byte) ([]byte, error) {
	return s.sum(msg), nil
}

func (s *HMAC) Verify(msg, signature []byte) error {
	if !hmac.Equal(s.sum(msg), signature) {
		return errors.ErrSignatureValidationFailed
	}
	return nil
}
