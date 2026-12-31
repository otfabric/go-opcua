// SPDX-License-Identifier: MIT

package uapolicy

import (
	"crypto/aes"
	"crypto/cipher"
	"fmt"

	"github.com/otfabric/go-opcua/errors"
)

const (
	AESBlockSize  = aes.BlockSize
	AESMinPadding = 0
)

type AES struct {
	KeyLength int
	IV        []byte
	Secret    []byte

	// key is the cipher of an AES of newAES, whose fields do not change.
	key cipher.Block
}

// newAES returns the AES of the messages of a SecurityToken. It expands the key
// once, not for each of them.
func newAES(keyLength int, iv, secret []byte) *AES {
	a := &AES{KeyLength: keyLength, IV: iv, Secret: secret}
	a.key, _ = a.block() // an error is one of each use as well
	return a
}

// block returns the cipher for the key. Encrypt and Decrypt use the same key
// and both reject a key whose length is not KeyLength bits, or an IV that is
// not one block long (cipher.NewCBC* panics on that).
func (a *AES) block() (cipher.Block, error) {
	if a.key != nil {
		return a.key, nil
	}
	if len(a.Secret)*8 != a.KeyLength {
		return nil, fmt.Errorf("%w: AES key of %d bits, want %d", errors.ErrInvalidSecurityConfig, len(a.Secret)*8, a.KeyLength)
	}
	if len(a.IV) != aes.BlockSize {
		return nil, fmt.Errorf("%w: AES IV of %d bytes, want %d", errors.ErrInvalidSecurityConfig, len(a.IV), aes.BlockSize)
	}
	return aes.NewCipher(a.Secret)
}

func (a *AES) Decrypt(src []byte) ([]byte, error) { return a.decrypt(nil, src) }

// decrypt writes in dst, which is src or nil for a new slice.
func (a *AES) decrypt(dst, src []byte) ([]byte, error) {
	block, err := a.block()
	if err != nil {
		return nil, err
	}

	if len(src) < aes.BlockSize {
		return nil, errors.ErrInvalidCiphertext
	}

	// CBC mode always works in whole blocks.
	if len(src)%aes.BlockSize != 0 {
		return nil, errors.ErrInvalidCiphertext
	}

	if dst == nil {
		dst = make([]byte, len(src))
	}
	mode := cipher.NewCBCDecrypter(block, a.IV)
	mode.CryptBlocks(dst, src)
	return dst, nil
}

func (a *AES) Encrypt(src []byte) ([]byte, error) { return a.encrypt(nil, src) }

// encrypt writes in dst, which is src or nil for a new slice.
func (a *AES) encrypt(dst, src []byte) ([]byte, error) {
	// CBC mode always works in whole blocks.
	if len(src)%aes.BlockSize != 0 {
		return nil, errors.ErrInvalidPlaintext
	}

	block, err := a.block()
	if err != nil {
		return nil, err
	}

	if dst == nil {
		dst = make([]byte, len(src))
	}
	mode := cipher.NewCBCEncrypter(block, a.IV)
	mode.CryptBlocks(dst, src)
	return dst, nil
}
