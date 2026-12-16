// SPDX-License-Identifier: MIT

package security

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"fmt"
	"io"
	"sync/atomic"
)

// drbgSeed is the length of a seed of keyDRBG: an AES-256 key and a CTR IV.
const drbgSeed = 32 + aes.BlockSize

// keyDRBG is the source of the key material a KeyService generates under
// its lock: AES-256 in CTR mode, seeded from the random source of the
// application (WithRandom), which is read without a lock of the KeyService
// (callback isolation §4.2). Read is called under the lock of the
// KeyService only; reseed with the seed read before it.
type keyDRBG struct {
	stream cipher.Stream
	err    error // of the last seed: key generation fails with it
	// used is set when key material was drawn since the last seed: the
	// next KeyService.lock reads a new one.
	used atomic.Bool
}

// errNotSeeded is the state of a keyDRBG before its first seed.
var errNotSeeded = errors.New("pubsub/security: the key source is not seeded")

// newKeyDRBG returns a keyDRBG that the first KeyService.lock seeds.
func newKeyDRBG() *keyDRBG {
	d := &keyDRBG{err: errNotSeeded}
	d.used.Store(true)
	return d
}

// readSeed reads a seed from src, the source of the application: never
// under a lock of the KeyService.
func readSeed(src io.Reader) ([]byte, error) {
	seed := make([]byte, drbgSeed)
	if _, err := io.ReadFull(src, seed); err != nil {
		return nil, fmt.Errorf("pubsub/security: random: %w", err)
	}
	return seed, nil
}

// reseed replaces the state with seed, or keeps err for the next Read.
func (d *keyDRBG) reseed(seed []byte, err error) {
	if err != nil {
		d.stream, d.err = nil, err
		d.used.Store(true) // try again at the next lock
		return
	}
	d.used.Store(false)
	block, err := aes.NewCipher(seed[:32])
	if err != nil {
		d.stream, d.err = nil, err
		return
	}
	d.stream, d.err = cipher.NewCTR(block, seed[32:]), nil
}

// Read fills p with key material.
func (d *keyDRBG) Read(p []byte) (int, error) {
	if d.err != nil {
		return 0, d.err
	}
	clear(p)
	d.stream.XORKeyStream(p, p)
	d.used.Store(true)
	return len(p), nil
}
