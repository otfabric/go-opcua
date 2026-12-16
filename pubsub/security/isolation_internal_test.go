// SPDX-License-Identifier: MIT

package security

import (
	"crypto/rand"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestKeyServiceCallsWithoutLock: the clock (WithClock) and the random
// source (WithRandom) of the application are never called with a lock of
// the KeyService held (callback isolation §4.2).
func TestKeyServiceCallsWithoutLock(t *testing.T) {
	var ks *KeyService
	var calls, locked atomic.Int32
	check := func() {
		calls.Add(1)
		if ks == nil {
			return
		}
		if !ks.mu.TryLock() {
			locked.Add(1)
			return
		}
		ks.mu.Unlock()
	}
	base := time.Now()
	var step atomic.Int64
	clock := func() time.Time {
		check()
		return base.Add(time.Duration(step.Load()))
	}
	random := readerFunc(func(b []byte) (int, error) {
		check()
		return rand.Read(b)
	})
	ks = NewKeyService(WithClock(clock), WithRandom(random))
	require.NoError(t, ks.AddSecurityGroup(group("sg", 1, 1)))
	_, err := ks.GetSecurityKeys("sg", 0, 0)
	require.NoError(t, err)
	step.Add(int64(time.Hour)) // rotation when the keys are read
	_, err = ks.GetSecurityKeys("sg", 0, 0)
	require.NoError(t, err)
	require.NoError(t, ks.ForceKeyRotation("sg"))
	require.NoError(t, ks.InvalidateKeys("sg"))
	src, err := ks.KeySource("sg")
	require.NoError(t, err)
	_, err = src.CurrentKeys()
	require.NoError(t, err)
	require.NotZero(t, calls.Load())
	require.Zero(t, locked.Load(), "called with the lock of the KeyService held")
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(b []byte) (int, error) { return f(b) }
