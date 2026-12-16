// SPDX-License-Identifier: MIT

package security

import (
	"context"
	"crypto/rand"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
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

// TestKeyPusherCloseBounded: a Dial that ignores the cancellation does not
// hold Close beyond its bound, and an OnChange function that blocks holds
// back no push and no change.
func TestKeyPusherCloseBounded(t *testing.T) {
	ks := NewKeyService()
	release := make(chan struct{})
	dialing := make(chan struct{}, 1)
	p, err := NewKeyPusher(ks, KeyPusherConfig{Dial: func(context.Context, PushTarget) (PushSession, error) {
		select {
		case dialing <- struct{}{}:
		default:
		}
		<-release
		return nil, errors.New("late")
	}})
	require.NoError(t, err)
	blocked := make(chan struct{})
	cancel := p.OnChange(func(string) { <-blocked })
	defer cancel()
	require.NoError(t, ks.AddSecurityGroup(SecurityGroupConfig{SecurityGroupID: "g", SecurityPolicyURI: PolicyURIAes256CTR, KeyLifetime: time.Hour, MaxFutureKeyCount: 1, MaxPastKeyCount: 1}))
	tgt := PushTarget{ApplicationURI: "urn:t", EndpointURL: "opc.tcp://h:4840", SecurityPolicyURI: ua.SecurityPolicyURIBasic256Sha256, RequestedKeyCount: 3, RetryInterval: time.Hour}
	require.NoError(t, p.AddPushTarget(tgt)) // returns although OnChange blocks
	_, err = p.ConnectSecurityGroup("urn:t", "g")
	require.NoError(t, err)
	<-dialing
	defer close(release)
	old := closeBound
	closeBound = 50 * time.Millisecond
	defer func() { closeBound = old }()
	close(blocked)
	require.ErrorIs(t, p.Close(), ErrCloseTimeout)
	require.ErrorIs(t, p.Close(), ErrCloseTimeout, "later calls return what the first returned")

	// An observer that does not return, and one that panics.
	stuck := make(chan struct{})
	q, err := NewKeyPusher(NewKeyService(), KeyPusherConfig{Dial: func(context.Context, PushTarget) (PushSession, error) { return nil, errors.New("no") }})
	require.NoError(t, err)
	q.OnChange(func(string) { panic("observer") })
	q.OnChange(func(string) { <-stuck })
	require.NoError(t, q.AddPushTarget(tgt))
	require.ErrorIs(t, q.Close(), ErrCloseTimeout)
	close(stuck)
	require.Eventually(t, func() bool { return q.ObserverPanics() == 1 }, 5*time.Second, time.Millisecond)
}

// The code under the locks uses the clock reading of the goroutine that
// holds them, stored once it has them.
func TestClockOfTheHolder(t *testing.T) {
	t1 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	now := t1
	ks := NewKeyService(WithClock(func() time.Time { return now }))
	ks.lock()
	require.Equal(t, t1, ks.clockAt())
	ks.mu.Unlock()
	p, err := NewKeyPusher(ks, KeyPusherConfig{Dial: func(context.Context, PushTarget) (PushSession, error) { return nil, errors.New("no") }})
	require.NoError(t, err)
	defer func() { _ = p.Close() }()
	now = t1.Add(time.Minute)
	p.lock()
	require.Equal(t, now, p.at)
	require.Equal(t, now, ks.clockAt(), "for the KeyService code it calls")
	p.mu.Unlock()
	now = t1
	p.lock()
	require.Equal(t, t1.Add(time.Minute), ks.clockAt(), "never moved back by the KeyPusher")
	p.mu.Unlock()
}

// TestKeyPusherDropped: no observer call is dropped while none blocks.
func TestKeyPusherDropped(t *testing.T) {
	p, err := NewKeyPusher(NewKeyService(), KeyPusherConfig{Dial: func(context.Context, PushTarget) (PushSession, error) { return nil, errors.New("no") }})
	require.NoError(t, err)
	defer func() { _ = p.Close() }()
	require.Zero(t, p.Dropped())
}
