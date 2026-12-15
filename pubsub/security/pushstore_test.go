// SPDX-License-Identifier: MIT

package security

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/fakeclock"
	"github.com/otfabric/go-opcua/ua"
)

// storeRig is a KeyService with SecurityGroup "a" and a KeyPusher whose
// Store is held on request, with target "urn:t" connected to "a".
type storeRig struct {
	clk  *fakeclock.Clock
	ks   *KeyService
	p    *KeyPusher
	hs   *heldStore
	errs chan error
}

func newStoreRig(t *testing.T) *storeRig {
	t.Helper()
	r := &storeRig{clk: fakeclock.New(pushStart), hs: newHeldStore(), errs: make(chan error, 16)}
	var err error
	r.ks, err = OpenKeyService(context.Background(), &memStore{}, WithClock(r.clk.Now), WithStoreWait(time.Millisecond))
	require.NoError(t, err)
	require.NoError(t, r.ks.AddSecurityGroup(storeGroup("a", 0)))
	net := &fakePushNet{clk: r.clk}
	r.p, err = NewKeyPusher(r.ks, KeyPusherConfig{Dial: net.dial, Store: r.hs, OnError: func(_, _ string, err error) {
		if !errors.Is(err, ErrStoreBusy) {
			return // of a push
		}
		select {
		case r.errs <- err:
		default:
		}
	}})
	require.NoError(t, err)
	require.NoError(t, r.p.AddPushTarget(pushTestTarget("urn:t")))
	_, err = r.p.ConnectSecurityGroup("urn:t", "a")
	require.NoError(t, err)
	return r
}

func (r *storeRig) behind() bool {
	r.p.mu.Lock()
	defer r.p.mu.Unlock()
	return r.p.behind
}

func (r *storeRig) storedGroups(uri string) []string {
	_, targets, _ := r.hs.stored()
	for _, s := range targets {
		if s.ApplicationURI == uri {
			return s.SecurityGroups
		}
	}
	return nil
}

// TestKeyPusher_WriteWithoutLock: while a change of the push targets writes
// the store, the KeyPusher shows its targets and pushes, the KeyService
// changes its SecurityGroups, and every other change of the push targets
// waits at most WithStoreWait (ErrStoreBusy). The change is made when the
// write returns.
func TestKeyPusher_WriteWithoutLock(t *testing.T) {
	r := newStoreRig(t)
	defer func() { require.NoError(t, r.p.Close()) }()
	r.hs.holdTargets(nil)
	done := make(chan error, 1)
	go func() { done <- r.p.AddPushTarget(pushTestTarget("urn:u")) }()
	<-r.hs.entered

	require.Len(t, r.p.PushTargets(), 1, "urn:u is not made before the write returns")
	require.NoError(t, r.p.TriggerKeyUpdate("urn:t"))
	require.NoError(t, r.ks.AddSecurityGroup(storeGroup("b", 0)))
	for name, change := range map[string]func() error{
		"add":        func() error { return r.p.AddPushTarget(pushTestTarget("urn:v")) },
		"remove":     func() error { return r.p.RemovePushTarget("urn:t") },
		"folder":     func() error { return r.p.AddFolder("f") },
		"unfolder":   func() error { return r.p.RemoveFolder("f") },
		"connect":    func() error { _, err := r.p.ConnectSecurityGroup("urn:t", "b"); return err },
		"disconnect": func() error { return r.p.DisconnectSecurityGroup("urn:t", "a") },
		"update": func() error {
			_, err := r.ks.UpdateConfiguration(r.p, ConfigurationUpdate{AddTargets: []StoredTarget{updateTarget("urn:w", "a")}})
			return err
		},
		"settle": func() error { return r.ks.SettleUpdate(r.p) },
	} {
		err := change()
		require.ErrorIs(t, err, ErrStoreBusy, name)
		require.Equal(t, ua.StatusBadServerTooBusy, StatusCode(err), name)
	}
	close(r.hs.proceed)
	require.NoError(t, <-done)
	require.Len(t, r.p.PushTargets(), 2)
}

// TestUpdateConfiguration_GroupsBusy: an update that gets the gate of its
// KeyPusher but not that of the KeyService gives the first back; SettleUpdate
// refuses a KeyPusher of another KeyService.
func TestUpdateConfiguration_GroupsBusy(t *testing.T) {
	r := newStoreRig(t)
	defer func() { require.NoError(t, r.p.Close()) }()
	require.NoError(t, r.ks.acquire())
	_, err := r.ks.UpdateConfiguration(r.p, ConfigurationUpdate{AddTargets: []StoredTarget{updateTarget("urn:w", "a")}})
	require.ErrorIs(t, err, ErrStoreBusy)
	require.NoError(t, r.p.AddPushTarget(pushTestTarget("urn:u")), "the gate of the KeyPusher is free")
	r.ks.release()

	other := NewKeyService()
	require.ErrorIs(t, other.SettleUpdate(r.p), ua.StatusBadInvalidArgument)
}

// TestKeyPusher_RemovedWhileWriting: a SecurityGroup removed while a change
// of the push targets writes the store is disconnected after WithStoreWait,
// not after the write; the store, which the write gave the connection, is
// behind until the next write.
func TestKeyPusher_RemovedWhileWriting(t *testing.T) {
	r := newStoreRig(t)
	defer func() { require.NoError(t, r.p.Close()) }()
	r.hs.holdTargets(nil)
	done := make(chan error, 1)
	go func() { done <- r.p.AddPushTarget(pushTestTarget("urn:u")) }()
	<-r.hs.entered

	require.NoError(t, r.ks.RemoveSecurityGroup("a"))
	require.ErrorIs(t, <-r.errs, ErrStoreBusy)
	s, ok := r.p.PushTarget("urn:t")
	require.True(t, ok)
	require.Empty(t, s.SecurityGroups)
	close(r.hs.proceed)
	require.NoError(t, <-done)
	require.True(t, r.behind(), "the write that held the connection does not settle the store")
	require.Equal(t, []string{"a"}, r.storedGroups("urn:t"))
	require.NoError(t, r.ks.SettleUpdate(r.p))
	require.False(t, r.behind())
	require.Empty(t, r.storedGroups("urn:t"))
}

// TestKeyPusher_ConnectWhileRemoved: a SecurityGroup removed while its
// connection is written is not connected (Bad_NotFound); the store, which
// the write gave the connection, is behind.
func TestKeyPusher_ConnectWhileRemoved(t *testing.T) {
	r := newStoreRig(t)
	defer func() { require.NoError(t, r.p.Close()) }()
	require.NoError(t, r.ks.AddSecurityGroup(storeGroup("b", 0)))
	removed := make(chan error, 1)
	r.hs.holdTargets(func() { removed <- r.ks.RemoveSecurityGroup("b") })
	done := make(chan error, 1)
	go func() { _, err := r.p.ConnectSecurityGroup("urn:t", "b"); done <- err }()
	<-r.hs.entered
	require.NoError(t, <-removed)
	close(r.hs.proceed)
	require.ErrorIs(t, <-done, ua.StatusBadNotFound)
	s, _ := r.p.PushTarget("urn:t")
	require.Equal(t, []string{"a"}, s.SecurityGroups)
	require.True(t, r.behind())
	require.NoError(t, r.ks.SettleUpdate(r.p))
	require.Equal(t, []string{"a"}, r.storedGroups("urn:t"))
}

// TestKeyPusher_ClosedWhileWriting: a KeyPusher closed while a change writes
// the store starts no push afterwards (the leak check of the package).
func TestKeyPusher_ClosedWhileWriting(t *testing.T) {
	t.Run("add", func(t *testing.T) {
		r := newStoreRig(t)
		r.hs.holdTargets(func() { require.NoError(t, r.p.Close()) })
		go func() { <-r.hs.entered; close(r.hs.proceed) }()
		require.ErrorIs(t, r.p.AddPushTarget(pushTestTarget("urn:u")), ErrPusherClosed)
	})
	t.Run("update", func(t *testing.T) {
		r := newStoreRig(t)
		r.hs.holdTargets(func() { require.NoError(t, r.p.Close()) })
		go func() { <-r.hs.entered; close(r.hs.proceed) }()
		_, err := r.ks.UpdateConfiguration(r.p, ConfigurationUpdate{AddTargets: []StoredTarget{updateTarget("urn:u", "a")}})
		require.NoError(t, err)
	})
	t.Run("connect", func(t *testing.T) {
		r := newStoreRig(t)
		require.NoError(t, r.ks.AddSecurityGroup(storeGroup("b", 0)))
		r.hs.holdTargets(func() { require.NoError(t, r.p.Close()) })
		go func() { <-r.hs.entered; close(r.hs.proceed) }()
		_, err := r.p.ConnectSecurityGroup("urn:t", "b")
		require.ErrorIs(t, err, ErrPusherClosed)
	})
	t.Run("settled", func(t *testing.T) {
		// Closed while the SecurityGroups are written again for the
		// connection.
		clk := fakeclock.New(pushStart)
		st := newHeldStore()
		ks, err := OpenKeyService(context.Background(), st, WithClock(clk.Now))
		require.NoError(t, err)
		require.NoError(t, ks.AddSecurityGroup(storeGroup("a", 0)))
		p, err := NewKeyPusher(ks, KeyPusherConfig{Dial: (&fakePushNet{clk: clk}).dial, Store: &memStore{}})
		require.NoError(t, err)
		require.NoError(t, p.AddPushTarget(pushTestTarget("urn:t")))
		st.set(errStore)
		require.Error(t, ks.AddSecurityGroup(storeGroup("b", 0)))
		st.set(nil)
		st.holdNext(func() { require.NoError(t, p.Close()) })
		go func() { <-st.entered; close(st.proceed) }()
		_, err = p.ConnectSecurityGroup("urn:t", "a")
		require.ErrorIs(t, err, ErrPusherClosed)
	})
}

// TestUpdateConfiguration_RemovedBeforeTold: an update whose plan copies a
// push target with a SecurityGroup that was removed, but not yet told to the
// KeyPusher, does not connect it again.
func TestUpdateConfiguration_RemovedBeforeTold(t *testing.T) {
	r := newStoreRig(t)
	defer func() { require.NoError(t, r.p.Close()) }()
	for _, id := range []string{"g", "x"} {
		require.NoError(t, r.ks.AddSecurityGroup(storeGroup(id, 0)))
		_, err := r.p.ConnectSecurityGroup("urn:t", id)
		require.NoError(t, err)
	}
	r.ks.mu.Lock()
	delete(r.ks.groups, "g") // removed; groupRemoved not yet run
	r.ks.mu.Unlock()
	_, err := r.ks.UpdateConfiguration(r.p, ConfigurationUpdate{RemoveGroups: []string{"x"}})
	require.NoError(t, err)
	s, _ := r.p.PushTarget("urn:t")
	require.Equal(t, []string{"a"}, s.SecurityGroups)
	require.Equal(t, []string{"a"}, r.storedGroups("urn:t"))
}

// TestUpdateConfiguration_WritesWithoutLocks: an update with push targets
// writes both stores without the locks of the KeyService and the KeyPusher:
// both show their state and serve keys meanwhile.
func TestUpdateConfiguration_WritesWithoutLocks(t *testing.T) {
	ctx := context.Background()
	clk := fakeclock.New(pushStart)
	st := newHeldStore()
	ks, err := OpenKeyService(ctx, st, WithClock(clk.Now))
	require.NoError(t, err)
	require.NoError(t, ks.AddSecurityGroup(storeGroup("a", 0)))
	p, err := NewKeyPusher(ks, KeyPusherConfig{Dial: (&fakePushNet{clk: clk}).dial, Store: st})
	require.NoError(t, err)
	defer func() { require.NoError(t, p.Close()) }()

	st.holdNext(nil)
	done := make(chan error, 1)
	go func() {
		_, err := ks.UpdateConfiguration(p, ConfigurationUpdate{
			AddGroups: []SecurityGroupConfig{storeGroup("b", 0)}, AddTargets: []StoredTarget{updateTarget("urn:u", "a", "b")}})
		done <- err
	}()
	for range 2 { // the SecurityGroups, then the push targets
		<-st.entered
		require.Empty(t, p.PushTargets())
		_, err := ks.CurrentTokenID("a")
		require.NoError(t, err)
		st.holdTargets(nil)
		st.proceed <- struct{}{}
	}
	require.NoError(t, <-done)
	require.Len(t, p.PushTargets(), 1)
}
