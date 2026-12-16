// SPDX-License-Identifier: MIT

package security

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/fakeclock"
	"github.com/otfabric/go-opcua/ua"
)

// heldStore is a memStore whose next write of SecurityGroups waits for
// proceed after it told entered, and runs during first, if set.
type heldStore struct {
	memStore
	mu      sync.Mutex
	hold    bool
	targets bool // hold the next write of the push targets
	duringT func()
	entered chan struct{}
	proceed chan struct{}
	during  func()
}

func newHeldStore() *heldStore {
	return &heldStore{entered: make(chan struct{}, 1), proceed: make(chan struct{})}
}

// holdNext makes the next write wait, running during first.
func (h *heldStore) holdNext(during func()) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.hold, h.during = true, during
}

// holdTargets makes the next write of the push targets wait, running during
// first.
func (h *heldStore) holdTargets(during func()) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.targets, h.duringT = true, during
}

func (h *heldStore) StorePushTargets(ctx context.Context, targets []StoredTarget, folders [][]string) error {
	h.mu.Lock()
	hold, during := h.targets, h.duringT
	h.targets, h.duringT = false, nil
	h.mu.Unlock()
	if hold {
		if during != nil {
			during()
		}
		h.entered <- struct{}{}
		<-h.proceed
	}
	return h.memStore.StorePushTargets(ctx, targets, folders)
}

func (h *heldStore) StoreSecurityGroups(ctx context.Context, groups []StoredGroup) error {
	h.mu.Lock()
	hold, during := h.hold, h.during
	h.hold, h.during = false, nil
	h.mu.Unlock()
	if hold {
		if during != nil {
			during()
		}
		h.entered <- struct{}{}
		<-h.proceed
	}
	return h.memStore.StoreSecurityGroups(ctx, groups)
}

// TestKeyService_WriteWithoutLock: while a change writes the store, the
// KeyService serves keys and its SecurityGroups, other changes wait at most
// WithStoreWait (ErrStoreBusy), and a change the store makes fails at once
// as well: no deadlock. The change is made when the write returns.
func TestKeyService_WriteWithoutLock(t *testing.T) {
	ctx := context.Background()
	clk := fakeclock.New(pushStart)
	st := newHeldStore()
	ks, err := OpenKeyService(ctx, st, WithClock(clk.Now), WithStoreWait(time.Millisecond))
	require.NoError(t, err)
	require.NoError(t, ks.AddSecurityGroup(storeGroup("a", 1)))
	undo, err := ks.UpdateConfiguration(nil, ConfigurationUpdate{AddGroups: []SecurityGroupConfig{storeGroup("u", 0)}})
	require.NoError(t, err)

	var reentered error
	st.holdNext(func() { reentered = ks.RemoveSecurityGroup("a") })
	done := make(chan error, 1)
	go func() { done <- ks.AddSecurityGroup(storeGroup("b", 0)) }()
	<-st.entered
	require.ErrorIs(t, reentered, ErrStoreBusy)

	cur, err := ks.CurrentTokenID("a")
	require.NoError(t, err)
	require.Equal(t, uint32(1), cur)
	require.Len(t, ks.SecurityGroups(), 2, "b is not made before the write returns")
	for name, change := range map[string]func() error{
		"add":    func() error { return ks.AddSecurityGroup(storeGroup("c", 0)) },
		"remove": func() error { return ks.RemoveSecurityGroup("a") },
		"rotate": func() error { return ks.ForceKeyRotation("a") },
		"update": func() error {
			_, err := ks.UpdateConfiguration(nil, ConfigurationUpdate{RemoveGroups: []string{"a"}})
			return err
		},
		"settle": func() error { return ks.SettleUpdate(nil) },
		"undo":   undo,
	} {
		err := change()
		require.ErrorIs(t, err, ErrStoreBusy, name)
		require.Equal(t, ua.StatusBadServerTooBusy, StatusCode(err), name)
	}
	close(st.proceed)
	require.NoError(t, <-done)
	require.Len(t, ks.SecurityGroups(), 3)
}

// TestKeyService_FrozenDuringWrite: a SecurityGroup whose change is being
// written does not rotate: its current key is served within its
// KeyLifetime, and none after it until the write returns.
func TestKeyService_FrozenDuringWrite(t *testing.T) {
	ctx := context.Background()
	clk := fakeclock.New(pushStart)
	st := newHeldStore()
	ks, err := OpenKeyService(ctx, st, WithClock(clk.Now))
	require.NoError(t, err)
	require.NoError(t, ks.AddSecurityGroup(storeGroup("a", 1)))
	require.NoError(t, ks.AddSecurityGroup(storeGroup("b", 1)))

	st.holdNext(nil)
	done := make(chan error, 1)
	go func() { done <- ks.ForceKeyRotation("a") }()
	<-st.entered
	cur, err := ks.CurrentTokenID("a")
	require.NoError(t, err)
	require.Equal(t, uint32(1), cur, "within its KeyLifetime")
	clk.Advance(10 * time.Minute)
	_, err = ks.CurrentTokenID("a")
	require.ErrorIs(t, err, ErrStoreBusy, "past it")
	cur, err = ks.CurrentTokenID("b")
	require.NoError(t, err)
	require.Equal(t, uint32(2), cur, "another group rotates")
	close(st.proceed)
	require.NoError(t, <-done)
	// Rotated at the change (key 2), and a KeyLifetime after it (key 3).
	cur, err = ks.CurrentTokenID("a")
	require.NoError(t, err)
	require.Equal(t, uint32(3), cur)
}

// TestKeyService_ConnectWhileWriting: a push target is connected to a
// SecurityGroup without waiting for a write of the store another change
// makes: ErrStoreBusy when the store may not hold the SecurityGroups.
func TestKeyService_ConnectWhileWriting(t *testing.T) {
	ctx := context.Background()
	st := newHeldStore()
	ks, err := OpenKeyService(ctx, st, WithClock(fakeclock.New(pushStart).Now))
	require.NoError(t, err)
	require.NoError(t, ks.AddSecurityGroup(storeGroup("a", 0)))
	st.set(errStore)
	require.Error(t, ks.AddSecurityGroup(storeGroup("b", 0))) // behind
	st.set(nil)
	st.holdNext(nil)
	done := make(chan error, 1)
	go func() { done <- ks.SettleUpdate(nil) }()
	<-st.entered
	_, _, err = ks.settledInstanceOf("a")
	require.ErrorIs(t, err, ErrStoreBusy)
	close(st.proceed)
	require.NoError(t, <-done)
	instance, ok, err := ks.settledInstanceOf("a")
	require.NoError(t, err)
	require.True(t, ok)
	require.NotEmpty(t, instance)
}

// TestWithStoreWait: the default.
func TestWithStoreWait(t *testing.T) {
	require.Equal(t, DefaultStoreWait, NewKeyService(WithStoreWait(0)).storeWait)
	require.Equal(t, time.Second, NewKeyService(WithStoreWait(time.Second)).storeWait)
}

// TestKeyService_GateEdges: two AddSecurityGroup of one id, the second
// waiting for the write of the first; a key change on time
// that needs a reservation while another change writes; a write of the
// reservations whose keys cannot be made for a group.
func TestKeyService_GateEdges(t *testing.T) {
	ctx := context.Background()
	clk := fakeclock.New(pushStart)
	st := newHeldStore()
	rnd := &switchReader{}
	ks, err := OpenKeyService(ctx, st, WithClock(clk.Now), WithReservedTokenIDs(1), WithRandom(rnd))
	require.NoError(t, err)
	require.NoError(t, ks.AddSecurityGroup(storeGroup("a", 0))) // key 1, reserved 2

	st.holdNext(nil)
	first, second := make(chan error, 1), make(chan error, 1)
	go func() { first <- ks.AddSecurityGroup(storeGroup("x", 0)) }()
	<-st.entered
	go func() { second <- ks.AddSecurityGroup(storeGroup("x", 0)) }()
	require.Eventually(t, func() bool {
		ks.mu.Lock()
		defer ks.mu.Unlock()
		return ks.pending.groups == 1 // generated, waiting for the gate
	}, 5*time.Second, time.Millisecond)

	clk.Advance(20 * time.Minute) // key 3 is after the reservation
	_, err = ks.CurrentTokenID("a")
	require.ErrorIs(t, err, ErrStoreBusy)
	close(st.proceed)
	require.NoError(t, <-first)
	require.Equal(t, ua.StatusBadNodeIDExists, StatusCode(<-second))
	settle(t, ks)

	rnd.fail.Store(true)
	ks.rand.used.Store(true) // the next lock reads a seed from rnd
	require.True(t, ks.tryAcquire())
	ks.mu.Lock()
	before := ks.attempted["a"]
	ks.mu.Unlock()
	ks.writeReservations()
	ks.mu.Lock()
	defer ks.mu.Unlock()
	require.Equal(t, before, ks.attempted["a"], "no keys: as it was")
}

// TestKeyService_ChangeWritesReservation: a change whose group needs a
// reservation first writes it with every SecurityGroup frozen: another one
// past its KeyLifetime hands out no key meanwhile.
func TestKeyService_ChangeWritesReservation(t *testing.T) {
	ctx := context.Background()
	clk := fakeclock.New(pushStart)
	st := newHeldStore()
	ks, err := OpenKeyService(ctx, st, WithClock(clk.Now), WithReservedTokenIDs(1))
	require.NoError(t, err)
	require.NoError(t, ks.AddSecurityGroup(storeGroup("a", 0))) // key 1, reserved 2
	require.NoError(t, ks.AddSecurityGroup(storeGroup("b", 0)))
	clk.Advance(20 * time.Minute) // key 3 of each is after the reservation

	st.holdNext(nil)
	done := make(chan error, 1)
	go func() { done <- ks.ForceKeyRotation("a") }()
	<-st.entered
	_, err = ks.CurrentTokenID("b")
	require.ErrorIs(t, err, ErrStoreBusy)
	close(st.proceed)
	require.NoError(t, <-done)
	cur, err := ks.CurrentTokenID("a")
	require.NoError(t, err)
	require.Equal(t, uint32(4), cur, "after the keys up to 3")
}

// TestUpdateConfiguration_TargetsKeepLock: an update with push targets
// holds the gate of the KeyPusher while it writes the SecurityGroups, so that
// a change of the KeyPusher meanwhile waits for it and is made after it, not
// lost.
func TestUpdateConfiguration_TargetsKeepLock(t *testing.T) {
	ctx := context.Background()
	clk := fakeclock.New(pushStart)
	st := newHeldStore()
	ks, err := OpenKeyService(ctx, st, WithClock(clk.Now))
	require.NoError(t, err)
	net := &fakePushNet{clk: clk}
	p, err := NewKeyPusher(ks, KeyPusherConfig{Dial: net.dial, Store: &memStore{}})
	require.NoError(t, err)
	defer func() { require.NoError(t, p.Close()) }()

	st.holdNext(nil)
	done := make(chan error, 1)
	go func() {
		_, err := ks.UpdateConfiguration(p, ConfigurationUpdate{
			AddGroups: []SecurityGroupConfig{storeGroup("a", 0)}, AddTargets: []StoredTarget{updateTarget("urn:u", "a")}})
		done <- err
	}()
	<-st.entered
	added := make(chan error, 1)
	go func() { added <- p.AddPushTarget(pushTestTarget("urn:v")) }()
	require.Never(t, func() bool { return len(added) > 0 }, 50*time.Millisecond, time.Millisecond)
	close(st.proceed)
	require.NoError(t, <-done)
	require.NoError(t, <-added)
	require.Len(t, p.PushTargets(), 2)
}

// TestKeyService_ChangeReservationRefused: a change whose reservation write
// the store refuses fails with its error and changes nothing.
func TestKeyService_ChangeReservationRefused(t *testing.T) {
	ctx := context.Background()
	clk := fakeclock.New(pushStart)
	st := &memStore{}
	ks, err := OpenKeyService(ctx, st, WithClock(clk.Now), WithReservedTokenIDs(1))
	require.NoError(t, err)
	require.NoError(t, ks.AddSecurityGroup(storeGroup("a", 0))) // key 1, reserved 2
	clk.Advance(20 * time.Minute)                               // key 3 is after the reservation
	st.set(errStore)
	require.ErrorIs(t, ks.ForceKeyRotation("a"), errStore)
	st.set(nil)
	cur, err := ks.CurrentTokenID("a")
	require.ErrorIs(t, err, ErrStoreBusy, "still after the reservation")
	require.Zero(t, cur)
	settle(t, ks)
}
