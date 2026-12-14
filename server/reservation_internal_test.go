package server

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
)

// TestReservation: one holder at a time, a wait ends with its context, and the
// reservation is taken again once it ends.
func TestReservation(t *testing.T) {
	t.Parallel()
	var tx reservation
	tx.hold()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.ErrorIs(t, tx.begin(ctx), context.Canceled)
	got := make(chan struct{})
	go func() {
		tx.hold()
		close(got)
	}()
	select {
	case <-got:
		t.Fatal("the reservation was taken twice")
	case <-time.After(20 * time.Millisecond):
	}
	tx.end()
	<-got
	tx.end()
	require.NoError(t, tx.begin(ctx), "a free reservation is taken also with an ended context")
	tx.end()
	require.True(t, tx.tryBegin())
	require.False(t, tx.tryBegin(), "a held reservation is not taken")
	tx.end()
	require.PanicsWithValue(t, "server: end of a reservation that is not held", tx.end)

	// The waiters take it in the order they came.
	tx.hold()
	var order []int
	var wg sync.WaitGroup
	for i := range 3 {
		wg.Go(func() {
			tx.hold()
			order = append(order, i)
			tx.end()
		})
		require.Eventually(t, func() bool {
			tx.mu.Lock()
			defer tx.mu.Unlock()
			return len(tx.waiters) == i+1
		}, 10*time.Second, time.Millisecond)
	}
	tx.end()
	wg.Wait()
	require.Equal(t, []int{0, 1, 2}, order)

	// A waiter that gives up is no longer handed the reservation; one that
	// is handed it while it gives up hands it on.
	tx.hold()
	tx.givingUp = func() {}
	require.ErrorIs(t, tx.begin(ctx), context.Canceled)
	require.Empty(t, tx.waiters)
	tx.givingUp = tx.end
	require.ErrorIs(t, tx.begin(ctx), context.Canceled)
	require.False(t, tx.held, "handed on to nobody")
	require.Empty(t, tx.waiters)
}

// heldHook is a PubSubConfigurationHook whose HeldPubSubIDs runs held.
type heldHook struct {
	held   func()
	refuse bool
}

func (heldHook) PubSubConfigurationChanged(*PubSubChange) error { return nil }
func (h heldHook) HeldPubSubIDs() ([]uint16, []uint16, bool) {
	h.held()
	return []uint16{1}, nil, h.refuse
}

// TestPubSubTxnWaits: the Methods that change the configuration, ReserveIds,
// CloseAndUpdate and PersistPubSubConfiguration end their wait for the PubSub
// transaction with the context of the call; ReserveIds asks the hook for the
// ids it holds without the lock of the file.
func TestPubSubTxnWaits(t *testing.T) {
	t.Parallel()
	s := versionedServer(t, versionedConfig("opc.udp://127.0.0.1:4855", 10, 1), &fakeStore{})
	require.NoError(t, s.BuildPubSubModel())
	f := s.ps.model.file
	ctx := context.WithValue(context.Background(), methodCallerKey{}, &MethodCaller{SessionID: s.sb.NewSession().ID})

	var free bool
	s.SetPubSubConfigurationHook(heldHook{held: func() {
		if free = f.mu.TryLock(); free {
			f.mu.Unlock()
		}
	}})
	res, sc := f.reserve(ctx, "", 1, 0)
	require.Equal(t, ua.StatusOK, sc)
	require.True(t, free, "the hook is asked without the lock of the file")
	require.NotEqual(t, []uint16{1}, res.WriterGroupIDs, "the ids the hook holds are not reserved")
	asked := false
	s.SetPubSubConfigurationHook(heldHook{held: func() { asked = true }, refuse: true})
	_, sc = f.reserve(ctx, "", 1, 0)
	require.Equal(t, ua.StatusBadResourceUnavailable, sc)
	require.True(t, asked)
	asked = false
	_, sc = f.reserve(ctx, "", maxReservedIDs, 0)
	require.Equal(t, ua.StatusBadResourceUnavailable, sc)
	require.False(t, asked, "a reservation over the limit does not ask the hook")

	ended, cancel := context.WithCancel(ctx)
	cancel()
	s.ps.txn.hold()
	defer s.ps.txn.end()
	_, sc = f.reserve(ended, "", 1, 0)
	require.Equal(t, ua.StatusBadTimeout, sc)
	_, sc = f.closeAndUpdate(ended, nil, nil)
	require.Equal(t, ua.StatusBadTimeout, sc)
	ran := false
	_, sc = s.ps.model.change("Test", func(context.Context, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		ran = true
		return nil, ua.StatusOK
	})(ended, nil, nil, nil)
	require.Equal(t, ua.StatusBadTimeout, sc)
	require.False(t, ran)
	require.ErrorIs(t, s.PersistPubSubConfiguration(ended), context.Canceled)
}
