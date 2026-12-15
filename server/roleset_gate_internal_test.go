// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
)

// heldRoleStore holds its next write until proceed is closed, running
// during first.
type heldRoleStore struct {
	memRoleStore
	hold    chan func()
	entered chan struct{}
	proceed chan struct{}
}

func (h *heldRoleStore) StoreRoleSet(ctx context.Context, roles []Role, namespaces []string) error {
	select {
	case during := <-h.hold:
		if during != nil {
			during()
		}
		h.entered <- struct{}{}
		<-h.proceed
	default:
	}
	return h.memRoleStore.StoreRoleSet(ctx, roles, namespaces)
}

// TestRoleSetStoreWithoutLock: while a change writes the store of
// WithRoleSetStore, the RoleSet shows its roles, every other change waits at
// most WithStoreWait and fails with ErrStoreBusy (Bad_ServerTooBusy), a
// change the store makes itself too: no deadlock. The change is made when
// the write returns.
func TestRoleSetStoreWithoutLock(t *testing.T) {
	t.Parallel()
	st := &heldRoleStore{hold: make(chan func(), 1), entered: make(chan struct{}, 1), proceed: make(chan struct{})}
	s := newRoleSetTestServer(t, RoleManagement{}, WithRoleSetStore(st), WithStoreWait(time.Millisecond))
	rs := s.RoleSet()
	obs := ua.RoleObserver.NodeID()
	require.NoError(t, rs.AddApplication(obs, "urn:a")) // restored
	roles := rs.Roles()

	var reentered error
	st.hold <- func() { reentered = rs.AddApplication(obs, "urn:c") }
	done := make(chan error, 1)
	go func() { done <- rs.AddApplication(obs, "urn:b") }()
	<-st.entered
	require.ErrorIs(t, reentered, ErrStoreBusy)
	require.Equal(t, roles, rs.Roles(), "urn:b is not made before the write returns")
	for name, change := range map[string]func() error{
		"update": func() error { return rs.RemoveApplication(obs, "urn:a") },
		"add":    func() error { _, err := rs.AddRole("r", ""); return err },
		"remove": func() error { return rs.RemoveRole(obs) },
	} {
		err := change()
		require.ErrorIs(t, err, ErrStoreBusy, name)
		require.ErrorIs(t, err, ua.StatusBadServerTooBusy, name)
	}
	close(st.proceed)
	require.NoError(t, <-done)
	r, _ := rs.Role(obs)
	require.Equal(t, []string{"urn:a", "urn:b"}, r.Applications)
}

// TestRoleSetRestoreBusy: a restore that does not get the gate in time fails
// with ErrStoreBusy and is made by the next call.
func TestRoleSetRestoreBusy(t *testing.T) {
	t.Parallel()
	st := &memRoleStore{}
	s := newRoleSetTestServer(t, RoleManagement{}, WithRoleSetStore(st), WithStoreWait(time.Millisecond))
	rs := s.RoleSet()
	rs.gate <- struct{}{}
	require.ErrorIs(t, rs.restore(), ErrStoreBusy)
	rs.release()
	require.NoError(t, rs.restore())

	// One that gets it within the wait goes on.
	s = newRoleSetTestServer(t, RoleManagement{}, WithRoleSetStore(st), WithStoreWait(time.Minute))
	rs = s.RoleSet()
	rs.gate <- struct{}{}
	done := make(chan error, 1)
	go func() { done <- rs.restore() }()
	// Released once the restore waits for it: its timer runs.
	require.Never(t, func() bool { return len(done) > 0 }, 50*time.Millisecond, time.Millisecond)
	rs.release()
	require.NoError(t, <-done)
}

// TestRoleStatus: a busy change is Bad_ServerTooBusy for the Methods and
// Writes, a write the store refused Bad_InternalError.
func TestRoleStatus(t *testing.T) {
	require.Equal(t, ua.StatusOK, roleStatus(nil))
	require.Equal(t, ua.StatusBadServerTooBusy, roleStatus(ErrStoreBusy))
	require.Equal(t, ua.StatusBadInternalError, roleStatus(fmt.Errorf("%w: store: %w", ua.StatusBadInternalError, ua.StatusBadNotFound)))
	require.Equal(t, ua.StatusBadInternalError, roleStatus(errors.New("other")))
	require.Equal(t, ua.StatusBadNodeIDUnknown, roleStatus(ua.StatusBadNodeIDUnknown))
}

func TestWithStoreWait(t *testing.T) {
	c := &serverConfig{storeWait: DefaultStoreWait}
	require.NoError(t, WithStoreWait(0)(c))
	require.Equal(t, DefaultStoreWait, c.storeWait)
	require.NoError(t, WithStoreWait(time.Second)(c))
	require.Equal(t, time.Second, c.storeWait)
}
