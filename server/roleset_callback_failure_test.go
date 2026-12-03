// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
)

// failingRoleStore is a RoleSetStore whose next call panics or ends its
// goroutine, as load and store say.
type failingRoleStore struct {
	memRoleStore
	load, store atomic.Int32 // a storeFailure for the next call
}

// storeFailure is how a callback of the application fails in a test.
type storeFailure = int32

const (
	storeReturns storeFailure = iota
	storePanics
	storeExits // runtime.Goexit
)

func failStore(m storeFailure) {
	switch m {
	case storePanics:
		panic("test: callback panics")
	case storeExits:
		runtime.Goexit()
	}
}

func (f *failingRoleStore) LoadRoleSet(ctx context.Context, namespaces []string) ([]Role, error) {
	failStore(f.load.Swap(storeReturns))
	return f.memRoleStore.LoadRoleSet(ctx, namespaces)
}

func (f *failingRoleStore) StoreRoleSet(ctx context.Context, roles []Role, namespaces []string) error {
	failStore(f.store.Swap(storeReturns))
	return f.memRoleStore.StoreRoleSet(ctx, roles, namespaces)
}

// runStoreChange runs f on a goroutine of its own and returns its error, or
// errStoreChangeExited when f ended the goroutine.
func runStoreChange(t *testing.T, f func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		returned := false
		defer func() {
			if !returned {
				done <- errStoreChangeExited
			}
		}()
		err := f()
		returned = true
		done <- err
	}()
	select {
	case err := <-done:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("blocked")
		return nil
	}
}

type storeChangeExited struct{}

func (storeChangeExited) Error() string { return "the goroutine ended" }

var errStoreChangeExited error = storeChangeExited{}

// TestRoleSet_StoreFails checks that a RoleSetStore that panics or ends its
// goroutine fails the change it was asked to store, leaves the RoleSet as it
// was and does not keep it locked: the next change completes.
func TestRoleSet_StoreFails(t *testing.T) {
	t.Parallel()
	rule := &ua.IdentityMappingRuleType{CriteriaType: ua.IdentityCriteriaTypeUserName, Criteria: "alice"}
	for _, mode := range []storeFailure{storePanics, storeExits} {
		for _, op := range []string{"AddIdentity", "AddRole", "RemoveRole", "restore"} {
			t.Run(op+map[storeFailure]string{storePanics: " panics", storeExits: " exits"}[mode], func(t *testing.T) {
				t.Parallel()
				st := &failingRoleStore{}
				s, err := New(EndPoint("localhost", 0), InsecureNoSecurity(), WithRoleManagement(RoleManagement{}), WithRoleSetStore(st))
				require.NoError(t, err)
				rs := s.RoleSet()
				added, err := rs.AddRole("Added", "")
				require.NoError(t, err)
				before := rs.Roles()

				var change func() error
				switch op {
				case "AddIdentity":
					st.store.Store(mode)
					change = func() error { return rs.AddIdentity(ua.RoleOperator.NodeID(), rule) }
				case "AddRole":
					st.store.Store(mode)
					change = func() error { _, err := rs.AddRole("Other", ""); return err }
				case "RemoveRole":
					st.store.Store(mode)
					change = func() error { return rs.RemoveRole(added) }
				case "restore":
					// A new server on the store restores at its first change.
					s2, err := New(EndPoint("localhost", 0), InsecureNoSecurity(), WithRoleManagement(RoleManagement{}), WithRoleSetStore(st))
					require.NoError(t, err)
					rs = s2.RoleSet()
					before = rs.Roles()
					st.load.Store(mode)
					change = func() error { return rs.AddIdentity(ua.RoleOperator.NodeID(), rule) }
				}
				err = runStoreChange(t, change)
				if mode == storePanics {
					require.ErrorIs(t, err, ua.StatusBadInternalError)
				} else {
					require.ErrorIs(t, err, errStoreChangeExited)
				}
				require.Equal(t, before, rs.Roles(), "the RoleSet changed")

				// The next change completes.
				require.NoError(t, runStoreChange(t, func() error { return rs.AddIdentity(ua.RoleOperator.NodeID(), rule) }))
				r, ok := rs.Role(ua.RoleOperator.NodeID())
				require.True(t, ok)
				require.Len(t, r.Identities, 1)
			})
		}
	}
}
