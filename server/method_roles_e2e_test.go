// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// callHook is an AccessController that allows every call once f returned.
type callHook struct {
	server.DefaultAccessController
	f atomic.Pointer[func(sess *server.Session, method *ua.NodeID)]
}

func (h *callHook) set(f func(sess *server.Session, method *ua.NodeID)) { h.f.Store(&f) }

func (h *callHook) CheckCall(_ context.Context, sess *server.Session, method *ua.NodeID) ua.StatusCode {
	if f := h.f.Load(); f != nil {
		(*f)(sess, method)
	}
	return ua.StatusOK
}

// guardCount counts the calls that are allowed and over.
type guardCount struct{ active, calls atomic.Int32 }

func (*guardCount) CheckWrite(context.Context, *server.Session, *ua.NodeID) ua.StatusCode {
	return ua.StatusOK
}

func (g *guardCount) CheckCall(context.Context, *server.Session, *ua.NodeID, *ua.NodeID) ua.StatusCode {
	g.calls.Add(1)
	g.active.Add(1)
	return ua.StatusOK
}
func (*guardCount) WriteDone(context.Context, *server.Session, *ua.NodeID) {}
func (g *guardCount) CallDone(context.Context, *server.Session, *ua.NodeID, *ua.NodeID) {
	g.active.Add(-1)
}

// newRoleCalls is an enforcement with a managed RoleSet in which "bob" has the
// SecurityAdmin and ConfigureAdmin roles by a rule.
func newRoleCalls(t *testing.T, setup func(*enforcement), opts ...server.Option) (*enforcement, *callHook, *guardCount) {
	t.Helper()
	hook, guard := &callHook{}, &guardCount{}
	f := newEnforcement(t, func(f *enforcement) {
		f.srv.AddGuard(guard)
		for _, r := range []ua.WellKnownRole{ua.RoleSecurityAdmin, ua.RoleConfigureAdmin} {
			require.NoError(t, f.srv.RoleSet().AddIdentity(r.NodeID(), bobRule()))
		}
		if setup != nil {
			setup(f)
		}
	}, append([]server.Option{server.WithAccessController(hook), server.WithRoleManagement(server.RoleManagement{})}, opts...)...)
	cleanup.Register(t, func() { require.Zero(t, guard.active.Load()) })
	return f, hook, guard
}

func bobRule() *ua.IdentityMappingRuleType {
	return &ua.IdentityMappingRuleType{CriteriaType: ua.IdentityCriteriaTypeUserName, Criteria: "bob"}
}

// A call is made with the Roles that the session has when it is made: one whose
// Role went while the AccessController was asked is refused, by the RoleSet too.
func TestCallRoles_TakenAway(t *testing.T) {
	admin := ua.RoleSecurityAdmin.NodeID()
	var stateChanged atomic.Bool
	f, hook, _ := newRoleCalls(t, nil, server.WithServerStateChange(func(context.Context, server.ServerStateChange) ua.StatusCode {
		stateChanged.Store(true)
		return ua.StatusOK
	}))
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	rs := f.srv.RoleSet()
	take := func() {
		for _, r := range []ua.WellKnownRole{ua.RoleSecurityAdmin, ua.RoleConfigureAdmin} {
			_ = rs.RemoveIdentity(r.NodeID(), bobRule())
		}
	}
	give := func() {
		for _, r := range []ua.WellKnownRole{ua.RoleSecurityAdmin, ua.RoleConfigureAdmin} {
			require.NoError(t, rs.AddIdentity(r.NodeID(), bobRule()))
		}
	}
	c := f.secured(t, signAndEncrypt, "bob")
	entered, release := make(chan struct{}), make(chan struct{})
	hold := func() {
		var once atomic.Bool
		hook.set(func(*server.Session, *ua.NodeID) {
			if !once.Swap(true) {
				entered <- struct{}{}
				<-release
			}
		})
	}
	call := func(object, method uint32, args ...any) ua.StatusCode {
		t.Helper()
		hold()
		st := make(chan ua.StatusCode, 1)
		go func() {
			res, err := c.CallMethod(ctx, ua.NewNumericNodeID(0, object), ua.NewNumericNodeID(0, method), args...)
			if err != nil {
				st <- ua.StatusBadUnexpectedError
				return
			}
			st <- res.StatusCode
		}()
		<-entered
		take()
		release <- struct{}{}
		return <-st
	}

	add := ua.NewExtensionObject(bobRule())
	require.Equal(t, ua.StatusBadUserAccessDenied, call(id.WellKnownRoleSecurityAdmin, id.WellKnownRoleSecurityAdminAddIdentity, add))
	role, _ := rs.Role(admin)
	require.Empty(t, role.Identities)
	give()
	require.Equal(t, ua.StatusBadUserAccessDenied, call(id.Server, id.ServerRequestServerStateChange,
		int32(ua.ServerStateSuspended), time.Time{}, uint32(0), ua.NewLocalizedText(""), false))
	require.False(t, stateChanged.Load())
	give()
	hook.set(func(*server.Session, *ua.NodeID) {})
	res, err := c.CallMethod(ctx, ua.NewNumericNodeID(0, id.ServerServerCapabilitiesRoleSet), ua.NewNumericNodeID(0, id.ServerServerCapabilitiesRoleSetAddRole), "R", "")
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, res.StatusCode)
}

// The handler of a Method gets the Roles that the session has when it is called.
func TestCallRoles_Handler(t *testing.T) {
	var roles atomic.Pointer[[]*ua.NodeID]
	var run, refused *server.Node
	called := make(chan ua.StatusCode, 1)
	var ran atomic.Int32
	f, hook, guard := newRoleCalls(t, func(f *enforcement) {
		run, refused = f.node("run", ua.NodeClassMethod), f.node("refused", ua.NodeClassMethod)
		for _, n := range []*server.Node{run, refused} {
			f.srv.RegisterMethod(f.ns.Objects().ID(), n.ID(), func(ctx context.Context, _, _ *ua.NodeID, _ []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
				caller, _ := server.MethodCallerFromContext(ctx)
				roles.Store(&caller.Roles)
				ran.Add(1)
				return nil, ua.StatusOK
			})
			f.srv.ObserveRefusedCalls(f.ns.Objects().ID(), n.ID(), func(_ context.Context, _, _ *ua.NodeID, _ []*ua.Variant, st ua.StatusCode) {
				called <- st
			})
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	rs, object := f.srv.RoleSet(), f.ns.Objects().ID()
	c := f.secured(t, signAndEncrypt, "bob")

	// Roles that change while the call is decided: it is refused, not
	// decided again, and made by the next call with the Roles of then.
	var once atomic.Bool
	hook.set(func(*server.Session, *ua.NodeID) {
		if !once.Swap(true) {
			_ = rs.RemoveIdentity(ua.RoleSecurityAdmin.NodeID(), bobRule())
		}
	})
	res, err := c.CallMethod(ctx, object, run.ID())
	require.NoError(t, err)
	require.Equal(t, ua.StatusBadUserAccessDenied, res.StatusCode)
	require.Equal(t, ua.StatusBadUserAccessDenied, <-called)
	require.Equal(t, int32(0), ran.Load())
	res, err = c.CallMethod(ctx, object, run.ID())
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, res.StatusCode)
	require.False(t, slices.ContainsFunc(*roles.Load(), ua.RoleSecurityAdmin.NodeID().Equal))
	require.True(t, slices.ContainsFunc(*roles.Load(), ua.RoleConfigureAdmin.NodeID().Equal))
	require.Equal(t, int32(2), guard.calls.Load())

	// Roles that never settle.
	var n atomic.Int32
	hook.set(func(*server.Session, *ua.NodeID) {
		if n.Add(1)%2 == 1 {
			_ = rs.AddIdentity(ua.RoleSecurityAdmin.NodeID(), bobRule())
		} else {
			_ = rs.RemoveIdentity(ua.RoleSecurityAdmin.NodeID(), bobRule())
		}
	})
	res, err = c.CallMethod(ctx, object, refused.ID())
	require.NoError(t, err)
	require.Equal(t, ua.StatusBadUserAccessDenied, res.StatusCode)
	require.Equal(t, ua.StatusBadUserAccessDenied, <-called)

	// A session that was closed meanwhile.
	hook.set(func(sess *server.Session, _ *ua.NodeID) { _ = f.srv.CloseSession(sess.ID()) })
	_, _ = c.CallMethod(ctx, object, refused.ID())
	require.Equal(t, ua.StatusBadSessionClosed, <-called)
	require.Equal(t, int32(1), ran.Load())
}
