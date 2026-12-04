// SPDX-License-Identifier: MIT

package fxserver_test

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/fxtest"
	"github.com/otfabric/go-opcua/internal/testutil/testport"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
	"github.com/otfabric/go-opcua/uafx/fxserver"
)

// TestInitLockNeedsConnectionAdmin: without a ControlAuthorizer, InitLock of
// a Lock of a ControlGroup that is not controlled needs the Role
// ConnectionAdmin, as EstablishControl, which takes the same Locks (Part 81
// §6.5.3), with Bad_UserAccessDenied for the others (OPC 10000-100 §7.2).
// RenewLock and ExitLock stay the owner's, BreakLock a ConnectionAdmin's,
// and the Locks of a controlled ControlGroup its controller's (§6.5.2).
func TestInitLockNeedsConnectionAdmin(t *testing.T) {
	t.Parallel()
	f := newControlFX(t, fxserver.ConnectionOptions{})
	a, b := f.client(t, appA), f.client(t, appB)
	p := f.plainClient(t, "urn:go-opcua:test:plain")
	ctlBlock, ctlRestrict, monBlock := uint32(controlID+blockLock), uint32(controlID+restrictLock), uint32(monitorID+blockLock)

	// No Lock for a client without ConnectionAdmin; the items stay open
	// to the others.
	for _, l := range []uint32{ctlBlock, ctlRestrict, monBlock} {
		_, sc := f.call(t, p, l, l+lockInit, "")
		assert.Equal(t, ua.StatusBadUserAccessDenied, sc, "Lock %d", l)
		locked, client, _ := f.lockProps(t, l)
		assert.False(t, locked, "Lock %d", l)
		assert.Empty(t, client, "Lock %d", l)
	}
	// RenewLock and ExitLock of a free Lock take nothing (E_NotLocked).
	for _, l := range []uint32{ctlBlock, ctlRestrict} {
		for _, m := range []uint32{lockRenew, lockExit} {
			assert.Equal(t, int32(-1), f.lockStatus(t, p, l, l+m), "Lock %d Method %d", l, m)
		}
		locked, _, _ := f.lockProps(t, l)
		assert.False(t, locked, "Lock %d", l)
	}
	assert.Equal(t, ua.StatusOK, f.writeValue(t, a, tableID, []float64{1}))
	assert.Equal(t, ua.StatusOK, f.writeValue(t, a, gainID, 1.0))
	assert.Equal(t, ua.StatusOK, f.writeValue(t, a, limitID, 1.0))
	assert.Equal(t, int32(0), f.lockStatus(t, a, controlID, controlID+establishCtl, ""), "a ConnectionAdmin controls")
	_, sc := f.call(t, a, controlID, controlID+releaseCtl)
	require.Equal(t, ua.StatusOK, sc)

	// A ConnectionAdmin locks a free Lock. RenewLock and ExitLock stay the
	// owner's; BreakLock a ConnectionAdmin's, after which the client
	// without ConnectionAdmin still cannot lock.
	assert.Equal(t, int32(0), f.lockStatus(t, a, ctlBlock, ctlBlock+lockInit, ""))
	for _, m := range []uint32{lockRenew, lockExit, lockBreak} {
		_, sc = f.call(t, p, ctlBlock, ctlBlock+m)
		assert.Equal(t, ua.StatusBadUserAccessDenied, sc, "Method %d", m)
	}
	_, sc = f.call(t, b, ctlBlock, ctlBlock+lockRenew)
	assert.Equal(t, ua.StatusBadUserAccessDenied, sc, "not B's")
	assert.Equal(t, int32(0), f.lockStatus(t, a, ctlBlock, ctlBlock+lockRenew))
	assert.Equal(t, int32(0), f.lockStatus(t, b, ctlBlock, ctlBlock+lockBreak))
	_, sc = f.call(t, p, ctlBlock, ctlBlock+lockInit, "")
	assert.Equal(t, ua.StatusBadUserAccessDenied, sc, "after BreakLock")
	assert.Equal(t, int32(-1), f.lockStatus(t, p, ctlBlock, ctlBlock+lockRenew), "RenewLock after BreakLock")
	locked, _, _ := f.lockProps(t, ctlBlock)
	assert.False(t, locked)
	assert.Equal(t, int32(0), f.lockStatus(t, b, ctlBlock, ctlBlock+lockInit, ""))
	assert.Equal(t, int32(0), f.lockStatus(t, b, ctlBlock, ctlBlock+lockExit))

	// The Locks of a controlled ControlGroup are its controller's, whatever
	// the Role of the others.
	require.Equal(t, int32(0), f.lockStatus(t, a, controlID, controlID+establishCtl, ""))
	assert.Equal(t, int32(0), f.lockStatus(t, a, ctlBlock, ctlBlock+lockExit))
	for _, c := range []*opcua.Client{p, b} {
		_, sc = f.call(t, c, ctlBlock, ctlBlock+lockInit, "")
		assert.Equal(t, ua.StatusBadUserAccessDenied, sc)
	}
	assert.Equal(t, int32(0), f.lockStatus(t, a, ctlBlock, ctlBlock+lockInit, ""), "the controller")
	_, sc = f.call(t, a, controlID, controlID+releaseCtl)
	require.Equal(t, ua.StatusOK, sc)
}

// TestInitLockControlAuthorizer: a ControlAuthorizer decides InitLock of a
// Lock of a ControlGroup that is not controlled (ControlInitLock), with the
// ControlGroup, the Lock and the caller: it can let a client without
// ConnectionAdmin lock, as before v1.54.0, or refuse. A panic refuses with
// Bad_InternalError. The controller of a controlled ControlGroup locks
// without it being asked.
func TestInitLockControlAuthorizer(t *testing.T) {
	t.Parallel()
	var auth struct {
		sync.Mutex
		reqs   []fxserver.ControlRequest
		answer func() ua.StatusCode
	}
	allow := func() ua.StatusCode { return ua.StatusOK }
	setAnswer := func(f func() ua.StatusCode) {
		auth.Lock()
		defer auth.Unlock()
		auth.answer, auth.reqs = f, nil
	}
	requests := func() []fxserver.ControlRequest {
		auth.Lock()
		defer auth.Unlock()
		out := auth.reqs
		auth.reqs = nil
		return out
	}
	setAnswer(allow)
	f := newControlFX(t, fxserver.ConnectionOptions{ControlAuthorizer: func(_ context.Context, r fxserver.ControlRequest) ua.StatusCode {
		auth.Lock()
		auth.reqs = append(auth.reqs, r)
		answer := auth.answer
		auth.Unlock()
		return answer()
	}})
	const plainURI = "urn:go-opcua:test:plain"
	p := f.plainClient(t, plainURI)
	l := uint32(controlID + blockLock)

	// Allowed: the client locks and owns the Lock.
	assert.Equal(t, int32(0), f.lockStatus(t, p, l, l+lockInit, ""))
	reqs := requests()
	require.Len(t, reqs, 1)
	assert.Equal(t, fxserver.ControlInitLock, reqs[0].Operation)
	assert.Equal(t, f.id(controlID).String(), reqs[0].Group.String())
	assert.Equal(t, f.id(l).String(), reqs[0].Lock.String())
	require.NotNil(t, reqs[0].Caller)
	assert.Equal(t, plainURI, reqs[0].Caller.ClientApplicationURI)
	locked, client, _ := f.lockProps(t, l)
	assert.True(t, locked)
	assert.Equal(t, plainURI, client)
	assert.Equal(t, ua.StatusBadLocked, f.writeValue(t, f.c, tableID, []float64{2}))
	assert.Equal(t, int32(0), f.lockStatus(t, p, l, l+lockRenew))
	assert.Equal(t, int32(0), f.lockStatus(t, p, l, l+lockExit))
	assert.Empty(t, requests(), "RenewLock and ExitLock are the owner's")

	// Refused: its code is the result, and the Lock stays free.
	setAnswer(func() ua.StatusCode { return ua.StatusBadUserAccessDenied })
	_, sc := f.call(t, p, l, l+lockInit, "")
	assert.Equal(t, ua.StatusBadUserAccessDenied, sc)
	assert.Len(t, requests(), 1)
	locked, _, _ = f.lockProps(t, l)
	assert.False(t, locked)

	// A panic refuses with Bad_InternalError.
	setAnswer(func() ua.StatusCode { panic("test: ControlAuthorizer panics") })
	_, sc = f.call(t, p, l, l+lockInit, "")
	assert.Equal(t, ua.StatusBadInternalError, sc)
	locked, _, _ = f.lockProps(t, l)
	assert.False(t, locked)

	// A controller the ControlAuthorizer let take control locks its
	// ControlGroup's Locks again without being asked, even when it would
	// now refuse.
	setAnswer(allow)
	require.Equal(t, int32(0), f.lockStatus(t, p, monitorID, monitorID+establishCtl, ""))
	setAnswer(func() ua.StatusCode { return ua.StatusBadUserAccessDenied })
	m := uint32(monitorID + blockLock)
	assert.Equal(t, int32(0), f.lockStatus(t, p, m, m+lockExit))
	assert.Equal(t, int32(0), f.lockStatus(t, p, m, m+lockInit, ""))
	assert.Empty(t, requests(), "ControlInitLock is not asked for the controller")
	_, sc = f.call(t, f.c, m, m+lockInit, "")
	assert.Equal(t, ua.StatusBadUserAccessDenied, sc, "not the controller")
	setAnswer(allow)
	_, sc = f.call(t, p, monitorID, monitorID+releaseCtl)
	require.Equal(t, ua.StatusOK, sc)
}

// TestInitLockDefaultAccessController: under the DefaultAccessController,
// with the Anonymous user token on a SecurityPolicy None endpoint and a
// RoleMapper that grants ConnectionAdmin to one user, an anonymous session
// and an authenticated one without ConnectionAdmin do not lock a free
// ControlGroup, and the ConnectionManager establishes a connection that
// controls it.
func TestInitLockDefaultAccessController(t *testing.T) {
	t.Parallel()
	var admin atomic.Pointer[ua.NodeID]
	user := func(tok ua.IdentityToken) string {
		if u, ok := tok.(*ua.UserNameIdentityToken); ok && u != nil {
			return u.UserName
		}
		return ""
	}
	srv := newServer(t,
		server.WithPubSub(nil),
		server.EnableAuthMode(ua.UserTokenTypeUserName),
		server.AllowUsernameOnNone(),
		server.WithUsernameValidator(func(u, p string) error {
			if (u == "cm" && p == "cm-pw") || (u == "bob" && p == "bob-pw") {
				return nil
			}
			return ua.StatusBadUserAccessDenied
		}),
		server.WithRoleMapper(func(tok ua.IdentityToken) []*ua.NodeID {
			roles := server.DefaultRoleMapper(tok)
			if user(tok) == "cm" {
				roles = append(roles, admin.Load(), ua.RoleConfigureAdmin.NodeID())
			}
			return roles
		}),
	)
	ns, idx, err := fxtest.PrepareControlGroups(srv)
	require.NoError(t, err)
	admin.Store(ns.ConnectionAdmin())
	f := &fx{srv: srv, ns: ns, test: idx, udp: fmt.Sprintf("opc.udp://127.0.0.1:%d", testport.UDP(t))}
	f.conns, err = fxserver.EnableConnections(srv, ns, fxserver.ConnectionOptions{
		Logger: slog.New(slog.DiscardHandler), Interval: 10 * time.Millisecond,
	})
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = f.conns.Close() })
	require.NoError(t, srv.Start(context.Background()))
	cleanup.Register(t, func() { _ = srv.Close() })

	ctx := context.Background()
	dial := func(uri string, auth ...opcua.Option) *opcua.Client {
		c, err := opcua.NewClient(fmt.Sprintf("opc.tcp://localhost:%d", srv.Port()),
			append([]opcua.Option{opcua.InsecureNoSecurity(), opcua.ApplicationURI(uri), opcua.AutoReconnect(false)}, auth...)...)
		require.NoError(t, err)
		require.NoError(t, c.Connect(ctx))
		cleanup.Register(t, func() { _ = c.Close(context.Background()) })
		return c
	}
	anon := dial("urn:go-opcua:test:anonymous")
	bob := dial("urn:go-opcua:test:bob", opcua.AuthUsername("bob", "bob-pw"), opcua.AuthPolicyID("username_none"))
	f.c = dial("urn:go-opcua:test:cm", opcua.AuthUsername("cm", "cm-pw"), opcua.AuthPolicyID("username_none"))

	for _, c := range []*opcua.Client{anon, bob} {
		for _, l := range []uint32{controlID + blockLock, controlID + restrictLock, monitorID + blockLock} {
			_, sc := f.call(t, c, l, l+lockInit, "")
			assert.Equal(t, ua.StatusBadUserAccessDenied, sc, "Lock %d", l)
			locked, _, _ := f.lockProps(t, l)
			assert.False(t, locked, "Lock %d", l)
		}
	}
	assert.Equal(t, ua.StatusOK, f.writeValue(t, f.c, tableID, []float64{1}))

	res := f.establish(t, f.controlRequest("Controlled"))
	er := res.ConnectionEndpointConfigurationResults[0]
	require.Equal(t, ua.StatusOK, res.Status, "%+v", er)
	assert.Equal(t, []ua.StatusCode{ua.StatusOK}, er.EstablishControlResult)
	assert.Equal(t, true, f.value(t, controlID+isControlled))
	sc, _ := f.close(t, true, er.ConnectionEndpointID)
	require.Equal(t, ua.StatusOK, sc)
	assert.Equal(t, false, f.value(t, controlID+isControlled))
	_, err = uafx.EstablishConnections(ctx, anon, f.id(ctlID), f.controlRequest("Anonymous"))
	require.ErrorIs(t, err, ua.StatusBadUserAccessDenied, "EstablishConnections needs ConnectionAdmin as well")
}
