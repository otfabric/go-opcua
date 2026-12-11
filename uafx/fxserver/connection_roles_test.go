// SPDX-License-Identifier: MIT

package fxserver_test

import (
	"bytes"
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/otfabric/go-opcua/internal/callback"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil/fxtest"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
	"github.com/otfabric/go-opcua/uafx/fxserver"
)

// The NodeIds, in the namespace of fxtest.ConnectionsNodeSet, of the
// EstablishConnections and CloseConnections Methods of Ctl.
const (
	establishMethodID = 1006
	closeMethodID     = 1007
)

// The Roles the sessions of a roleFX get when they are activated.
const (
	asAdmin    = iota // ConfigureAdmin, SecurityAdmin and ConnectionAdmin
	asPlain           // ConfigureAdmin and SecurityAdmin
	asOperator        // ConfigureAdmin, SecurityAdmin and operatorRole
)

// operatorRole is a Role of the application that RolePermissions of the tests
// grant the connection Methods.
var operatorRole = ua.NewStringNodeID(1, "Operator")

// roleFX is an fx whose clients get the Roles of the mode at their activation.
type roleFX struct {
	*fx
	admin fxtest.ConnectionAdmin
	mode  atomic.Int32
	mu    sync.Mutex // one clientAs at a time
}

func newRoleFX(t *testing.T, prepare func(*server.Server) (fxserver.Namespaces, uint16, error), opts fxserver.ConnectionOptions, srvOpts ...server.Option) *roleFX {
	t.Helper()
	r := &roleFX{}
	mapper := server.WithRoleMapper(func(tok ua.IdentityToken) []*ua.NodeID {
		roles := append(server.DefaultRoleMapper(tok), fxserver.ConfigureAdmin(), ua.RoleSecurityAdmin.NodeID())
		switch r.mode.Load() {
		case asAdmin:
			roles = r.admin.Roles(roles)
		case asOperator:
			roles = append(roles, operatorRole)
		}
		return roles
	})
	r.fx = newFXAdmin(t, &r.admin, prepare, opts, append(srvOpts, mapper)...)
	return r
}

// clientAs returns a client whose session has the Roles of mode.
func (r *roleFX) clientAs(t *testing.T, mode int32, uri string) *opcua.Client {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.mode.Store(mode)
	defer r.mode.Store(asAdmin)
	return r.client(t, uri)
}

// establishAs is EstablishConnections of the client c; err is that of the call.
func (r *roleFX) establishAs(c *opcua.Client, req *uafx.EstablishConnectionsRequest) (*uafx.EstablishConnectionsResult, error) {
	return uafx.EstablishConnections(context.Background(), c, r.id(ctlID), req)
}

// rolePermissions returns the RolePermissions Attribute of the node n of the
// test namespace.
func (r *roleFX) rolePermissions(t *testing.T, n uint32) []*ua.RolePermissionType {
	t.Helper()
	node := r.srv.Node(r.id(n))
	require.NotNil(t, node)
	av, err := node.Attribute(ua.AttributeIDRolePermissions)
	if err != nil {
		return nil
	}
	eos, _ := av.Value.Value.Value().([]*ua.ExtensionObject)
	var out []*ua.RolePermissionType
	for _, eo := range eos {
		out = append(out, eo.Value.(*ua.RolePermissionType))
	}
	return out
}

// operatorPermissions are RolePermissions of the application: operatorRole may
// call, every session browse.
func operatorPermissions() []*ua.RolePermissionType {
	return []*ua.RolePermissionType{
		{RoleID: ua.RoleAnonymous.NodeID(), Permissions: ua.PermissionTypeBrowse},
		{RoleID: operatorRole, Permissions: ua.PermissionTypeBrowse | ua.PermissionTypeCall},
	}
}

// withMethodPermissions is fxtest.PrepareConnections or PrepareControlGroups
// (control) with RolePermissions of the application on EstablishConnections and
// CloseConnections that grant operatorRole, set before EnableConnections.
func withMethodPermissions(control bool) func(*server.Server) (fxserver.Namespaces, uint16, error) {
	return func(srv *server.Server) (fxserver.Namespaces, uint16, error) {
		prepare := fxtest.PrepareConnections
		if control {
			prepare = fxtest.PrepareControlGroups
		}
		ns, idx, err := prepare(srv)
		if err != nil {
			return ns, idx, err
		}
		var perms []*ua.ExtensionObject
		for _, rp := range operatorPermissions() {
			perms = append(perms, ua.NewExtensionObject(rp))
		}
		for _, m := range []uint32{establishMethodID, closeMethodID} {
			if err := srv.Node(ua.NewNumericNodeID(idx, m)).SetAttribute(ua.AttributeIDRolePermissions, server.DataValueFromValue(perms)); err != nil {
				return ns, idx, err
			}
		}
		return ns, idx, nil
	}
}

// TestConnectionMethodRoles: without RolePermissions from the NodeSet, the
// application or the namespace, EstablishConnections and CloseConnections get
// RolePermissions that let the Role ConnectionAdmin call them and every session
// browse them (Part 81 §6.2.4.1, §6.2.5.1). A session without ConnectionAdmin gets
// Bad_UserAccessDenied for the call, and nothing changes.
func TestConnectionMethodRoles(t *testing.T) {
	t.Parallel()
	f := newRoleFX(t, fxtest.PrepareConnections, fxserver.ConnectionOptions{})
	want := []*ua.RolePermissionType{
		{RoleID: ua.RoleAnonymous.NodeID(), Permissions: ua.PermissionTypeBrowse},
		{RoleID: f.ns.ConnectionAdmin(), Permissions: ua.PermissionTypeBrowse | ua.PermissionTypeReadRolePermissions | ua.PermissionTypeCall},
	}
	for _, m := range []uint32{establishMethodID, closeMethodID} {
		assert.Equal(t, want, f.rolePermissions(t, m), "Method %d", m)
	}

	plain := f.clientAs(t, asPlain, "urn:test:plain")
	_, err := f.establishAs(plain, f.fullRequest("Refused"))
	require.ErrorIs(t, err, ua.StatusBadUserAccessDenied)
	assert.Empty(t, f.conns.Endpoints()[1:], "Preset only")

	ep := f.operational(t, "ToPeer", -1) // f.c has ConnectionAdmin
	_, _, err = uafx.CloseConnections(context.Background(), plain, f.id(ctlID), []*ua.NodeID{ep}, true)
	require.ErrorIs(t, err, ua.StatusBadUserAccessDenied)
	st, ok := f.conns.Status(ep)
	require.True(t, ok, "still there")
	assert.Equal(t, uafx.ConnectionEndpointOperational, st)

	sc, results := f.close(t, true, ep)
	require.Equal(t, ua.StatusOK, sc, "%v", results)
}

// TestConnectionMethodRolesExplicit: RolePermissions of the Methods set before
// EnableConnections stay, and decide alone: a session with the Role they name
// calls the Methods without ConnectionAdmin, one with ConnectionAdmin only does not.
// The ControlAuthorizer, a delegated decision that replaces the default
// ConnectionAdmin of control, decides the control of such a session; it does not
// open the Methods to a session their RolePermissions refuse.
func TestConnectionMethodRolesExplicit(t *testing.T) {
	t.Parallel()
	t.Run("default control", func(t *testing.T) {
		t.Parallel()
		f := newRoleFX(t, withMethodPermissions(true), fxserver.ConnectionOptions{})
		want := operatorPermissions()
		for _, m := range []uint32{establishMethodID, closeMethodID} {
			assert.Equal(t, want, f.rolePermissions(t, m), "Method %d", m)
		}
		_, err := f.establishAs(f.c, f.fullRequest("Admin"))
		require.ErrorIs(t, err, ua.StatusBadUserAccessDenied, "ConnectionAdmin, which the RolePermissions do not name")

		op := f.clientAs(t, asOperator, appA)
		res, err := f.establishAs(op, f.fullRequest("Operator"))
		require.NoError(t, err)
		require.Equal(t, ua.StatusOK, res.Status, "%+v", res.ConnectionEndpointConfigurationResults)
		ep := res.ConnectionEndpointConfigurationResults[0].ConnectionEndpointID

		// Control needs ConnectionAdmin without a ControlAuthorizer.
		res, err = f.establishAs(op, f.controlRequest("Control"))
		require.NoError(t, err)
		require.Equal(t, ua.StatusBadUserAccessDenied, res.ConnectionEndpointConfigurationResults[0].EstablishControlResult[0])
		assert.Equal(t, false, f.value(t, controlID+isControlled))

		sc, results, err := uafx.CloseConnections(context.Background(), op, f.id(ctlID), []*ua.NodeID{ep}, true)
		require.NoError(t, err)
		require.Equal(t, ua.StatusOK, sc, "%v", results)
	})
	t.Run("ControlAuthorizer", func(t *testing.T) {
		t.Parallel()
		var asked atomic.Int32
		f := newRoleFX(t, withMethodPermissions(true), fxserver.ConnectionOptions{
			ControlAuthorizer: func(context.Context, fxserver.ControlRequest) ua.StatusCode {
				asked.Add(1)
				return ua.StatusOK
			}})
		op := f.clientAs(t, asOperator, appA)
		res, err := f.establishAs(op, f.controlRequest("Control"))
		require.NoError(t, err)
		require.Equal(t, ua.StatusOK, res.Status, "%+v", res.ConnectionEndpointConfigurationResults)
		assert.Equal(t, true, f.value(t, controlID+isControlled))
		ep := res.ConnectionEndpointConfigurationResults[0].ConnectionEndpointID

		// A session the RolePermissions refuse is not asked about.
		n := asked.Load()
		plain := f.clientAs(t, asPlain, appB)
		_, err = f.establishAs(plain, f.controlRequest("Plain"))
		require.ErrorIs(t, err, ua.StatusBadUserAccessDenied)
		_, _, err = uafx.CloseConnections(context.Background(), plain, f.id(ctlID), []*ua.NodeID{ep}, true)
		require.ErrorIs(t, err, ua.StatusBadUserAccessDenied)
		assert.Equal(t, n, asked.Load(), "the ControlAuthorizer is not asked")
		assert.Equal(t, true, f.value(t, controlID+isControlled))
	})
}

// TestConnectionMethodRolesNamespaceDefaults: DefaultRolePermissions of the
// namespace of the Methods decide in place of the default ConnectionAdmin.
func TestConnectionMethodRolesNamespaceDefaults(t *testing.T) {
	t.Parallel()
	prepare := func(srv *server.Server) (fxserver.Namespaces, uint16, error) {
		ns, idx, err := fxtest.PrepareConnections(srv)
		if err != nil {
			return ns, idx, err
		}
		return ns, idx, srv.SetNamespaceDefaults(fxtest.ConnNS, server.NamespaceDefaults{RolePermissions: []*ua.RolePermissionType{
			{RoleID: ua.RoleAnonymous.NodeID(), Permissions: 0x1ffff},
		}})
	}
	f := newRoleFX(t, prepare, fxserver.ConnectionOptions{})
	for _, m := range []uint32{establishMethodID, closeMethodID} {
		assert.Empty(t, f.rolePermissions(t, m), "Method %d", m)
	}
	plain := f.clientAs(t, asPlain, "urn:test:plain")
	res, err := f.establishAs(plain, f.fullRequest("Plain"))
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, res.Status, "%+v", res.ConnectionEndpointConfigurationResults)
}

// TestLegacyConnectionPermissions: LegacyConnectionPermissions gives the Methods
// no RolePermissions, as before v1.50.0, and logs a warning; the other checks
// stay: control needs ConnectionAdmin, and the PubSub effects the rights of the
// caller.
func TestLegacyConnectionPermissions(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	var mu sync.Mutex
	f := newRoleFX(t, fxtest.PrepareControlGroups, fxserver.ConnectionOptions{
		LegacyConnectionPermissions: true,
		Logger:                      slog.New(callback.SyncHandler{Handler: slog.NewTextHandler(&lockedWriter{w: &buf, mu: &mu}, nil)}),
	})
	mu.Lock()
	assert.Contains(t, buf.String(), "LegacyConnectionPermissions")
	mu.Unlock()
	for _, m := range []uint32{establishMethodID, closeMethodID} {
		assert.Empty(t, f.rolePermissions(t, m), "Method %d", m)
	}
	plain := f.clientAs(t, asPlain, appA)
	res, err := f.establishAs(plain, f.fullRequest("Plain"))
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, res.Status, "%+v", res.ConnectionEndpointConfigurationResults)
	ep := res.ConnectionEndpointConfigurationResults[0].ConnectionEndpointID

	res, err = f.establishAs(plain, f.controlRequest("Control"))
	require.NoError(t, err)
	require.Equal(t, ua.StatusBadUserAccessDenied, res.ConnectionEndpointConfigurationResults[0].EstablishControlResult[0])

	sc, results, err := uafx.CloseConnections(context.Background(), plain, f.id(ctlID), []*ua.NodeID{ep}, true)
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, sc, "%v", results)
}

// lockedWriter serializes the writes of a log handler.
type lockedWriter struct {
	w  *bytes.Buffer
	mu *sync.Mutex
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}
