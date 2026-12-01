// SPDX-License-Identifier: MIT

package fxserver_test

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/fxtest"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
	"github.com/otfabric/go-opcua/uafx/fxserver"
)

// TestGetRecordsRoles: the records of an AutomationComponentLog are for the
// administrators, whatever the AccessController allows, unless the application
// says otherwise (OPC 10000-26 §5.11); all find the LogObject and its Method.
func TestGetRecordsRoles(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	var role atomic.Pointer[ua.NodeID]
	roles := func(tok ua.IdentityToken) []*ua.NodeID {
		out := server.DefaultRoleMapper(tok)
		if r := role.Load(); r != nil {
			out = append(out, r)
		}
		return out
	}
	f := newFX(t, fxserver.ConnectionOptions{Log: &fxserver.LogOptions{}}, server.WithRoleMapper(roles))
	node := f.conns.Log(f.id(ctlID)).Node()
	read := func(r *ua.NodeID) error {
		role.Store(r)
		c := f.client(t, "urn:test:log-reader")
		n, err := uafx.AutomationComponentLog(ctx, c, f.id(ctlID))
		require.NoError(t, err)
		require.True(t, n.Equal(node))
		_, err = uafx.GetRecords(ctx, c, node, uafx.GetRecordsRequest{})
		return err
	}
	for _, r := range []*ua.NodeID{ua.RoleSecurityAdmin.NodeID(), ua.RoleConfigureAdmin.NodeID(), f.ns.ConnectionAdmin()} {
		assert.NoError(t, read(r), r.String())
	}
	for _, r := range []*ua.NodeID{nil, ua.RoleOperator.NodeID(), ua.RoleSupervisor.NodeID()} {
		assert.ErrorIs(t, read(r), ua.StatusBadUserAccessDenied, r.String())
	}

	// The application lets another Role.
	m := childOf(t, f.srv, node, "GetRecords")
	require.NoError(t, m.SetAttribute(ua.AttributeIDRolePermissions, server.DataValueFromValue([]*ua.ExtensionObject{
		ua.NewExtensionObject(&ua.RolePermissionType{RoleID: ua.RoleOperator.NodeID(), Permissions: ua.PermissionTypeBrowse | ua.PermissionTypeCall}),
	})))
	require.NoError(t, read(ua.RoleOperator.NodeID()))
}

// childOf returns the component of n with the name in namespace 0.
func childOf(t *testing.T, srv *server.Server, n *ua.NodeID, name string) *server.Node {
	t.Helper()
	ns, err := srv.Namespace(int(n.Namespace()))
	require.NoError(t, err)
	res := ns.Browse(&ua.BrowseDescription{NodeID: n, BrowseDirection: ua.BrowseDirectionForward, ResultMask: uint32(ua.BrowseResultMaskAll)})
	for _, r := range res.References {
		if r.BrowseName.Name == name {
			return srv.Node(r.NodeID.NodeID)
		}
	}
	t.Fatalf("%v has no %s", n, name)
	return nil
}

// TestGetRecordsConfigured: RolePermissions the application gave the namespace
// decide about GetRecords.
func TestGetRecordsConfigured(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	prepare := func(srv *server.Server) (fxserver.Namespaces, uint16, error) {
		ns, idx, err := fxtest.PrepareConnections(srv)
		if err == nil {
			err = srv.SetNamespaceDefaults(fxtest.ConnNS, server.NamespaceDefaults{RolePermissions: []*ua.RolePermissionType{
				{RoleID: ua.RoleAnonymous.NodeID(), Permissions: ua.PermissionTypeBrowse},
				{RoleID: ua.RoleOperator.NodeID(), Permissions: ua.PermissionTypeBrowse | ua.PermissionTypeCall},
			}})
		}
		return ns, idx, err
	}
	var role atomic.Pointer[ua.NodeID]
	role.Store(ua.RoleOperator.NodeID())
	f := newFXWith(t, prepare, fxserver.ConnectionOptions{Log: &fxserver.LogOptions{}},
		server.WithRoleMapper(func(tok ua.IdentityToken) []*ua.NodeID { return append(server.DefaultRoleMapper(tok), role.Load()) }))
	node := f.conns.Log(f.id(ctlID)).Node()
	_, err := uafx.GetRecords(ctx, f.c, node, uafx.GetRecordsRequest{})
	require.NoError(t, err)
	role.Store(ua.RoleSecurityAdmin.NodeID())
	_, err = uafx.GetRecords(ctx, f.client(t, "urn:test:log-reader"), node, uafx.GetRecordsRequest{})
	require.ErrorIs(t, err, ua.StatusBadUserAccessDenied)
}
