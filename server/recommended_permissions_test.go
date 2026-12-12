// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/otfabric/go-opcua/internal/callback"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
)

// TestSetRolePermissionsUnlessConfigured: the RolePermissions are given only to
// a node whose access nothing decides yet, and become its own.
func TestSetRolePermissionsUnlessConfigured(t *testing.T) {
	s, err := New(InsecureNoSecurity(), EndPoint("localhost", 0))
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = s.Close() })
	app := NewNodeNameSpace(s, "urn:app")
	add := func(name string) *Node {
		return app.AddNewVariableStringNode(name, int32(0))
	}
	role := ua.NewStringNodeID(app.ID(), "Role")
	perms := []*ua.RolePermissionType{nil, {RoleID: role, Permissions: ua.PermissionTypeCall}, {Permissions: ua.PermissionTypeBrowse}}
	want := []*ua.RolePermissionType{{RoleID: role, Permissions: ua.PermissionTypeCall}, {RoleID: ua.NewTwoByteNodeID(0), Permissions: ua.PermissionTypeBrowse}}

	assert.False(t, s.SetRolePermissionsUnlessConfigured(ua.NewStringNodeID(app.ID(), "missing"), perms), "no node")
	plain := add("plain")
	assert.False(t, s.SetRolePermissionsUnlessConfigured(plain.ID(), nil), "no RolePermissions")
	require.True(t, s.SetRolePermissionsUnlessConfigured(plain.ID(), perms))
	assert.Equal(t, want, plain.rolePermissions)
	av, err := plain.Attribute(ua.AttributeIDRolePermissions)
	require.NoError(t, err)
	assert.Len(t, av.Value.Value.Value(), 2, "the Attribute has them")
	assert.False(t, s.SetRolePermissionsUnlessConfigured(plain.ID(), perms), "now it has some")

	own := add("own")
	require.NoError(t, own.SetAttribute(ua.AttributeIDRolePermissions, DataValueFromValue([]*ua.ExtensionObject{
		ua.NewExtensionObject(&ua.RolePermissionType{RoleID: ua.RoleOperator.NodeID(), Permissions: ua.PermissionTypeCall})})))
	assert.False(t, s.SetRolePermissionsUnlessConfigured(own.ID(), perms), "its own")
	assert.Equal(t, ua.RoleOperator.NodeID(), own.rolePermissions[0].RoleID)

	least := add("least")
	least.minPermissions = []*ua.RolePermissionType{{RoleID: ua.RoleOperator.NodeID(), Permissions: ua.PermissionTypeCall}}
	assert.False(t, s.SetRolePermissionsUnlessConfigured(least.ID(), perms), "of its NodeSet")
	assert.Empty(t, least.rolePermissions)

	exempt := add("exempt")
	exempt.noDefaultPermissions = true
	assert.False(t, s.SetRolePermissionsUnlessConfigured(exempt.ID(), perms), "HasNoPermissions")
	assert.Empty(t, exempt.rolePermissions)

	other := NewNodeNameSpace(s, "urn:defaults")
	n := other.AddNewVariableStringNode("n", int32(0))
	require.NoError(t, s.SetNamespaceDefaults("urn:defaults", NamespaceDefaults{RolePermissions: []*ua.RolePermissionType{}}))
	assert.False(t, s.SetRolePermissionsUnlessConfigured(n.ID(), perms), "DefaultRolePermissions of the namespace")
	assert.Empty(t, n.rolePermissions)
}

// TestSetRolePermissionsUnlessConfiguredNamespace0: a node of namespace 0 is
// changed in a copy of the server; other servers keep the shared node.
func TestSetRolePermissionsUnlessConfiguredNamespace0(t *testing.T) {
	newServer := func() *Server {
		s, err := New(InsecureNoSecurity(), EndPoint("localhost", 0))
		require.NoError(t, err)
		cleanup.Register(t, func() { _ = s.Close() })
		return s
	}
	a, b := newServer(), newServer()
	nid := ua.NewNumericNodeID(0, id.ObjectsFolder)
	if _, ok := DefaultNodePermissions[id.ObjectsFolder]; ok {
		t.Fatal("the test needs a node of namespace 0 without RolePermissions")
	}
	perms := []*ua.RolePermissionType{{RoleID: ua.RoleOperator.NodeID(), Permissions: ua.PermissionTypeCall}}
	require.True(t, a.SetRolePermissionsUnlessConfigured(nid, perms))
	assert.Equal(t, perms, a.Node(nid).rolePermissions)
	assert.Empty(t, b.Node(nid).rolePermissions, "the other server")
}

// TestPushAddedMethodPermissions: GetCertificates, CreateSelfSignedCertificate
// and DeleteCertificate, which namespace 0 has no RolePermissions for, get those
// of UpdateCertificate: the Authorizer of PushManagement decides about the calls
// of the SecurityAdmin, and a Role it allows otherwise needs RolePermissions of
// the application.
func TestPushAddedMethodPermissions(t *testing.T) {
	s := newPushServer(t, PushManagement{Authorizer: func(_ context.Context, _ *MethodCaller, _ string) ua.StatusCode { return ua.StatusOK }})
	def := DefaultNodePermissions[id.ServerConfigurationUpdateCertificate].RolePermissions
	require.NotEmpty(t, def)
	for _, m := range pushAddedMethods {
		n := s.Node(ns0(m))
		require.NotNil(t, n, m)
		require.Len(t, n.rolePermissions, len(def), m)
		for i := range def {
			assert.Equal(t, def[i], *n.rolePermissions[i], m)
		}
	}
	group := ua.MustVariant(ns0(id.ServerConfigurationCertificateGroupsDefaultApplicationGroup))
	call := func(role *ua.NodeID) ua.StatusCode {
		return callEncrypted(t, s, id.ServerConfiguration, id.ServerConfigurationGetCertificates, []*ua.Variant{group}, ua.RoleAnonymous.NodeID(), role)
	}
	assert.Equal(t, ua.StatusBadUserAccessDenied, call(ua.RoleConfigureAdmin.NodeID()), "the Authorizer allows, the RolePermissions do not")
	assert.Equal(t, ua.StatusOK, call(ua.RoleSecurityAdmin.NodeID()))
	for _, m := range []uint32{id.ServerConfigurationCreateSelfSignedCertificate, id.ServerConfigurationDeleteCertificate} {
		assert.Equal(t, ua.StatusBadUserAccessDenied, callEncrypted(t, s, id.ServerConfiguration, m, nil, ua.RoleAnonymous.NodeID(), ua.RoleConfigureAdmin.NodeID()), m)
	}

	// RolePermissions of the application decide in their place.
	setPermissions(t, s, []*ua.RolePermissionType{{RoleID: ua.RoleConfigureAdmin.NodeID(), Permissions: ua.PermissionTypeBrowse | ua.PermissionTypeCall}},
		id.ServerConfigurationGetCertificates)
	assert.Equal(t, ua.StatusOK, call(ua.RoleConfigureAdmin.NodeID()))
}

// TestPushLegacyMethodPermissions: PushManagement.LegacyMethodPermissions
// leaves GetCertificates, CreateSelfSignedCertificate and DeleteCertificate
// without RolePermissions, as before v1.50.0, so the Authorizer decides alone,
// and New logs one warning; without it nothing is logged. RolePermissions of
// the application still apply.
func TestPushLegacyMethodPermissions(t *testing.T) {
	allow := func(_ context.Context, _ *MethodCaller, _ string) ua.StatusCode { return ua.StatusOK }
	for _, legacy := range []bool{false, true} {
		var buf lockedLog
		l := slog.New(callback.SyncHandler{Handler: slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn})})
		s := newPushServer(t, PushManagement{Authorizer: allow, LegacyMethodPermissions: legacy}, WithSlogLogger(l))
		want := 0
		if legacy {
			want = 1
		}
		assert.Equal(t, want, strings.Count(buf.String(), "LegacyMethodPermissions"), legacy)
		if !legacy {
			continue
		}
		for _, m := range pushAddedMethods {
			n := s.Node(ns0(m))
			require.NotNil(t, n, m)
			assert.Empty(t, n.rolePermissions, m)
		}
		group := ua.MustVariant(ns0(id.ServerConfigurationCertificateGroupsDefaultApplicationGroup))
		call := func(role *ua.NodeID) ua.StatusCode {
			return callEncrypted(t, s, id.ServerConfiguration, id.ServerConfigurationGetCertificates, []*ua.Variant{group}, ua.RoleAnonymous.NodeID(), role)
		}
		assert.Equal(t, ua.StatusOK, call(ua.RoleConfigureAdmin.NodeID()), "the Authorizer decides alone")

		setPermissions(t, s, []*ua.RolePermissionType{{RoleID: ua.RoleSecurityAdmin.NodeID(), Permissions: ua.PermissionTypeBrowse | ua.PermissionTypeCall}},
			id.ServerConfigurationGetCertificates)
		assert.Equal(t, ua.StatusBadUserAccessDenied, call(ua.RoleConfigureAdmin.NodeID()), "RolePermissions of the application apply")
		assert.Equal(t, ua.StatusOK, call(ua.RoleSecurityAdmin.NodeID()))
	}
}
