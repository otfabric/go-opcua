// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// TestEmbeddedRBACE2E: a type that embeds an RBACAccessController, created
// without a server, has the permissions of the Attributes (OPC 10000-3 §8.55).
func TestEmbeddedRBACE2E(t *testing.T) {
	ctx := context.Background()
	var v *server.Node
	f := newEnforcement(t, func(f *enforcement) {
		v = server.NewVariableNode(ua.NewStringNodeID(f.ns.ID(), "v"), "v", int32(1))
		f.ns.AddNode(v)
		require.NoError(t, v.SetAttribute(ua.AttributeIDWriteMask, server.DataValueFromValue(
			uint32(ua.AttributeWriteMaskRolePermissions|ua.AttributeWriteMaskAccessRestrictions|ua.AttributeWriteMaskHistorizing))))
		permit(t, v, ua.RoleAnonymous, ua.PermissionTypeBrowse|ua.PermissionTypeRead|ua.PermissionTypeWrite)
	}, server.WithAccessController(struct{ *server.RBACAccessController }{server.NewRBACAccessController(nil)}))
	c := f.client(t, "")
	read := func(attr ua.AttributeID) ua.StatusCode {
		t.Helper()
		resp, err := c.Read(ctx, &ua.ReadRequest{NodesToRead: []*ua.ReadValueID{{NodeID: v.ID(), AttributeID: attr}}})
		require.NoError(t, err)
		return resp.Results[0].Status
	}
	write := func(attr ua.AttributeID, val any) ua.StatusCode { return writeAttr(t, c, v.ID(), attr, val) }
	ok, denied := ua.StatusOK, ua.StatusBadUserAccessDenied
	all := []*ua.ExtensionObject{ua.NewExtensionObject(&ua.RolePermissionType{RoleID: ua.RoleAnonymous.NodeID(), Permissions: 0x1ffff})}

	require.Equal(t, ok, read(ua.AttributeIDValue))
	require.Equal(t, ok, read(ua.AttributeIDDisplayName))
	require.Equal(t, denied, read(ua.AttributeIDRolePermissions))
	require.Equal(t, ok, write(ua.AttributeIDValue, int32(2)))
	require.Equal(t, denied, write(ua.AttributeIDRolePermissions, all))
	require.Equal(t, denied, write(ua.AttributeIDAccessRestrictions, uint16(0)))
	require.Equal(t, denied, write(ua.AttributeIDHistorizing, true))

	permit(t, v, ua.RoleAnonymous, 0x1ffff)
	require.Equal(t, ok, read(ua.AttributeIDRolePermissions))
	require.Equal(t, ok, write(ua.AttributeIDAccessRestrictions, uint16(0)))
	require.Equal(t, ok, write(ua.AttributeIDHistorizing, true))
	permit(t, v, ua.RoleAnonymous, ua.PermissionTypeRead)
	require.Equal(t, denied, read(ua.AttributeIDDisplayName))
}

// writeAttr writes an Attribute of a node.
func writeAttr(t *testing.T, c *opcua.Client, n *ua.NodeID, attr ua.AttributeID, v any) ua.StatusCode {
	t.Helper()
	resp, err := c.Write(context.Background(), &ua.WriteRequest{NodesToWrite: []*ua.WriteValue{{NodeID: n, AttributeID: attr,
		Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(v)}}}})
	require.NoError(t, err)
	return resp.Results[0]
}
