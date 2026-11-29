// SPDX-License-Identifier: MIT

package rolemgmt

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/ua"
)

// TestOtherServers: the Roles, Methods and Properties of another server are not
// the Nodes of this one with the same NodeId (OPC 10000-4 §7.16).
func TestOtherServers(t *testing.T) {
	obj := ua.NewNumericNodeID(0, id.ServerServerCapabilitiesRoleSet)
	far, near := ua.NewStringNodeID(1, "far"), ua.NewStringNodeID(1, "near")
	otherType := testutil.BrowseRef("OtherType", near, 0, id.RoleType)
	otherType.TypeDefinition.ServerIndex = 1
	c := testutil.NewBrowseClient(t, map[string][]*ua.ReferenceDescription{
		obj.String(): {testutil.BrowseRef("Role", far, 1, id.RoleType), otherType, testutil.BrowseRef("Role", near, 0, id.RoleType)},
	})
	roles, err := New(c).Roles(context.Background())
	require.NoError(t, err)
	require.Len(t, roles, 1)
	require.Equal(t, near, roles[0].NodeID)
	m, err := newResolver(c, obj).browse(context.Background(), id.HasComponent, ua.NodeClassMethod)
	require.NoError(t, err)
	require.Equal(t, near, m["Role"])
}
