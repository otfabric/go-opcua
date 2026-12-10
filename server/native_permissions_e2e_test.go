// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// wrapper is a controller of an application that embeds another as an interface.
type wrapper struct{ server.AccessController }

// TestNativePermissionsE2E: the RolePermissions of namespace 0, of a node of the
// application and of a namespace limit the sessions over the wire, whatever the
// AccessController (OPC 10000-3 §5.2.9), and what the application sets to keep
// an access.
func TestNativePermissionsE2E(t *testing.T) {
	t.Parallel()
	const everything = ^ua.PermissionType(0)
	for name, ac := range map[string]server.AccessController{
		"default": server.DefaultAccessController{},
		"rbac":    server.NewRBACAccessController(nil),
		"wrapper": wrapper{server.DefaultAccessController{}},
	} {
		t.Run(name, func(t *testing.T) {
			var open, closed *server.Node
			f := newEnforcement(t, func(f *enforcement) {
				open, closed = f.ns.AddNewVariableStringNode("open", int32(1)), f.ns.AddNewVariableStringNode("closed", int32(1))
				for _, n := range []*server.Node{open, closed} {
					f.ns.Objects().AddRef(n, id.HasComponent, true)
				}
				permit(t, closed, ua.RoleOperator, everything)
			}, server.WithAccessController(ac), server.WithPubSub(nil))
			anonymous, bob, alice := f.client(t, ""), f.client(t, "bob"), f.client(t, "alice")
			readable := func(c *opcua.Client, n *ua.NodeID) ua.StatusCode {
				return accessRead(t, c, n, ua.AttributeIDValue).Status
			}
			writable := func(c *opcua.Client, n *ua.NodeID) ua.StatusCode {
				return accessWrite(t, c, n, ua.AttributeIDValue, int32(2))
			}
			browsable := func(c *opcua.Client, n *ua.NodeID) bool {
				refs, err := c.Node(f.ns.Objects().ID()).References(context.Background(), id.HasComponent, ua.BrowseDirectionForward, ua.NodeClassAll, true)
				require.NoError(t, err)
				for _, r := range refs {
					if r.NodeID.NodeID.Equal(n) {
						return true
					}
				}
				return false
			}

			// The Role of the RolePermissions, and nobody else.
			for _, c := range []*opcua.Client{anonymous, bob, alice} {
				allowed := c == bob
				st := ua.StatusBadUserAccessDenied
				if allowed {
					st = ua.StatusOK
				}
				require.Equal(t, st, readable(c, closed.ID()))
				require.Equal(t, st, writable(c, closed.ID()))
				require.Equal(t, allowed, browsable(c, closed.ID()))
				require.Equal(t, st, accessRead(t, c, closed.ID(), ua.AttributeIDRolePermissions).Status)
				// Nothing is configured: the controller decides.
				require.Equal(t, ua.StatusOK, readable(c, open.ID()))
				require.Equal(t, ua.StatusOK, writable(c, open.ID()))
				require.True(t, browsable(c, open.ID()))
			}

			// A Method of namespace 0 that the NodeSet gives to ConfigureAdmin.
			ps, add := ua.NewNumericNodeID(0, id.PublishSubscribe), ua.NewNumericNodeID(0, id.PublishSubscribeAddConnection)
			require.Equal(t, ua.StatusBadUserAccessDenied, call(t, anonymous, ps, add).StatusCode)
			require.Equal(t, ua.StatusBadUserAccessDenied, call(t, bob, ps, add).StatusCode)
			require.NotEqual(t, ua.StatusBadUserAccessDenied, call(t, alice, ps, add).StatusCode)
			require.Equal(t, ua.StatusBadUserAccessDenied, accessRead(t, anonymous, ps, ua.AttributeIDRolePermissions).Status)

			// The application lets a Role do more: on the node, and by the defaults of
			// the namespace for the nodes without RolePermissions of their own.
			permit(t, closed, ua.RoleAnonymous, ua.PermissionTypeBrowse|ua.PermissionTypeRead)
			require.Equal(t, ua.StatusOK, readable(anonymous, closed.ID()))
			require.Equal(t, ua.StatusBadUserAccessDenied, writable(anonymous, closed.ID()))
			require.NoError(t, f.srv.SetNamespaceDefaults("urn:test:enforcement", server.NamespaceDefaults{RolePermissions: []*ua.RolePermissionType{
				{RoleID: ua.RoleAnonymous.NodeID(), Permissions: ua.PermissionTypeBrowse | ua.PermissionTypeRead},
				{RoleID: ua.RoleOperator.NodeID(), Permissions: everything},
			}}))
			require.Equal(t, ua.StatusOK, readable(anonymous, open.ID()))
			require.Equal(t, ua.StatusBadUserAccessDenied, writable(anonymous, open.ID()))
			require.Equal(t, ua.StatusOK, writable(bob, open.ID()))
		})
	}
}
