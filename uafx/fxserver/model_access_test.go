// SPDX-License-Identifier: MIT

package fxserver_test

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/nodeset"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx/fxserver"
	"github.com/otfabric/go-opcua/uafx/internal/model"
)

// TestModelVariablesNotWritable: the Variables of the UAFX models that have
// CurrentWrite in their AccessLevel are declarations of capabilities, status and
// configuration, whose access and constraints are the runtime's and not the
// NodeSet's. No client writes one, nor a Mandatory child that AddNodes makes of
// one, whoever its user is.
func TestModelVariablesNotWritable(t *testing.T) {
	t.Parallel()
	for _, rbac := range []bool{false, true} {
		t.Run(fmt.Sprintf("rbac=%v", rbac), func(t *testing.T) {
			opts := []server.Option{
				server.EnableNodeManagement(), server.AllowUsernameOnNone(), server.EnableAuthMode(ua.UserTokenTypeUserName),
				server.WithUsernameValidator(func(string, string) error { return nil }),
				server.WithRoleMapper(func(tok ua.IdentityToken) []*ua.NodeID {
					if u, ok := tok.(*ua.UserNameIdentityToken); ok && u.UserName == "admin" {
						return []*ua.NodeID{ua.RoleConfigureAdmin.NodeID(), ua.RoleSecurityAdmin.NodeID(), ua.RoleOperator.NodeID()}
					}
					return server.DefaultRoleMapper(tok)
				}),
			}
			if rbac {
				opts = append(opts, server.WithAccessController(server.NewRBACAccessController(nil)))
			}
			srv := newServer(t, opts...)
			ns, err := fxserver.AddModel(srv, fxserver.ModelAC, fxserver.ModelCM)
			require.NoError(t, err)
			require.NoError(t, srv.SetNamespaceDefaults(appURI, server.NamespaceDefaults{RolePermissions: []*ua.RolePermissionType{
				{RoleID: ua.RoleOperator.NodeID(), Permissions: ^ua.PermissionType(0)}}}))
			start(t, srv)
			ctx := context.Background()
			client := func(user string) *opcua.Client {
				o := []opcua.Option{opcua.InsecureNoSecurity()}
				if user != "" {
					o = append(o, opcua.AuthUsername(user, "x"), opcua.AuthPolicyID("username_none"))
				}
				c, err := opcua.NewClient(fmt.Sprintf("opc.tcp://localhost:%d", srv.Port()), o...)
				require.NoError(t, err)
				require.NoError(t, c.Connect(ctx))
				cleanup.Register(t, func() { _ = c.Close(ctx) })
				return c
			}
			clients := map[string]*opcua.Client{"": client(""), "user": client("user"), "admin": client("admin")}
			refused := func(n *ua.NodeID) {
				t.Helper()
				require.Zero(t, userAccess(t, srv, n)&byte(ua.AccessLevelTypeCurrentWrite), n)
				for user, c := range clients {
					res, err := c.Write(ctx, &ua.WriteRequest{NodesToWrite: []*ua.WriteValue{{NodeID: n, AttributeID: ua.AttributeIDValue,
						Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant("x")}}}})
					require.NoError(t, err)
					require.Contains(t, []ua.StatusCode{ua.StatusBadUserAccessDenied, ua.StatusBadNotWritable}, res.Results[0], "%s %s", user, n)
				}
			}

			// The declarations.
			writable, types := 0, map[string]*ua.NodeID{}
			for idx, data := range map[uint16][]byte{ns.AC: model.AC, ns.CM: model.CM} {
				set, err := nodeset.Parse(data)
				require.NoError(t, err)
				for _, x := range set.Nodes {
					nid, err := ua.ParseNodeID(x.NodeID)
					require.NoError(t, err)
					nid = ua.NewNumericNodeID(idx, nid.IntID())
					switch {
					case x.Class == nodeset.ObjectType && !x.IsAbstract:
						types[fmt.Sprintf("%d:%s", idx, x.BrowseName)] = nid
					case x.Class == nodeset.Variable && x.AccessLevel&uint32(ua.AccessLevelTypeCurrentWrite) != 0:
						require.False(t, x.HasUserAccessLevel, x.NodeID)
						writable++
						refused(nid)
					}
				}
			}
			require.Equal(t, 306, writable)

			// The children of their instances.
			folder := server.NewFolderNode(ua.NewStringNodeID(1, "instances"), "instances")
			app, err := srv.Namespace(1)
			require.NoError(t, err)
			app.AddNode(folder)
			app.Objects().AddReference(folder, ua.NewNumericNodeID(0, id.Organizes), true)
			children := 0
			var below func(n *ua.NodeID)
			below = func(n *ua.NodeID) {
				node := srv.Node(n)
				refs, err := clients["admin"].Node(n).References(ctx, id.HierarchicalReferences, ua.BrowseDirectionForward, ua.NodeClassAll, true)
				require.NoError(t, err)
				if node.NodeClass() == ua.NodeClassVariable {
					children++
					refused(n)
				}
				for _, r := range refs {
					if r.NodeID.NodeID.Namespace() == 1 {
						below(r.NodeID.NodeID)
					}
				}
			}
			for name, typ := range types {
				nid := ua.NewStringNodeID(1, "i:"+name)
				res, err := clients["admin"].AddNodes(ctx, &ua.AddNodesRequest{NodesToAdd: []*ua.AddNodesItem{{
					ParentNodeID: ua.NewExpandedNodeID(folder.ID(), "", 0), ReferenceTypeID: ua.NewNumericNodeID(0, id.Organizes),
					RequestedNewNodeID: ua.NewExpandedNodeID(nid, "", 0), BrowseName: &ua.QualifiedName{NamespaceIndex: 1, Name: name},
					NodeClass: ua.NodeClassObject, NodeAttributes: ua.NewExtensionObject(nil), TypeDefinition: ua.NewExpandedNodeID(typ, "", 0)}}})
				require.NoError(t, err)
				require.Equal(t, ua.StatusOK, res.Results[0].StatusCode, name)
				below(nid)
			}
			require.Greater(t, children, 20)
		})
	}
}

func userAccess(t *testing.T, srv *server.Server, n *ua.NodeID) byte {
	t.Helper()
	a, err := srv.Node(n).Attribute(ua.AttributeIDUserAccessLevel)
	require.NoError(t, err)
	v, ok := a.Value.Value.Value().(byte)
	require.True(t, ok)
	return v
}
