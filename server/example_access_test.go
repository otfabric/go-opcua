// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"fmt"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// An application whose authorizer decided alone who configures PubSub: the
// users need the Role ConfigureAdmin as well, which the RolePermissions of the
// Methods name. The authorizer still decides about the calls of those who have it.
func ExampleWithRoleMapper() {
	engineers := map[string]bool{"anna": true}
	user := func(tok ua.IdentityToken) string {
		if u, ok := tok.(*ua.UserNameIdentityToken); ok {
			return u.UserName
		}
		return ""
	}
	srv, err := server.New(
		server.EndPoint("localhost", 0),
		server.InsecureNoSecurity(),
		server.WithPubSub(nil),
		server.WithRoleMapper(func(tok ua.IdentityToken) []*ua.NodeID {
			roles := server.DefaultRoleMapper(tok)
			if engineers[user(tok)] {
				roles = append(roles, ua.RoleConfigureAdmin.NodeID())
			}
			return roles
		}),
		server.WithPubSubAuthorizer(func(_ context.Context, c *server.MethodCaller, _ string) ua.StatusCode {
			if !engineers[user(c.Identity)] {
				return ua.StatusBadUserAccessDenied
			}
			return ua.StatusOK
		}),
	)
	fmt.Println(srv != nil, err)
	// Output: true <nil>
}

// A Role of the application with the privileges of ConfigureAdmin on the Methods
// that it needs: their RolePermissions, with one entry more.
func ExampleNode_SetAttribute_rolePermissions() {
	srv, err := server.New(server.EndPoint("localhost", 0), server.InsecureNoSecurity(), server.WithRoleManagement(server.RoleManagement{}))
	if err != nil {
		fmt.Println(err)
		return
	}
	commissioner, err := srv.RoleSet().AddRole("Commissioner", "")
	if err != nil {
		fmt.Println(err)
		return
	}
	// Who has it: here a user, or a RoleMapper that returns the NodeId.
	if err := srv.RoleSet().AddIdentity(commissioner, &ua.IdentityMappingRuleType{CriteriaType: ua.IdentityCriteriaTypeUserName, Criteria: "anna"}); err != nil {
		fmt.Println(err)
		return
	}
	for _, nid := range []uint32{id.PublishSubscribe, id.PublishSubscribeAddConnection, id.PublishSubscribeRemoveConnection} {
		n := srv.Node(ua.NewNumericNodeID(0, nid))
		var perms []*ua.ExtensionObject // an Object without RolePermissions needs none
		if av, err := n.Attribute(ua.AttributeIDRolePermissions); err == nil {
			perms = append(perms, av.Value.Value.Value().([]*ua.ExtensionObject)...)
		}
		if len(perms) == 0 {
			continue
		}
		perms = append(perms, ua.NewExtensionObject(&ua.RolePermissionType{
			RoleID:      commissioner,
			Permissions: ua.PermissionTypeBrowse | ua.PermissionTypeCall,
		}))
		if err := n.SetAttribute(ua.AttributeIDRolePermissions, server.DataValueFromValue(perms)); err != nil {
			fmt.Println(err)
			return
		}
	}
	fmt.Println("ok")
	// Output: ok
}

// The nodes of a namespace that have no RolePermissions of their own.
func ExampleServer_SetNamespaceDefaults() {
	srv, err := server.New(server.EndPoint("localhost", 0), server.InsecureNoSecurity())
	if err != nil {
		fmt.Println(err)
		return
	}
	server.NewNodeNameSpace(srv, "urn:example:machine")
	view := ua.PermissionTypeBrowse | ua.PermissionTypeRead
	fmt.Println(srv.SetNamespaceDefaults("urn:example:machine", server.NamespaceDefaults{
		RolePermissions: []*ua.RolePermissionType{
			{RoleID: ua.RoleAnonymous.NodeID(), Permissions: view},
			{RoleID: ua.RoleOperator.NodeID(), Permissions: view | ua.PermissionTypeWrite | ua.PermissionTypeCall},
			{RoleID: ua.RoleConfigureAdmin.NodeID(), Permissions: view | ua.PermissionTypeReadRolePermissions | ua.PermissionTypeWriteRolePermissions},
		},
	}))
	// Output: <nil>
}
