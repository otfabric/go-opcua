// SPDX-License-Identifier: MIT

package rolemgmt_test

import (
	"context"
	"fmt"
	"log"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil/examplekit"
	"github.com/otfabric/go-opcua/rolemgmt"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// An administrator gives the user anna the Role Operator at run time, and the
// RolePermissions of the Setpoint let Operators write it.
func Example() {
	passwords := map[string]string{"admin": "correct horse", "anna": "battery staple"} // hashes, in an application
	plant := examplekit.New(
		server.EnableAuthMode(ua.UserTokenTypeUserName),
		server.WithUsernameValidator(func(user, password string) error {
			if want, ok := passwords[user]; !ok || want != password {
				return ua.StatusBadUserAccessDenied
			}
			return nil
		}),
		server.WithRoleManagement(server.RoleManagement{}), // WithRoleSetStore keeps it
	)
	// Somebody has to be an administrator first.
	if err := plant.Server.RoleSet().AddIdentity(ua.RoleSecurityAdmin.NodeID(),
		&ua.IdentityMappingRuleType{CriteriaType: ua.IdentityCriteriaTypeUserName, Criteria: "admin"}); err != nil {
		log.Fatal(err)
	}
	view := ua.PermissionTypeBrowse | ua.PermissionTypeRead
	if err := plant.NS.Node(plant.ID("Setpoint")).SetAttribute(ua.AttributeIDRolePermissions, server.DataValueFromValue([]*ua.ExtensionObject{
		ua.NewExtensionObject(&ua.RolePermissionType{RoleID: ua.RoleAnonymous.NodeID(), Permissions: view}),
		ua.NewExtensionObject(&ua.RolePermissionType{RoleID: ua.RoleOperator.NodeID(), Permissions: view | ua.PermissionTypeWrite}),
	})); err != nil {
		log.Fatal(err)
	}
	plant.Start()
	defer plant.Close()
	ctx := context.Background()

	anna := plant.Connect(opcua.AuthUsername("anna", passwords["anna"]))
	write := func() {
		st, err := anna.WriteNodeValue(ctx, plant.ID("Setpoint"), 65.0)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(st == ua.StatusOK, st == ua.StatusBadUserAccessDenied)
	}
	write()

	admin := plant.Connect(opcua.AuthUsername("admin", passwords["admin"]))
	if err := rolemgmt.New(admin).Role(ua.RoleOperator.NodeID()).AddIdentity(ctx,
		&ua.IdentityMappingRuleType{CriteriaType: ua.IdentityCriteriaTypeUserName, Criteria: "anna"}); err != nil {
		log.Fatal(err)
	}
	// The roles of a session are assigned when it is activated.
	anna = plant.Connect(opcua.AuthUsername("anna", passwords["anna"]))
	write()
	// Output:
	// false true
	// true false
}
