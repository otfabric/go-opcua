// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// The Variables of accessE2ENodeSet have an AccessLevel of CurrentRead and
// CurrentWrite and a WriteMask of DisplayName.
const (
	accessOpen       = 1  // the application's own, no user attributes
	accessClosed     = 2  // the same, UserAccessLevel 1, UserWriteMask 0
	accessRestricted = 3  // the same as accessOpen, writable by the Operator
	accessEncrypted  = 4  // the same as accessOpen, EncryptionRequired
	accessDecl       = 10 // a Mandatory InstanceDeclaration
	accessRunDecl    = 11 // the same, writable by the Operator
	accessType       = 100
	accessObject     = 101
	accessMethod     = 102 // UserExecutable false
)

var accessE2ENodeSet = `<?xml version="1.0" encoding="utf-8"?>
<UANodeSet xmlns="http://opcfoundation.org/UA/2011/03/UANodeSet.xsd">
  <NamespaceUris><Uri>urn:test:access</Uri></NamespaceUris>
  <Aliases>
    <Alias Alias="Organizes">i=35</Alias><Alias Alias="HasModellingRule">i=37</Alias><Alias Alias="HasTypeDefinition">i=40</Alias>
    <Alias Alias="HasSubtype">i=45</Alias><Alias Alias="HasComponent">i=47</Alias>
  </Aliases>
  <UAObjectType NodeId="ns=1;i=100" BrowseName="1:T"><DisplayName>T</DisplayName><References>
    <Reference ReferenceType="HasSubtype" IsForward="false">i=58</Reference></References></UAObjectType>
  <UAObject NodeId="ns=1;i=101" BrowseName="1:o"><DisplayName>o</DisplayName><References>
    <Reference ReferenceType="HasTypeDefinition">ns=1;i=100</Reference><Reference ReferenceType="Organizes" IsForward="false">i=85</Reference></References></UAObject>
  <UAMethod NodeId="ns=1;i=102" BrowseName="1:m" UserExecutable="false"><DisplayName>m</DisplayName><References>
    <Reference ReferenceType="HasComponent" IsForward="false">ns=1;i=101</Reference></References></UAMethod>
` + accessE2EVariables + `
</UANodeSet>`

const accessOperator = `<RolePermissions><RolePermission Permissions="3">i=15644</RolePermission><RolePermission Permissions="3">i=15656</RolePermission><RolePermission Permissions="107">i=15680</RolePermission></RolePermissions>`

var accessE2EVariables = func() string {
	v := func(i int, name, attributes, typ, parent, more string) string {
		return fmt.Sprintf(`<UAVariable NodeId="ns=1;i=%d" BrowseName="1:%s" DataType="i=6" AccessLevel="3" WriteMask="64" %s><DisplayName>v</DisplayName><References>
    <Reference ReferenceType="HasTypeDefinition">i=63</Reference><Reference ReferenceType="HasComponent" IsForward="false">%s</Reference>%s</References>%s
    <Value><Int32 xmlns="http://opcfoundation.org/UA/2008/02/Types.xsd">1</Int32></Value></UAVariable>`, i, name, attributes, parent, typ, more)
	}
	const mandatory = `<Reference ReferenceType="HasModellingRule">i=78</Reference>`
	return v(accessOpen, "Open", "", "", "ns=1;i=101", "") +
		v(accessClosed, "Closed", `UserAccessLevel="1" UserWriteMask="0"`, "", "ns=1;i=101", "") +
		v(accessRestricted, "Restricted", "", "", "ns=1;i=101", accessOperator) +
		v(accessEncrypted, "Encrypted", `AccessRestrictions="2"`, "", "ns=1;i=101", "") +
		v(accessDecl, "Setting", "", mandatory, "ns=1;i=100", "") +
		v(accessRunDecl, "Guarded", "", mandatory, "ns=1;i=100", accessOperator)
}()

type accessE2E struct {
	srv *server.Server
	url string
	ns  uint16
}

// newAccessE2E starts a server with accessE2ENodeSet whose user "operator" has
// the Operator Role and "alice" the AuthenticatedUser Role.
func newAccessE2E(t *testing.T, rbac bool) *accessE2E {
	t.Helper()
	opts := []server.Option{
		server.EndPoint("localhost", 0), server.InsecureNoSecurity(), server.AllowUsernameOnNone(), server.EnableNodeManagement(),
		server.EnableAuthMode(ua.UserTokenTypeAnonymous), server.EnableAuthMode(ua.UserTokenTypeUserName),
		server.WithUsernameValidator(func(string, string) error { return nil }),
		server.WithRoleMapper(func(tok ua.IdentityToken) []*ua.NodeID {
			if u, ok := tok.(*ua.UserNameIdentityToken); ok && u.UserName == "operator" {
				return []*ua.NodeID{ua.RoleAuthenticatedUser.NodeID(), ua.RoleOperator.NodeID(), ua.RoleConfigureAdmin.NodeID()}
			}
			return server.DefaultRoleMapper(tok)
		}),
	}
	if rbac {
		opts = append(opts, server.WithAccessController(server.NewRBACAccessController(nil)))
	}
	srv, err := server.New(opts...)
	require.NoError(t, err)
	require.NoError(t, srv.ImportNodeSetXML([]byte(accessE2ENodeSet)))
	f := &accessE2E{srv: srv}
	for i, ns := range srv.Namespaces() {
		if ns.Name() == "urn:test:access" {
			f.ns = uint16(i)
		}
	}
	require.NoError(t, srv.Start(context.Background()))
	cleanup.Register(t, func() { _ = srv.Close() })
	f.url = srv.Endpoints()[0].EndpointURL
	return f
}

func (f *accessE2E) client(t *testing.T, user string) *opcua.Client {
	t.Helper()
	opts := []opcua.Option{opcua.InsecureNoSecurity(), opcua.AutoReconnect(false)}
	if user != "" {
		opts = append(opts, opcua.AuthUsername(user, "x"), opcua.AuthPolicyID("username_none"))
	}
	c, err := opcua.NewClient(f.url, opts...)
	require.NoError(t, err)
	require.NoError(t, c.Connect(context.Background()))
	cleanup.Register(t, func() { _ = c.Close(context.Background()) })
	return c
}

// read returns an Attribute as the client reads it.
func accessRead(t *testing.T, c *opcua.Client, n *ua.NodeID, attr ua.AttributeID) *ua.DataValue {
	t.Helper()
	resp, err := c.Read(context.Background(), &ua.ReadRequest{NodesToRead: []*ua.ReadValueID{{NodeID: n, AttributeID: attr}}})
	require.NoError(t, err)
	return resp.Results[0]
}

func accessWrite(t *testing.T, c *opcua.Client, n *ua.NodeID, attr ua.AttributeID, v any) ua.StatusCode {
	t.Helper()
	resp, err := c.Write(context.Background(), &ua.WriteRequest{NodesToWrite: []*ua.WriteValue{{
		NodeID: n, AttributeID: attr, Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(v)}}}})
	require.NoError(t, err)
	return resp.Results[0]
}

// checkAdvertised checks that the UserAccessLevel and UserWriteMask the client
// reads are what Write does, and returns whether the Value was written.
func (f *accessE2E) checkAdvertised(t *testing.T, c *opcua.Client, n *ua.NodeID) bool {
	t.Helper()
	level := accessRead(t, c, n, ua.AttributeIDUserAccessLevel)
	require.Equal(t, ua.StatusOK, level.Status)
	can := level.Value.Value().(byte)&byte(ua.AccessLevelTypeCurrentWrite) != 0
	require.Equal(t, can, accessWrite(t, c, n, ua.AttributeIDValue, int32(2)) == ua.StatusOK, "%v", n)
	mask := accessRead(t, c, n, ua.AttributeIDUserWriteMask)
	require.Equal(t, ua.StatusOK, mask.Status)
	display := mask.Value.Value().(uint32)&uint32(ua.AttributeWriteMaskDisplayName) != 0
	require.Equal(t, display, accessWrite(t, c, n, ua.AttributeIDDisplayName, ua.NewLocalizedText("w")) == ua.StatusOK, "%v", n)
	return can
}

// TestImportNodeSet_AccessE2E: what anonymous, authenticated and authorized
// clients may write of the Variables of a NodeSet, and of the Mandatory
// children AddNodes makes of its InstanceDeclarations, and that it is what they
// read.
func TestImportNodeSet_AccessE2E(t *testing.T) {
	t.Parallel()
	for _, rbac := range []bool{false, true} {
		t.Run(fmt.Sprintf("rbac=%v", rbac), func(t *testing.T) {
			f := newAccessE2E(t, rbac)
			node := func(i uint32) *ua.NodeID { return ua.NewNumericNodeID(f.ns, i) }

			// An instance, made by the operator.
			require.NoError(t, f.srv.SetNamespaceDefaults("urn:test:access", server.NamespaceDefaults{RolePermissions: []*ua.RolePermissionType{
				{RoleID: ua.RoleOperator.NodeID(), Permissions: ^ua.PermissionType(0)}}}))
			op := f.client(t, "operator")
			add, err := op.AddNodes(context.Background(), &ua.AddNodesRequest{NodesToAdd: []*ua.AddNodesItem{{
				ParentNodeID: ua.NewExpandedNodeID(node(accessObject), "", 0), ReferenceTypeID: ua.NewNumericNodeID(0, id.HasComponent),
				RequestedNewNodeID: ua.NewTwoByteExpandedNodeID(0), BrowseName: &ua.QualifiedName{NamespaceIndex: f.ns, Name: "instance"},
				NodeClass: ua.NodeClassObject, NodeAttributes: ua.NewExtensionObject(nil),
				TypeDefinition: ua.NewExpandedNodeID(node(accessType), "", 0)}}})
			require.NoError(t, err)
			require.Equal(t, ua.StatusOK, add.Results[0].StatusCode)
			refs, err := op.Node(add.Results[0].AddedNodeID).References(context.Background(), id.HasComponent, ua.BrowseDirectionForward, ua.NodeClassVariable, true)
			require.NoError(t, err)
			require.Len(t, refs, 2)
			require.NoError(t, f.srv.SetNamespaceDefaults("urn:test:access", server.NamespaceDefaults{}))

			for _, user := range []string{"", "alice", "operator"} {
				c := f.client(t, user)
				require.True(t, f.checkAdvertised(t, c, node(accessOpen)), user)
				require.False(t, f.checkAdvertised(t, c, node(accessClosed)), user)
				// Without the RBACAccessController the imported Variable with
				// RolePermissions is closed until the application opens it.
				require.Equal(t, rbac && user == "operator", f.checkAdvertised(t, c, node(accessRestricted)), user)
				// AccessRestrictions are those of the channel.
				require.Equal(t, ua.StatusBadSecurityModeInsufficient, accessWrite(t, c, node(accessEncrypted), ua.AttributeIDValue, int32(2)), user)
				// The InstanceDeclarations, and what AddNodes made of them.
				require.False(t, f.checkAdvertised(t, c, node(accessDecl)), user)
				require.False(t, f.checkAdvertised(t, c, node(accessRunDecl)), user)
				for _, r := range refs {
					require.False(t, f.checkAdvertised(t, c, r.NodeID.NodeID), "%s %s", user, r.BrowseName.Name)
				}

				require.Equal(t, false, accessRead(t, c, node(accessMethod), ua.AttributeIDUserExecutable).Value.Value())
				res, err := c.Call(context.Background(), &ua.CallMethodRequest{ObjectID: node(accessObject), MethodID: node(accessMethod)})
				require.NoError(t, err)
				require.Equal(t, ua.StatusBadUserAccessDenied, res.StatusCode, user)
			}

			// The application opens a child: the permissions of its
			// declaration apply to it.
			for _, r := range refs {
				require.NoError(t, f.srv.Node(r.NodeID.NodeID).SetAttribute(ua.AttributeIDUserAccessLevel, server.DataValueFromValue(byte(3))))
				for _, user := range []string{"", "alice", "operator"} {
					want := r.BrowseName.Name == "Setting" || user == "operator"
					require.Equal(t, want, f.checkAdvertised(t, f.client(t, user), r.NodeID.NodeID), "%s %s", user, r.BrowseName.Name)
				}
			}
		})
	}
}
