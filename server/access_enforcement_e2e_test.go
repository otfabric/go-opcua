// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// enforcement is a server with endpoints of every mode. Its user "alice" has the
// SecurityAdmin and ConfigureAdmin roles and "bob" the Operator role.
type enforcement struct {
	srv *server.Server
	ns  *server.NodeNameSpace
	url string
}

func newEnforcement(t *testing.T, setup func(*enforcement), opts ...server.Option) *enforcement {
	t.Helper()
	p, err := testpki.Get()
	require.NoError(t, err)
	srv, err := server.New(append([]server.Option{
		server.EndPoint("localhost", 0), server.Certificate(p.ServerCert), server.PrivateKey(p.ServerKey),
		server.InsecureNoSecurity(), server.AllowUsernameOnNone(),
		server.EnableSecurity(basic256Sha256, ua.MessageSecurityModeSign), server.EnableSecurity(basic256Sha256, signAndEncrypt),
		// The clients all connect from 127.0.0.1, one source: the share of a
		// source has tests of its own in server/.
		server.WithMaxSessionsPerSource(99), server.WithMaxConnectionsPerSource(999),
		testutil.TrustTestClients(),
		server.EnableAuthMode(ua.UserTokenTypeAnonymous), server.EnableAuthMode(ua.UserTokenTypeUserName),
		server.WithUsernameValidator(func(user, pass string) error {
			if testUsers[user] != pass {
				return errUnknownLogin
			}
			return nil
		}),
		server.WithRoleMapper(func(tok ua.IdentityToken) []*ua.NodeID {
			switch u, _ := tok.(*ua.UserNameIdentityToken); {
			case u != nil && u.UserName == "alice":
				return []*ua.NodeID{ua.RoleSecurityAdmin.NodeID(), ua.RoleConfigureAdmin.NodeID()}
			case u != nil && u.UserName == "bob":
				return []*ua.NodeID{ua.RoleOperator.NodeID()}
			}
			return nil
		}),
	}, opts...)...)
	require.NoError(t, err)
	f := &enforcement{srv: srv, ns: server.NewNodeNameSpace(srv, "urn:test:enforcement")}
	if setup != nil {
		setup(f)
	}
	require.NoError(t, srv.Start(context.Background()))
	cleanup.Register(t, func() { _ = srv.Close() })
	f.url = fmt.Sprintf("opc.tcp://localhost:%d", srv.Port())
	return f
}

// client connects a user, anonymous for "", without security.
func (f *enforcement) client(t *testing.T, user string) *opcua.Client {
	t.Helper()
	return connect(t, f.url, ua.SecurityPolicyURINone, ua.MessageSecurityModeNone, user)
}

// secured connects a user with mode.
func (f *enforcement) secured(t *testing.T, mode ua.MessageSecurityMode, user string) *opcua.Client {
	t.Helper()
	return connect(t, f.url, basic256Sha256, mode, user)
}

// node adds a node of the namespace of the test.
func (f *enforcement) node(name string, class ua.NodeClass) *server.Node {
	return f.ns.AddNode(server.NewNode(ua.NewStringNodeID(f.ns.ID(), name), server.Attributes{
		ua.AttributeIDNodeClass:  server.DataValueFromValue(uint32(class)),
		ua.AttributeIDBrowseName: server.DataValueFromValue(&ua.QualifiedName{NamespaceIndex: f.ns.ID(), Name: name}),
	}, nil, nil))
}

// permit gives n RolePermissions for one role.
func permit(t *testing.T, n *server.Node, role ua.WellKnownRole, p ua.PermissionType) {
	t.Helper()
	require.NoError(t, n.SetAttribute(ua.AttributeIDRolePermissions, &ua.DataValue{Value: ua.MustVariant([]*ua.ExtensionObject{
		ua.NewExtensionObject(&ua.RolePermissionType{RoleID: role.NodeID(), Permissions: p})})}))
}

// restrict gives n AccessRestrictions.
func restrict(t *testing.T, n *server.Node, ar ua.AccessRestrictionType) {
	t.Helper()
	require.NoError(t, n.SetAttribute(ua.AttributeIDAccessRestrictions, server.DataValueFromValue(uint16(ar))))
}
