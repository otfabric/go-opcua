// SPDX-License-Identifier: MIT

// Package testutil provides test server and client helpers for OPC UA unit tests.
package testutil

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uacp"
)

// NewTestServer starts a server with a None / anonymous opc.tcp endpoint on
// localhost and returns its URL. The server binds port 0 itself: a port
// chosen before the server binds it can be taken in between by a test
// running in parallel.
func NewTestServer(t *testing.T, opts ...server.Option) (*server.Server, string) {
	t.Helper()
	defaults := []server.Option{
		server.EndPoint("localhost", 0),
		server.InsecureNoSecurity(),
		server.EnableAuthMode(ua.UserTokenTypeAnonymous),
	}
	all := append(defaults, opts...)
	srv, err := server.New(append([]server.Option{server.InsecureNoSecurity()}, all...)...)
	if err != nil {
		t.Fatalf("testutil: new server: %v", err)
	}
	ctx := context.Background()
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("testutil: start server: %v", err)
	}
	cleanup.Register(t, func() { _ = srv.Close() })
	return srv, fmt.Sprintf("opc.tcp://localhost:%d", srv.Port())
}

// AdminRoles is the option of a server whose sessions are all administrators:
// they have the Roles that the RolePermissions of namespace 0 grant the
// administration (OPC 10000-6 Annex F.3).
func AdminRoles() server.Option {
	return server.WithRoleMapper(func(ua.IdentityToken) []*ua.NodeID {
		return []*ua.NodeID{
			ua.RoleConfigureAdmin.NodeID(), ua.RoleSecurityAdmin.NodeID(),
			ua.RoleSecurityKeyServerAdmin.NodeID(), ua.RoleSecurityKeyServerPush.NodeID(),
		}
	})
}

// UserServer are the options of a server without security that takes every
// user name and password. A subscription of a user can be transferred without
// security, that of an anonymous client cannot (OPC 10000-4 §5.14.7.1).
func UserServer() []server.Option {
	return []server.Option{
		server.EnableAuthMode(ua.UserTokenTypeUserName),
		server.AllowUsernameOnNone(),
		server.WithUsernameValidator(func(_, _ string) error { return nil }),
	}
}

// AsUser are the options of a client of a [UserServer].
func AsUser(name string) []opcua.Option {
	return []opcua.Option{opcua.AuthUsername(name, "secret")}
}

func NewTestClient(t *testing.T, url string) *opcua.Client {
	t.Helper()
	return NewTestClientWithACK(t, url, defaultACK())
}

// NewTestUserClient is NewTestClient for the user name of a [UserServer].
func NewTestUserClient(t *testing.T, url, name string) *opcua.Client {
	t.Helper()
	return NewTestClientWithACK(t, url, defaultACK(), AsUser(name)...)
}

func defaultACK() *uacp.Acknowledge {
	return &uacp.Acknowledge{
		ReceiveBufSize: uacp.DefaultReceiveBufSize,
		SendBufSize:    uacp.DefaultSendBufSize,
		MaxChunkCount:  0,
		MaxMessageSize: 0,
	}
}

// NewTestClientWithACK connects a client using the given UACP buffer parameters.
// A small ReceiveBufSize forces the server to split large responses across
// multiple chunks, which is useful for exercising the chunking paths.
func NewTestClientWithACK(t *testing.T, url string, ack *uacp.Acknowledge, opts ...opcua.Option) *opcua.Client {
	t.Helper()
	ctx := context.Background()
	c, err := opcua.NewClient(url, append([]opcua.Option{
		opcua.InsecureNoSecurity(),
		opcua.DialTimeout(30 * time.Second),    // allow time for server to accept under load (e.g. race detector)
		opcua.RequestTimeout(30 * time.Second), // allow handshake to complete under load
		opcua.Dialer(&uacp.Dialer{
			Dialer:    &net.Dialer{},
			ClientACK: ack,
		}),
	}, opts...)...)
	if err != nil {
		t.Fatalf("testutil: new client: %v", err)
	}
	if err := c.Connect(ctx); err != nil {
		t.Fatalf("testutil: connect: %v", err)
	}
	cleanup.Register(t, func() { _ = c.Close(ctx) })
	return c
}

func AddTestNodes(t *testing.T, srv *server.Server) *server.NodeNameSpace {
	t.Helper()
	root, err := srv.Namespace(0)
	if err != nil {
		t.Fatalf("testutil: namespace 0: %v", err)
	}
	rootObj := root.Objects()
	ns := server.NewNodeNameSpace(srv, "TestNodes")
	obj := ns.Objects()
	rootObj.AddRef(obj, id.HasComponent, true)
	v1 := ns.AddNewVariableStringNode("IntVar", int32(42))
	obj.AddRef(v1, id.HasComponent, true)
	v2 := ns.AddNewVariableStringNode("FloatVar", float64(3.14))
	obj.AddRef(v2, id.HasComponent, true)
	v3 := ns.AddNewVariableStringNode("StringVar", "hello")
	obj.AddRef(v3, id.HasComponent, true)
	return ns
}
