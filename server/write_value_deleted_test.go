// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// deletingController allows everything; when it is asked about the NodeId of
// victim it deletes the Node from ns, once.
type deletingController struct {
	server.DefaultAccessController
	ns     *server.NodeNameSpace
	victim *ua.NodeID
}

func (c *deletingController) delete(n *ua.NodeID) {
	if c.victim != nil && n.Equal(c.victim) {
		c.victim = nil
		_ = c.ns.DeleteNode(n)
	}
}

func (c *deletingController) CheckRead(_ context.Context, _ *server.Session, n *ua.NodeID) ua.StatusCode {
	c.delete(n)
	return ua.StatusOK
}

func (c *deletingController) CheckWrite(_ context.Context, _ *server.Session, n *ua.NodeID) ua.StatusCode {
	c.delete(n)
	return ua.StatusOK
}

// TestValueOfNodeDeletedWhileDecided: WriteValue, UpdateValue and ReadValue
// of a Variable that is deleted while the AccessController is asked about it
// are Bad_NodeIdUnknown, as the Write and Read services are, and write
// nothing.
func TestValueOfNodeDeletedWhileDecided(t *testing.T) {
	t.Parallel()
	ac := &deletingController{}
	b := newBridgeServer(t, server.WithAccessController(ac))
	ac.ns = server.NewNodeNameSpace(b.srv, "value-deleted")
	add := func(name string) *server.Node {
		n := ac.ns.AddNewVariableStringNode(name, 1.0)
		lvl := byte(ua.AccessLevelTypeCurrentRead | ua.AccessLevelTypeCurrentWrite)
		require.NoError(t, n.SetAttribute(ua.AttributeIDAccessLevel, server.DataValueFromValue(lvl)))
		require.NoError(t, n.SetAttribute(ua.AttributeIDUserAccessLevel, server.DataValueFromValue(lvl)))
		return n
	}

	w := add("written")
	ac.victim = w.ID()
	require.Equal(t, ua.StatusBadNodeIDUnknown, b.call(t, func(ctx context.Context) ua.StatusCode {
		return b.srv.WriteValue(ctx, w.ID(), ua.MustVariant(2.0))
	}))
	require.Equal(t, 1.0, w.Value().Value.Value(), "not written")

	u := add("updated")
	ac.victim = u.ID()
	called := false
	require.Equal(t, ua.StatusBadNodeIDUnknown, b.call(t, func(ctx context.Context) ua.StatusCode {
		return b.srv.UpdateValue(ctx, u.ID(), func(*ua.Variant) (*ua.Variant, ua.StatusCode) { called = true; return ua.MustVariant(2.0), ua.StatusOK })
	}))
	require.False(t, called)
	require.Equal(t, 1.0, u.Value().Value.Value(), "not written")

	r := add("read")
	ac.victim = r.ID()
	require.Equal(t, ua.StatusBadNodeIDUnknown, b.call(t, func(ctx context.Context) ua.StatusCode {
		dv, st := b.srv.ReadValue(ctx, r.ID())
		require.Nil(t, dv)
		return st
	}))
}
