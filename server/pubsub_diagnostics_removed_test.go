// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// removingController allows every operation. When it is asked about the Read
// of the node armed holds, it calls remove first, once: the component the
// node belongs to is removed between the decision about the Read and the
// Read itself.
type removingController struct {
	server.DefaultAccessController
	armed  atomic.Pointer[ua.NodeID]
	remove func()
}

func (c *removingController) CheckRead(_ context.Context, _ *server.Session, nodeID *ua.NodeID) ua.StatusCode {
	if n := c.armed.Load(); n != nil && n.Equal(nodeID) && c.armed.CompareAndSwap(n, nil) {
		c.remove()
	}
	return ua.StatusOK
}

// TestPubSubDiagnosticsReadWhileRemoved: a Read of a Variable of the
// Diagnostics object of a PubSub component that is removed while the Read is
// decided is Bad_NodeIdUnknown, the result of a Read of a node that does not
// exist (OPC 10000-4 §5.11.2.4, Table 179), and not Bad_UserAccessDenied: the
// node was not refused to the session, it is gone. This is the interleaving of
// TestChaosDiagnostics (chaos/pubsub) that returned Bad_UserAccessDenied; the
// AccessController stands for the moment between the decision and the Read,
// which the server has without one too.
func TestPubSubDiagnosticsReadWhileRemoved(t *testing.T) {
	t.Parallel()
	cfg := pubsub.NewConfiguration(nil, pubsub.UDPConnection("conn", pubsubUDPURL(t), uint16(4)))
	ac := &removingController{}
	srv, surl := testutil.NewTestServer(t, testutil.AdminRoles(), server.WithPubSub(cfg), server.WithAccessController(ac))
	c := testutil.NewTestClient(t, surl)
	rt := srv.PubSub()
	var conn pubsub.ComponentID
	for _, x := range rt.Components() {
		if x.Kind == pubsub.KindConnection && x.Name == "conn" {
			conn = x.ID
		}
	}
	require.NotZero(t, conn)
	removed := make(chan error, 1)
	ac.remove = func() { removed <- rt.RemoveConnection(conn) }

	obj := child(t, c, nid(id.PublishSubscribe), "conn")
	nodes := []*ua.NodeID{
		child(t, c, obj, "Diagnostics", "Counters", "StateError"),
		child(t, c, obj, "Diagnostics", "DiagnosticsLevel"),
		child(t, c, obj, "Diagnostics", "TotalError"),
	}
	for _, n := range nodes {
		require.Equal(t, ua.StatusOK, readDV(t, c, n).Status, "%v before the removal", n)
	}

	ac.armed.Store(nodes[0])
	var rv []*ua.ReadValueID
	for _, n := range nodes {
		rv = append(rv, &ua.ReadValueID{NodeID: n, AttributeID: ua.AttributeIDValue})
	}
	res, err := c.Read(context.Background(), &ua.ReadRequest{NodesToRead: rv})
	require.NoError(t, err)
	select {
	case err := <-removed:
		require.NoError(t, err)
	default:
		t.Fatal("the component was not removed during the Read")
	}
	_, ok := srv.PubSubNodeID(conn)
	require.False(t, ok, "the component has no node")
	require.Len(t, res.Results, len(nodes))
	for i, r := range res.Results {
		require.Equal(t, ua.StatusBadNodeIDUnknown, r.Status, "%v", nodes[i])
	}
}
