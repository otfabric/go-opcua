// SPDX-License-Identifier: MIT

package opcua_test

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uacp"
	"github.com/stretchr/testify/require"
)

// TestServerWithoutTypeNodes: the ConformanceUnit Base Info Client Type
// Pre-Knowledge of OPC 10000-7, "The Client shall interoperate with Servers
// that do not expose OPC UA Types in AddressSpace". The server here has had
// every ObjectType, VariableType, DataType and ReferenceType Node of
// namespace 0 deleted. The client needs none of them: it knows the types of
// namespace 0 (the DataTypes of OPC 10000-5 with their encodings) from the
// generated code, with or without
// DynamicTypeDecoding. It connects, reads and decodes the ServerStatus and a
// Range, writes a Range, browses, follows the HasTypeDefinition of a Node to
// the NodeId of its type and receives the data changes of a Subscription.
func TestServerWithoutTypeNodes(t *testing.T) {
	t.Parallel()
	srv, url := testutil.NewTestServer(t)
	ns := server.NewNodeNameSpace(srv, "urn:test:no-types")
	ns0, err := srv.Namespace(0)
	require.NoError(t, err)
	ns0.Objects().AddRef(ns.Objects(), id.HasComponent, true)
	rng := ns.AddNewVariableStringNode("Range", ua.NewExtensionObject(&ua.Range{Low: 1, High: 2}))
	ns.Objects().AddRef(rng, id.HasComponent, true)
	counter := ns.AddNewVariableStringNode("Counter", int32(0))
	ns.Objects().AddRef(counter, id.HasComponent, true)

	nodes, ok := ns0.(interface{ Nodes() []*server.Node })
	require.True(t, ok, "namespace 0 lists its Nodes")
	types := 0
	for _, n := range nodes.Nodes() {
		if isTypeNodeClass(n.NodeClass()) {
			require.Equal(t, ua.StatusGood, ns0.(*server.NodeNameSpace).DeleteNode(n.ID()))
			types++
		}
	}
	require.Greater(t, types, 500, "namespace 0 had its types")

	for _, dynamic := range []bool{false, true} {
		t.Run(map[bool]string{false: "compiled types", true: "DynamicTypeDecoding"}[dynamic], func(t *testing.T) {
			ctx := context.Background()
			c, err := opcua.NewClient(url,
				opcua.InsecureNoSecurity(),
				opcua.DialTimeout(30*time.Second),
				opcua.RequestTimeout(30*time.Second),
				opcua.Dialer(&uacp.Dialer{Dialer: &net.Dialer{}, ClientACK: uacp.DefaultClientACK}),
				opcua.DynamicTypeDecoding(dynamic),
			)
			require.NoError(t, err)
			require.NoError(t, c.Connect(ctx))
			cleanup.Register(t, func() { _ = c.Close(ctx) })

			// The server exposes no type: neither a DataType nor an
			// ObjectType nor a ReferenceType can be read.
			missing, err := c.ReadValues(ctx,
				ua.NewNumericNodeID(0, id.ServerStatusDataType),
				ua.NewNumericNodeID(0, id.ServerType),
				ua.NewNumericNodeID(0, id.HasComponent),
			)
			require.NoError(t, err)
			for i, dv := range missing {
				require.Equal(t, ua.StatusBadNodeIDUnknown, dv.Status, i)
			}

			dv, err := c.ReadValue(ctx, ua.NewNumericNodeID(0, id.ServerServerStatus))
			require.NoError(t, err)
			require.Equal(t, ua.StatusOK, dv.Status)
			eo, ok := dv.Value.Value().(*ua.ExtensionObject)
			require.True(t, ok, "%T", dv.Value.Value())
			status, ok := eo.Value.(*ua.ServerStatusDataType)
			require.True(t, ok, "%T", eo.Value)
			require.Equal(t, ua.ServerStateRunning, status.State)
			require.NotNil(t, status.BuildInfo)

			st, err := c.WriteNodeValue(ctx, rng.ID(), ua.NewExtensionObject(&ua.Range{Low: 3, High: 4}))
			require.NoError(t, err)
			require.Equal(t, ua.StatusOK, st)
			dv, err = c.ReadValue(ctx, rng.ID())
			require.NoError(t, err)
			require.Equal(t, ua.StatusOK, dv.Status)
			require.Equal(t, &ua.Range{Low: 3, High: 4}, dv.Value.Value().(*ua.ExtensionObject).Value)

			refs, err := c.Browse(ctx, &ua.BrowseRequest{NodesToBrowse: []*ua.BrowseDescription{{
				NodeID:          ns.Objects().ID(),
				BrowseDirection: ua.BrowseDirectionForward,
				ReferenceTypeID: ua.NewNumericNodeID(0, id.HasComponent),
				ResultMask:      uint32(ua.BrowseResultMaskAll),
			}}})
			require.NoError(t, err)
			require.Equal(t, ua.StatusOK, refs.Results[0].StatusCode)
			names := map[string]bool{}
			for _, r := range refs.Results[0].References {
				names[r.BrowseName.Name] = true
			}
			require.True(t, names["Range"] && names["Counter"], "%v", names)

			td, err := c.Node(ua.NewNumericNodeID(0, id.Server)).TypeDefinition(ctx)
			require.NoError(t, err)
			require.Equal(t, ua.NewNumericNodeID(0, id.ServerType).String(), td.String(), "the NodeId of a type the server does not expose")

			notifs := make(chan *opcua.PublishNotificationData, 8)
			sub, err := c.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: 20 * time.Millisecond}, notifs)
			require.NoError(t, err)
			cleanup.Register(t, func() { _ = sub.Cancel(ctx) })
			res, err := sub.Monitor(ctx, ua.TimestampsToReturnBoth, opcua.NewMonitoredItemCreateRequestWithDefaults(counter.ID(), ua.AttributeIDValue, 1))
			require.NoError(t, err)
			require.Equal(t, ua.StatusOK, res.Results[0].StatusCode)
			select {
			case n := <-notifs:
				require.NoError(t, n.Error)
				dc, ok := n.Value.(*ua.DataChangeNotification)
				require.True(t, ok, "%T", n.Value)
				require.Equal(t, int32(0), dc.MonitoredItems[0].Value.Value.Value())
			case <-time.After(30 * time.Second):
				t.Fatal("no data change")
			}
		})
	}
}

// isTypeNodeClass reports whether c is the NodeClass of a type Node.
func isTypeNodeClass(c ua.NodeClass) bool {
	return c == ua.NodeClassObjectType || c == ua.NodeClassVariableType || c == ua.NodeClassDataType || c == ua.NodeClassReferenceType
}
