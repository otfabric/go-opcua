// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testhook"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// TestRestart: a server that was closed and is started again serves clients over
// all its transports: continuation points, and the data changes of Subscriptions.
func TestRestart(t *testing.T) {
	t.Parallel()
	srv, err := server.New(server.EndPoint("localhost", 0), server.HTTPSEndPoint("localhost", 0), server.WebSocketEndPoint("localhost", 0),
		server.TLSConfig(testutil.TLS(t).ServerConfig()), server.InsecureNoSecurity(), server.EnableAuthMode(ua.UserTokenTypeAnonymous))
	require.NoError(t, err)
	ns := server.NewNodeNameSpace(srv, "urn:e2e:restart")
	v := ns.AddNewVariableStringNode("v", int32(0))
	ns.Objects().AddRef(v, id.HasComponent, true)
	cleanup.Register(t, func() { _ = srv.Close() })

	var urls []string
	for run := range int32(3) {
		require.NoError(t, srv.Start(context.Background()))
		if run == 0 {
			urls = srv.URLs()
			require.Len(t, urls, 3)
		}
		require.Equal(t, urls, srv.URLs())
		for _, url := range urls {
			use := func() {
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()
				c, err := opcua.NewClient(url, opcua.TLSConfig(testutil.TLS(t).ClientConfig()), opcua.InsecureNoSecurity(), opcua.AutoReconnect(false))
				require.NoError(t, err)
				require.NoError(t, c.Connect(ctx), url)
				defer func() { _ = c.Close(context.Background()) }()

				r, err := c.Browse(ctx, &ua.BrowseRequest{RequestedMaxReferencesPerNode: 1, NodesToBrowse: []*ua.BrowseDescription{{
					NodeID: ua.NewNumericNodeID(0, id.Server), BrowseDirection: ua.BrowseDirectionForward,
					ReferenceTypeID: ua.NewNumericNodeID(0, id.References), IncludeSubtypes: true, ResultMask: uint32(ua.BrowseResultMaskAll)}}})
				require.NoError(t, err)
				require.Equal(t, ua.StatusOK, r.Results[0].StatusCode)
				require.NotEmpty(t, r.Results[0].ContinuationPoint)
				n, err := c.BrowseNext(ctx, &ua.BrowseNextRequest{ContinuationPoints: [][]byte{r.Results[0].ContinuationPoint}})
				require.NoError(t, err)
				require.Equal(t, ua.StatusOK, n.Results[0].StatusCode)
				require.Len(t, n.Results[0].References, 1)

				notify := make(chan *opcua.PublishNotificationData, 16)
				sub, err := c.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: 10 * time.Millisecond}, notify)
				require.NoError(t, err)
				res, err := sub.Monitor(ctx, ua.TimestampsToReturnBoth, &ua.MonitoredItemCreateRequest{
					ItemToMonitor:       &ua.ReadValueID{NodeID: v.ID(), AttributeID: ua.AttributeIDValue},
					MonitoringMode:      ua.MonitoringModeReporting,
					RequestedParameters: &ua.MonitoringParameters{ClientHandle: 1, QueueSize: 1},
				})
				require.NoError(t, err)
				require.Equal(t, ua.StatusOK, res.Results[0].StatusCode)
				value := func() int32 {
					t.Helper()
					for {
						select {
						case msg := <-notify:
							require.NoError(t, msg.Error)
							if d, ok := msg.Value.(*ua.DataChangeNotification); ok && len(d.MonitoredItems) > 0 {
								return d.MonitoredItems[0].Value.Value.Value().(int32)
							}
						case <-ctx.Done():
							t.Fatal("no data change")
						}
					}
				}
				before := value()
				require.NoError(t, v.SetAttribute(ua.AttributeIDValue, server.DataValueFromValue(before+1)))
				srv.ChangeNotification(v.ID())
				require.Equal(t, before+1, value())
			}
			use()
		}
		require.NoError(t, srv.Close())
		require.Equal(t, testhook.ServerResources{}, testhook.ServerResourcesOf(srv))
	}
}
