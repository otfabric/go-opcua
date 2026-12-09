// SPDX-License-Identifier: MIT

package opcua_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// TestTransportWSSJSONOneWebSocket checks that a wss-uajson session uses one
// WebSocket: the session, its subscription, the Publish requests that wait
// at the server and the other services. When the WebSocket is lost the
// client opens one new WebSocket, activates the same session on it, and the
// subscription goes on.
func TestTransportWSSJSONOneWebSocket(t *testing.T) {
	t.Parallel()
	proxy := testutil.NewChaosProxy(t, "", 1)
	srv, _ := testutil.NewTransportTestServer(t,
		server.EnableUAJSON(),
		server.WebSocketEndPoint("localhost", proxy.Port()),
		server.ListenWebSocketOn("localhost:0"),
	)
	proxy.SetBackend(srv.WebSocketAddr().String())
	f := testutil.AddFixture(t, srv)
	url := fmt.Sprintf("opc.wss://localhost:%d", proxy.Port())
	c := testutil.NewTransportTestClient(t, url,
		opcua.TransportProfile(ua.TransportProfileWSSJSON),
		opcua.AutoReconnect(true),
		opcua.ReconnectInterval(50*time.Millisecond),
	)
	ctx := context.Background()

	write := func(v int32) error {
		res, err := c.Write(ctx, &ua.WriteRequest{NodesToWrite: []*ua.WriteValue{{
			NodeID: f.Int32, AttributeID: ua.AttributeIDValue,
			Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(v)},
		}}})
		if err != nil {
			return err
		}
		if res.Results[0] != ua.StatusOK {
			return res.Results[0]
		}
		return nil
	}
	notifs := make(chan *opcua.PublishNotificationData, 64)
	sub, err := c.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: 20 * time.Millisecond}, notifs)
	require.NoError(t, err)
	_, err = sub.Monitor(ctx, ua.TimestampsToReturnBoth, opcua.NewMonitoredItemCreateRequestWithDefaults(f.Int32, ua.AttributeIDValue, 1))
	require.NoError(t, err)
	waitValue := func(want int32) {
		t.Helper()
		deadline := time.After(30 * time.Second)
		for {
			select {
			case n := <-notifs:
				if n.Error != nil {
					continue // the loss of the WebSocket
				}
				dc, ok := n.Value.(*ua.DataChangeNotification)
				if !ok {
					continue
				}
				for _, item := range dc.MonitoredItems {
					if item.Value.Value.Value() == want {
						return
					}
				}
			case <-deadline:
				t.Fatalf("no data change to %d", want)
			}
		}
	}

	require.NoError(t, write(1))
	waitValue(1)
	_, err = sub.ModifySubscription(ctx, opcua.SubscriptionParameters{Interval: 25 * time.Millisecond})
	require.NoError(t, err)
	_, err = c.Node(f.Int32).Value(ctx)
	require.NoError(t, err)
	require.EqualValues(t, 1, proxy.Accepted(), "one WebSocket for the session")

	session := c.Session().SessionID()
	proxy.DropAll()
	// The requests that were waiting fail and are not sent again; the next
	// ones succeed once the client has recovered.
	require.Eventually(t, func() bool { return write(2) == nil }, time.Minute, 10*time.Millisecond)
	waitValue(2)
	require.EqualValues(t, 2, proxy.Accepted(), "one new WebSocket")
	require.Equal(t, session.String(), c.Session().SessionID().String(), "the session was activated on it")
}
