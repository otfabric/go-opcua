// SPDX-License-Identifier: MIT

package opcua_test

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uacp"
	"github.com/stretchr/testify/require"
)

// TestRepublishOnLiveSequenceGap: the ConformanceUnit Subscription Client
// Republish of OPC 10000-7, "Evaluate the sequence number in Notifications to
// detect lost Notifications. Use Republish to request missing Notifications".
// In a live session the client never receives the NotificationMessage with
// the value 1: the Publish response that carries it is dropped on its way to
// the publish loop. The next NotificationMessage shows the gap, the client
// asks the server for the missing one with Republish (OPC 10000-4 §5.14.6)
// and delivers the values in order.
//
// Not parallel: the hook is global while it is installed.
func TestRepublishOnLiveSequenceGap(t *testing.T) {
	srv, url := testutil.NewTestServer(t)
	ns := testutil.AddTestNodes(t, srv)
	counter := &requestCounter{}
	ctx := context.Background()
	c, err := opcua.NewClient(url,
		opcua.InsecureNoSecurity(),
		opcua.DialTimeout(30*time.Second),
		opcua.RequestTimeout(30*time.Second),
		opcua.Dialer(&uacp.Dialer{Dialer: &net.Dialer{}, ClientACK: uacp.DefaultClientACK}),
		opcua.WithMetrics(counter),
	)
	require.NoError(t, err)
	require.NoError(t, c.Connect(ctx))
	cleanup.Register(t, func() { _ = c.Close(ctx) })
	node := ua.NewStringNodeID(ns.ID(), "IntVar")
	write := func(v int32) {
		t.Helper()
		st, err := c.WriteNodeValue(ctx, node, v)
		require.NoError(t, err)
		require.Equal(t, ua.StatusOK, st)
	}
	write(0)

	value := func(res *ua.PublishResponse) (int32, bool) {
		if res == nil || res.NotificationMessage == nil {
			return 0, false
		}
		for _, d := range res.NotificationMessage.NotificationData {
			if dc, ok := d.Value.(*ua.DataChangeNotification); ok && len(dc.MonitoredItems) > 0 {
				v, ok := dc.MonitoredItems[0].Value.Value.Value().(int32)
				return v, ok
			}
		}
		return 0, false
	}
	var once sync.Once
	dropped := make(chan uint32, 1)
	restore := opcua.TestingPublishHook(c, func(_ context.Context, send func([]*ua.SubscriptionAcknowledgement) (*ua.PublishResponse, error), acks []*ua.SubscriptionAcknowledgement) (*ua.PublishResponse, error) {
		res, err := send(acks)
		if v, ok := value(res); ok && v == 1 && err == nil {
			drop := false
			once.Do(func() { drop = true })
			if drop {
				// The server sent the message and keeps it in its
				// retransmission queue; the client never sees it.
				dropped <- res.NotificationMessage.SequenceNumber
				return send(nil)
			}
		}
		return res, err
	})
	cleanup.Register(t, restore)

	notifs := make(chan *opcua.PublishNotificationData, 16)
	sub, err := c.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: 20 * time.Millisecond}, notifs)
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = sub.Cancel(ctx) })
	res, err := sub.Monitor(ctx, ua.TimestampsToReturnBoth, opcua.NewMonitoredItemCreateRequestWithDefaults(node, ua.AttributeIDValue, 1))
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, res.Results[0].StatusCode)

	next := func() int32 {
		t.Helper()
		select {
		case n := <-notifs:
			require.NoError(t, n.Error)
			dc, ok := n.Value.(*ua.DataChangeNotification)
			require.True(t, ok, "%T", n.Value)
			require.Len(t, dc.MonitoredItems, 1)
			return dc.MonitoredItems[0].Value.Value.Value().(int32)
		case <-time.After(30 * time.Second):
			t.Fatal("no data change")
			return 0
		}
	}
	require.Equal(t, int32(0), next())
	counter.take("Republish")

	write(1)
	var seq uint32
	select {
	case seq = <-dropped:
	case <-time.After(30 * time.Second):
		t.Fatal("the message with the value 1 was not sent")
	}
	write(2)
	require.Equal(t, int32(1), next(), "the lost message, republished")
	require.Equal(t, int32(2), next())
	require.Equal(t, 1, counter.take("Republish"), "one Republish, for sequence number %d", seq)

	// The republished message is acknowledged: the server lets go of it.
	// The go-opcua server takes the acknowledgements of a Publish request
	// when it answers the request, so new values keep the requests going.
	v := int32(3)
	require.Eventually(t, func() bool {
		write(v)
		require.Equal(t, v, next())
		v++
		_, err := c.Republish(ctx, sub.SubscriptionID, seq)
		return errors.Is(err, ua.StatusBadMessageNotAvailable)
	}, 30*time.Second, 10*time.Millisecond)
}
