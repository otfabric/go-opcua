// SPDX-License-Identifier: MIT

package opcua_test

import (
	"context"
	"sync"
	"testing"
	"time"

	opcua "github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

func waitDataChange(t *testing.T, notify <-chan *opcua.PublishNotificationData, timeout time.Duration) {
	t.Helper()
	deadline := time.After(timeout)
	for {
		select {
		case msg := <-notify:
			if msg == nil || msg.Error != nil {
				continue
			}
			if _, ok := msg.Value.(*ua.DataChangeNotification); ok {
				return
			}
		case <-deadline:
			t.Fatalf("timed out waiting for data-change notification after %s", timeout)
		}
	}
}

func TestClient_recreateSubscription_Live(t *testing.T) {
	t.Parallel()
	srv, url := testutil.NewTestServer(t)
	ns := testutil.AddTestNodes(t, srv)
	c := testutil.NewTestClient(t, url)
	ctx := context.Background()

	notify := make(chan *opcua.PublishNotificationData, 16)
	sub, err := c.Subscribe(ctx, &opcua.SubscriptionParameters{
		Interval: 100 * time.Millisecond,
	}, notify)
	require.NoError(t, err)
	cleanup.Register(t, func() {
		ctx2, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = sub.Cancel(ctx2)
	})

	nodeID := ua.NewStringNodeID(ns.ID(), "IntVar")
	_, err = sub.Monitor(ctx, ua.TimestampsToReturnBoth,
		opcua.NewMonitoredItemCreateRequestWithDefaults(nodeID, ua.AttributeIDValue, 1))
	require.NoError(t, err)

	// Ensure publishing is healthy before recreate (also absorbs the initial sample).
	srv.ChangeNotification(nodeID)
	waitDataChange(t, notify, 5*time.Second)

	oldID := sub.SubscriptionID
	require.NotZero(t, oldID)
	require.NoError(t, c.TestingRecreateSubscription(ctx, oldID))
	require.NotZero(t, sub.SubscriptionID)

	// Drain anything already queued, then force a post-recreate change.
	for {
		select {
		case <-notify:
		default:
			goto written
		}
	}
written:
	_, err = c.Write(ctx, &ua.WriteRequest{
		NodesToWrite: []*ua.WriteValue{{
			NodeID:      nodeID,
			AttributeID: ua.AttributeIDValue,
			Value: &ua.DataValue{
				EncodingMask: ua.DataValueValue,
				Value:        ua.MustVariant(int32(99)),
			},
		}},
	})
	require.NoError(t, err)
	srv.ChangeNotification(nodeID)
	waitDataChange(t, notify, 5*time.Second)
}

func TestClient_recreateSubscription_InvalidID(t *testing.T) {
	t.Parallel()
	c, err := opcua.NewClient("opc.tcp://127.0.0.1:1", opcua.InsecureNoSecurity())
	require.NoError(t, err)
	err = c.TestingRecreateSubscription(context.Background(), 999)
	require.ErrorIs(t, err, ua.StatusBadSubscriptionIDInvalid)
}

func TestClient_recreateSubscription_MonitoredItemFails(t *testing.T) {
	t.Parallel()
	srv, url := testutil.NewTestServer(t)
	ns := testutil.AddTestNodes(t, srv)
	c := testutil.NewTestClient(t, url)
	ctx := context.Background()

	notify := make(chan *opcua.PublishNotificationData, 4)
	sub, err := c.Subscribe(ctx, &opcua.SubscriptionParameters{
		Interval: 200 * time.Millisecond,
	}, notify)
	require.NoError(t, err)
	cleanup.Register(t, func() {
		ctx2, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = sub.Cancel(ctx2)
	})

	nodeID := ua.NewStringNodeID(ns.ID(), "IntVar")
	_, err = sub.Monitor(ctx, ua.TimestampsToReturnBoth,
		opcua.NewMonitoredItemCreateRequestWithDefaults(nodeID, ua.AttributeIDValue, 1))
	require.NoError(t, err)

	// Delete the node so recreateCreate's CreateMonitoredItems path fails.
	require.Equal(t, ua.StatusOK, ns.DeleteNode(nodeID))

	err = c.TestingRecreateSubscription(ctx, sub.SubscriptionID)
	require.Error(t, err)
}

// idChanger gives the subscription another id while its CreateMonitoredItems
// is on the way.
type idChanger struct {
	requestCounter
	sub  *opcua.Subscription
	once sync.Once
}

func (m *idChanger) OnRequest(service string) {
	if service == "CreateMonitoredItems" {
		m.once.Do(func() { m.sub.TestingSetID(m.sub.SubscriptionID + 1000) })
	}
	m.requestCounter.OnRequest(service)
}

// TestMonitor_RecreatedMeanwhile: the items of a subscription that was
// recreated while CreateMonitoredItems was on its way are created again.
func TestMonitor_RecreatedMeanwhile(t *testing.T) {
	t.Parallel()
	srv, url := testutil.NewTestServer(t)
	ns := testutil.AddTestNodes(t, srv)
	m := &idChanger{}
	c := connectCovClient(t, url, opcua.WithMetrics(m))
	ctx := context.Background()

	notify := make(chan *opcua.PublishNotificationData, 16)
	sub, err := c.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: 50 * time.Millisecond}, notify)
	require.NoError(t, err)
	m.sub = sub
	_, err = sub.Monitor(ctx, ua.TimestampsToReturnBoth,
		opcua.NewMonitoredItemCreateRequestWithDefaults(ua.NewStringNodeID(ns.ID(), "IntVar"), ua.AttributeIDValue, 1))
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		return m.n["CreateMonitoredItems"] >= 2
	}, 10*time.Second, 10*time.Millisecond)
}

// A subscription is recreated with an id the client knows another one by (a
// server bug, Part 4 §5.14.2): it does not replace the other one, and the
// recreation fails.
func TestClient_recreateSubscription_IDInUse(t *testing.T) {
	_, url := testutil.NewTestServer(t)
	c := testutil.NewTestClient(t, url)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	sub, err := c.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: 200 * time.Millisecond}, make(chan *opcua.PublishNotificationData, 16))
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = c.CloseSession(context.Background()) })
	// the server hands out consecutive ids
	defer c.TestingOccupyID(sub.SubscriptionID + 1)()
	require.ErrorIs(t, c.TestingRecreateSubscription(ctx, sub.SubscriptionID), errors.ErrInvalidSubscriptionID)
}
