// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"testing"
	"time"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// TestPublish_NothingToSend: a NotificationMessage without notifications uses
// up no sequence number. "Each keep-alive Message ... contains the sequence
// number of the next NotificationMessage that is to be sent" (Part 4
// §5.14.1.1).
//   - A wake whose sample was published already makes the subscription send
//     nothing.
//   - A subscription that waits for a Publish request with a notification
//     that is gone when the request comes answers it with a keep-alive
//     (§5.14.1.2, state table row 11).
func TestPublish_NothingToSend(t *testing.T) {
	srv, err := New(EndPoint("localhost", 0),
		InsecureNoSecurity(),
		EnableAuthMode(ua.UserTokenTypeAnonymous))
	require.NoError(t, err)
	ns := NewNodeNameSpace(srv, "empty")
	n := ns.AddNewVariableStringNode("v", int32(0))
	require.NoError(t, srv.Start(context.Background()))
	cleanup.Register(t, func() { _ = srv.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c, err := opcua.NewClient(srv.Endpoints()[0].EndpointURL, opcua.InsecureNoSecurity(),
		opcua.AutoReconnect(false), opcua.RequestTimeout(30*time.Second))
	require.NoError(t, err)
	require.NoError(t, c.Connect(ctx))
	cleanup.Register(t, func() { _ = c.Close(context.Background()) })
	const interval = 10 * time.Millisecond
	sub, notes, err := c.NewSubscription().Interval(interval).MaxKeepAliveCount(10000).
		LifetimeCount(30000).Monitor(n.ID()).Start(ctx)
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = sub.Cancel(context.Background()) })
	await := func(want int32) {
		t.Helper()
		select {
		case msg := <-notes:
			require.NoError(t, msg.Error)
			dcn, ok := msg.Value.(*ua.DataChangeNotification)
			require.True(t, ok, "%T", msg.Value)
			require.Equal(t, want, dcn.MonitoredItems[0].Value.Value.Value())
		case <-time.After(10 * time.Second):
			t.Fatalf("no notification with value %d", want)
		}
	}
	await(0)
	srv.SubscriptionService.Mu.Lock()
	ssub := srv.SubscriptionService.Subs[sub.SubscriptionID]
	srv.SubscriptionService.Mu.Unlock()
	sess, _ := ssub.sessionChannel()
	require.Eventually(t, func() bool { return len(sess.PublishRequests) == 2 }, 10*time.Second, time.Millisecond)
	require.Equal(t, uint32(1), ssub.seq.Load())

	// A wake without a sample.
	ssub.NotifyChannel <- &ua.MonitoredItemNotification{}
	require.Never(t, func() bool { return ssub.seq.Load() != 1 || len(sess.PublishRequests) != 2 }, 10*interval, interval)

	// The subscription waits for a Publish request with a sample; its item
	// leaves the Reporting mode, and then the requests come back.
	live := []PubReq{<-sess.PublishRequests, <-sess.PublishRequests}
	write := func(v int32) {
		t.Helper()
		require.Equal(t, ua.StatusOK, ns.SetAttribute(n.ID(), ua.AttributeIDValue, &ua.DataValue{
			EncodingMask: ua.DataValueValue,
			Value:        ua.MustVariant(v),
		}))
		srv.ChangeNotification(n.ID())
	}
	setMode := func(mode ua.MonitoringMode) {
		t.Helper()
		srv.MonitoredItemService.Mu.Lock()
		defer srv.MonitoredItemService.Mu.Unlock()
		for _, item := range srv.MonitoredItemService.Subs[sub.SubscriptionID] {
			item.Mode = mode
		}
	}
	write(1)
	time.Sleep(20 * interval) // the publishing timer expires: it waits
	setMode(ua.MonitoringModeSampling)
	for _, pr := range live {
		sess.PublishRequests <- pr
	}
	// The keep-alive takes one request; the client sends another for it.
	require.Never(t, func() bool { return ssub.seq.Load() != 1 }, 10*interval, interval)
	require.NotContains(t, ssub.availableSequenceNumbers(), uint32(2), "nothing to retransmit")
	setMode(ua.MonitoringModeReporting)
	write(2)
	for last := int32(0); last != 2; { // 1 was queued in the item
		select {
		case msg := <-notes:
			require.NoError(t, msg.Error)
			items := msg.Value.(*ua.DataChangeNotification).MonitoredItems
			last = items[len(items)-1].Value.Value.Value().(int32)
		case <-time.After(10 * time.Second):
			t.Fatal("no notification")
		}
	}
	require.Contains(t, []uint32{2, 3}, ssub.seq.Load(), "the sequence number 2 is used by the next message")
}

// TestReturnKeepAlive_NoChannel: a subscription without a channel cannot
// answer.
func TestReturnKeepAlive_NoChannel(t *testing.T) {
	srv := newTestServer()
	sub := NewSubscription()
	sub.srv = srv.SubscriptionService
	sub.Session = srv.sb.NewSession()
	err := sub.returnKeepAlive(PubReq{Req: &ua.PublishRequest{RequestHeader: &ua.RequestHeader{}}}, nil)
	require.Error(t, err)
	sub.logKeepAlive(err) // and goes on
}
