// SPDX-License-Identifier: MIT

package subscription

import (
	"context"
	"testing"
	"time"

	"github.com/otfabric/go-opcua"
	"github.com/stretchr/testify/require"
)

// TestSubscription_DeliveryQueue: a subscription with a delivery queue gets
// its notifications in order through the queue, and reports its delivery; one
// without reports DeliveryBlock and no counters. A queue without a positive
// size is refused.
func TestSubscription_DeliveryQueue(t *testing.T) {
	c, f, ctx := setup(t)

	sub, ch, err := c.NewSubscription().
		Interval(fastInterval).
		DeliveryQueue(16, opcua.DeliveryDropOldest).
		Monitor(f.Int32).
		Start(ctx)
	require.NoError(t, err)
	awaitValue(t, ch, 0, int32(42))
	writeInt32(t, c, f.Int32, 7)
	awaitValue(t, ch, 0, int32(7))
	st := sub.DeliveryStats()
	require.Equal(t, opcua.DeliveryDropOldest, st.Policy)
	require.Equal(t, 16, st.QueueSize)
	require.Zero(t, st.Dropped)
	require.NoError(t, sub.Cancel(ctx))

	plain, _, err := c.NewSubscription().Interval(fastInterval).Start(ctx)
	require.NoError(t, err)
	require.Equal(t, opcua.DeliveryStats{Policy: opcua.DeliveryBlock, QueueSize: 88}, plain.DeliveryStats(), "4 × (2 × 10 + 2) NotificationMessages")
	require.Equal(t, opcua.DeliveryActive, plain.DeliveryState())
	require.NoError(t, plain.Cancel(ctx))

	_, _, err = c.NewSubscription().DeliveryQueue(0, opcua.DeliveryDropNewest).Start(ctx)
	require.ErrorContains(t, err, "needs a positive DeliveryQueueSize")
}

// TestSubscription_DeliverySuspends: a DeliveryBlock subscription whose
// consumer does not read is suspended on the server and reported
// (WithDeliveryHandler); it resumes when the consumer reads again.
func TestSubscription_DeliverySuspends(t *testing.T) {
	_, f, _, url := setupWith(t, nil)
	events := make(chan opcua.DeliveryEvent, 64)
	c := newClient(t, url, opcua.WithDeliveryHandler(func(ev opcua.DeliveryEvent) { events <- ev }))
	ctx := context.Background()
	ch := make(chan *opcua.PublishNotificationData) // unbuffered: nothing is read
	sub, _, err := c.NewSubscription().
		Interval(fastInterval).
		NotifyChannel(ch).
		DeliveryQueue(26, opcua.DeliveryBlock). // headroom 22: suspended at 4 queued
		Monitor(f.Int32).
		Start(ctx)
	require.NoError(t, err)
	for v := int32(1); sub.DeliveryState() != opcua.DeliverySuspended; v++ {
		require.Less(t, v, int32(200), "never suspended")
		writeInt32(t, c, f.Int32, v)
		time.Sleep(2 * fastInterval)
	}
	ev := <-events
	require.Equal(t, opcua.DeliverySuspended, ev.State)
	require.Equal(t, sub.SubscriptionID, ev.SubscriptionID)
	for sub.DeliveryState() != opcua.DeliveryActive {
		<-ch
	}
	require.Equal(t, opcua.DeliveryActive, (<-events).State)
	require.NotZero(t, sub.DeliveryStats().Suspensions)
	require.NoError(t, sub.Cancel(ctx))
}
