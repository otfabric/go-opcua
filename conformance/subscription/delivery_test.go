// SPDX-License-Identifier: MIT

package subscription

import (
	"testing"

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
	require.Equal(t, opcua.DeliveryStats{Policy: opcua.DeliveryBlock}, plain.DeliveryStats())
	require.NoError(t, plain.Cancel(ctx))

	_, _, err = c.NewSubscription().DeliveryQueue(0, opcua.DeliveryDropNewest).Start(ctx)
	require.ErrorContains(t, err, "needs a positive DeliveryQueueSize")
}
