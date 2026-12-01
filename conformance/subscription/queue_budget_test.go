// SPDX-License-Identifier: MIT

package subscription

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// TestQueueBudget: the queue of a data item of a durable subscription holds as
// many bytes as WithMaxQueuedPerSession lets it, whatever its QueueSize. The
// oldest values are discarded with the Overflow bit (OPC 10000-4 §5.13.1.5);
// one that has no room at all is Bad_OutOfMemory, and the item goes on.
func TestQueueBudget(t *testing.T) {
	// 128 KiB for a subscription.
	srv, url := newServer(t, server.WithMaxQueuedPerSession(4096))
	f := testutil.AddFixture(t, srv)
	c := newClient(t, url)
	ctx := context.Background()
	sub := newRawSub(t, c, rawSubParams{})
	_, err := c.SetSubscriptionDurable(ctx, sub.id, 1)
	require.NoError(t, err)
	ids := sub.mustCreateItems(ua.TimestampsToReturnNeither,
		itemSpec{node: f.String, handle: 1, queue: 10_000, discard: true, modeSet: true, mode: ua.MonitoringModeSampling})
	write := func(v string) {
		t.Helper()
		st, err := c.WriteValue(ctx, f.String, &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(v)})
		require.NoError(t, err)
		require.Equal(t, ua.StatusOK, st)
	}
	const n = 30
	for i := range n {
		write(strings.Repeat(string(rune('a'+i%26)), 16<<10))
	}
	mode := mustSendRaw[ua.SetMonitoringModeResponse](t, c, &ua.SetMonitoringModeRequest{
		SubscriptionID: sub.id, MonitoringMode: ua.MonitoringModeReporting, MonitoredItemIDs: ids,
	})
	require.Equal(t, []ua.StatusCode{ua.StatusOK}, mode.Results)

	last := strings.Repeat(string(rune('a'+(n-1)%26)), 16<<10)
	var got []dataChange
	for len(got) == 0 || got[len(got)-1].DV.Value.Value() != last {
		got = append(got, dataOf(t, publish(t, c))...)
	}
	require.Len(t, got, 7, "128 KiB, less what each value takes")
	require.True(t, got[0].DV.Status.HasOverflow(), "got %v", got[0].DV.Status)
	require.False(t, got[1].DV.Status.HasOverflow(), "got %v", got[1].DV.Status)

	write(strings.Repeat("z", 300<<10))
	got = dataOf(t, publish(t, c))
	require.Len(t, got, 1)
	require.Equal(t, ua.StatusBadOutOfMemory, got[0].DV.Status)
	require.Zero(t, got[0].DV.EncodingMask&ua.DataValueValue)
	write("small")
	got = dataOf(t, publish(t, c))
	require.Len(t, got, 1)
	require.Equal(t, "small", got[0].DV.Value.Value())
}
