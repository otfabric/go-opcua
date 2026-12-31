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

// TestQueuedBytes: the NotificationMessages a client does not acknowledge stay
// in the retransmission queue (OPC 10000-4 §5.14.1.1) and, with the queues of
// the items, count in the memory budget of the subscriptions
// (WithMaxQueuedBytes). Once the budget is short, the queues overflow as full
// ones do (§5.13.1.5) and the messages are kept; once it is used up, new
// monitored items and subscriptions are Bad_OutOfMemory (Part 4 §7.38.2, Table
// 178). Acknowledged messages give the memory back.
func TestQueuedBytes(t *testing.T) {
	const limit = 1 << 20
	srv, url := newServer(t, server.WithMaxQueuedBytes(limit), server.WithMaxSubscriptions(4),
		server.WithMaxQueuedBytesPerSource(limit)) // the client is the only source
	f := testutil.AddFixture(t, srv)
	c := newClient(t, url)
	ctx := context.Background()
	sub := newRawSub(t, c, rawSubParams{})
	sub.mustCreateItems(ua.TimestampsToReturnNeither, itemSpec{node: f.String, handle: 1, queue: 1000, discard: true})

	n := 0
	write := func() {
		t.Helper()
		n++
		v := strings.Repeat(string(rune('a'+n%26)), 8<<10)
		st, err := c.WriteValue(ctx, f.String, &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(v)})
		require.NoError(t, err)
		require.Equal(t, ua.StatusOK, st)
	}
	newSub := func() ua.StatusCode {
		t.Helper()
		res, err := sendRaw[ua.CreateSubscriptionResponse](t, c, &ua.CreateSubscriptionRequest{
			RequestedPublishingInterval: 1000, RequestedLifetimeCount: 60, RequestedMaxKeepAliveCount: 20,
		})
		if err != nil {
			var st ua.StatusCode
			require.ErrorAs(t, err, &st)
			return st
		}
		del := mustSendRaw[ua.DeleteSubscriptionsResponse](t, c, &ua.DeleteSubscriptionsRequest{SubscriptionIDs: []uint32{res.SubscriptionID}})
		require.Equal(t, []ua.StatusCode{ua.StatusOK}, del.Results)
		return ua.StatusOK
	}

	// Messages of 10 values of 8 KiB that are never acknowledged, until a
	// queue overflows: 1 MiB holds about 100 of them.
	sent := []uint32{publish(t, c).NotificationMessage.SequenceNumber} // the initial value
	for overflow := false; !overflow; {
		require.Less(t, len(sent), 50, "the budget is short at last")
		for range 10 {
			write()
		}
		p := publish(t, c)
		got := dataOf(t, p)
		overflow = got[0].DV.Status.HasOverflow()
		sent = append(sent, p.NotificationMessage.SequenceNumber)
		require.ElementsMatch(t, sent, p.AvailableSequenceNumbers, "every message is kept")
	}
	require.LessOrEqual(t, srv.ResourceUsage().QueuedBytes, int64(limit))
	require.Equal(t, ua.StatusOK, newSub(), "a new subscription has a share of its own")

	// New items take the rest, and then are refused.
	refused := false
	for range 100 {
		items := sub.createItems(ua.TimestampsToReturnNeither,
			itemSpec{node: f.Int32, handle: 2, modeSet: true, mode: ua.MonitoringModeDisabled})
		if items[0].StatusCode == ua.StatusBadOutOfMemory {
			refused = true
			break
		}
		require.Equal(t, ua.StatusOK, items[0].StatusCode)
	}
	require.True(t, refused)
	require.Equal(t, ua.StatusBadOutOfMemory, newSub())
	require.Positive(t, srv.ResourceUsage().Rejected[server.LimitAdmissionRejected])
	_, err := c.Republish(ctx, sub.id, sent[0])
	require.NoError(t, err, "the oldest message is kept")

	// Acknowledged, the messages give back what they held.
	acks := make([]*ua.SubscriptionAcknowledgement, len(sent))
	for i, seq := range sent {
		acks[i] = ack(sub.id, seq)
	}
	write()
	p := publish(t, c, acks...)
	require.Len(t, dataOf(t, p), 1)
	require.Equal(t, []uint32{p.NotificationMessage.SequenceNumber}, p.AvailableSequenceNumbers)
	require.Equal(t, ua.StatusOK, newSub())
}
