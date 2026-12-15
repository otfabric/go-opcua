// SPDX-License-Identifier: MIT

package opcua_test

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/callback"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uacp"
)

// value is the value of the last data change n carries, as dataMsg and the
// recovery rig set it. A live server may report two samples of the item in
// one notification.
func value(t *testing.T, n *opcua.PublishNotificationData) int64 {
	t.Helper()
	require.NoError(t, n.Error)
	dc, ok := n.Value.(*ua.DataChangeNotification)
	require.True(t, ok, "%T", n.Value)
	require.NotEmpty(t, dc.MonitoredItems)
	switch v := dc.MonitoredItems[len(dc.MonitoredItems)-1].Value.Value.Value().(type) {
	case uint32:
		return int64(v)
	case int32:
		return int64(v)
	default:
		t.Fatalf("value %T", v)
		return 0
	}
}

// drainQueued reads the values a subscription with a delivery queue
// delivers until, with those it dropped, total have been accounted for. It
// returns them in the order they were received, which is the order they were
// sent: increasing.
func drainQueued(t *testing.T, sub *opcua.Subscription, ch <-chan *opcua.PublishNotificationData, total int) []int64 {
	t.Helper()
	var got []int64
	deadline := time.After(recoveryTimeout)
	for len(got)+int(sub.DeliveryStats().Dropped) < total {
		select {
		case n := <-ch:
			got = append(got, value(t, n))
		case <-deadline:
			t.Fatalf("received %v, dropped %d, want %d in all", got, sub.DeliveryStats().Dropped, total)
		}
	}
	for i := 1; i < len(got); i++ {
		require.Less(t, got[i-1], got[i], "out of order: %v", got)
	}
	return got
}

// requireEnded expects the goroutine of the delivery queue of sub to have
// ended.
func requireEnded(t *testing.T, sub *opcua.Subscription) {
	t.Helper()
	select {
	case <-sub.TestingDeliveryDone():
	case <-time.After(recoveryTimeout):
		t.Fatal("the goroutine of the delivery queue is still running")
	}
}

// ackedOf returns, by sequence number, how often the acknowledgements of the
// Publish requests p acknowledge a message of the subscription id.
func ackedOf(acked map[uint32]int, id uint32, p *scriptedPublish) {
	for _, a := range p.acks {
		if a.SubscriptionID == id {
			acked[a.SequenceNumber]++
		}
	}
}

// TestDelivery_SlowConsumerQueued: a subscription with a delivery queue whose
// consumer reads nothing does not hold up the other subscriptions of the
// client, with or without a queue. Its messages are acknowledged as they are
// received, each once, also those the queue drops, and none is republished.
// The consumer gets the ones the queue kept, in order.
//
// Not parallel: the Publish hook is global while it is installed.
func TestDelivery_SlowConsumerQueued(t *testing.T) {
	for _, policy := range []opcua.DeliveryPolicy{opcua.DeliveryDropNewest, opcua.DeliveryDropOldest} {
		t.Run(policy.String(), func(t *testing.T) {
			o := newOrderTest(t)
			ctx := context.Background()
			slowCh := make(chan *opcua.PublishNotificationData)
			slow, err := o.c.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: time.Second, Delivery: policy, DeliveryQueueSize: 2}, slowCh)
			require.NoError(t, err)
			fast, fastCh := o.subscribe()
			queuedCh := make(chan *opcua.PublishNotificationData, 1)
			queued, err := o.c.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: time.Second, Delivery: opcua.DeliveryDropNewest, DeliveryQueueSize: 8}, queuedCh)
			require.NoError(t, err)

			acked := map[uint32]int{}
			for seq := uint32(1); seq <= 6; seq++ {
				p := o.receive(slow.SubscriptionID, dataMsg(seq), seq)
				ackedOf(acked, slow.SubscriptionID, p)
				p.finish()
				p = o.receive(fast.SubscriptionID, dataMsg(seq), seq)
				ackedOf(acked, slow.SubscriptionID, p)
				p.finish()
				requireValues(t, fastCh, seq)
				p = o.receive(queued.SubscriptionID, dataMsg(seq), seq)
				ackedOf(acked, slow.SubscriptionID, p)
				p.finish()
				requireValues(t, queuedCh, seq)
			}
			// The requests sent after the last message carry its
			// acknowledgement. Which of them does is not known: the
			// goroutine of the request that took an acknowledgement can
			// be held up while those of the other outstanding requests,
			// without it, are answered. The test answers until every one
			// has come, each once.
			deadline := time.Now().Add(recoveryTimeout)
			for seq := uint32(7); len(acked) < 6; seq++ {
				require.True(t, time.Now().Before(deadline), "acknowledged: %v", acked)
				p := o.receive(fast.SubscriptionID, dataMsg(seq), seq)
				ackedOf(acked, slow.SubscriptionID, p)
				p.finish()
				requireValues(t, fastCh, seq)
			}
			require.Equal(t, map[uint32]int{1: 1, 2: 1, 3: 1, 4: 1, 5: 1, 6: 1}, acked)
			require.Empty(t, o.asked(), "a message the queue dropped was republished")

			st := slow.DeliveryStats()
			require.Equal(t, policy, st.Policy)
			require.Equal(t, 2, st.QueueSize)
			// Two queued and one handed over at most: three were dropped at
			// least.
			require.GreaterOrEqual(t, st.Dropped, uint64(3))
			got := drainQueued(t, slow, slowCh, 6)
			if policy == opcua.DeliveryDropNewest {
				require.Equal(t, int64(1), got[0])
			} else {
				require.Equal(t, int64(6), got[len(got)-1])
			}
			// Counted once the channel has taken it.
			require.Eventually(t, func() bool { return slow.DeliveryStats().Delivered == uint64(len(got)) }, recoveryTimeout, time.Millisecond)
			require.Zero(t, queued.DeliveryStats().Dropped)
			fst := fast.DeliveryStats()
			require.Equal(t, opcua.DeliveryBlock, fst.Policy)
			require.Zero(t, fst.Dropped+fst.Discarded+fst.Suspensions+fst.Failures)

			require.NoError(t, slow.Cancel(ctx))
			requireEnded(t, slow)
			require.NoError(t, queued.Cancel(ctx))
			requireEnded(t, queued)
		})
	}
}

// TestDelivery_BlockDoesNotHoldUpClient pins the default: a subscription
// whose channel is not read does not hold up the others. Nothing is dropped.
//
// Not parallel: the Publish hook is global while it is installed.
func TestDelivery_BlockDoesNotHoldUpClient(t *testing.T) {
	o := newOrderTest(t)
	ctx := context.Background()
	slowCh := make(chan *opcua.PublishNotificationData)
	slow, err := o.c.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: time.Second}, slowCh)
	require.NoError(t, err)
	fast, fastCh := o.subscribe()

	o.respond(slow.SubscriptionID, dataMsg(1), 1)
	o.respond(fast.SubscriptionID, dataMsg(1), 1)
	requireValues(t, fastCh, 1)
	requireValues(t, slowCh, 1)
	st := slow.DeliveryStats()
	require.Equal(t, opcua.DeliveryBlock, st.Policy)
	require.Zero(t, st.Dropped+st.Discarded)
}

// TestDelivery_RepublishQueued: a gap is filled with Republish and the
// messages go through the queue in order. What the queue drops is not asked
// for again, and later messages are delivered without a gap.
//
// Not parallel: the Publish hook is global while it is installed.
func TestDelivery_RepublishQueued(t *testing.T) {
	o := newOrderTest(t)
	ctx := context.Background()
	ch := make(chan *opcua.PublishNotificationData)
	sub, err := o.c.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: time.Second, Delivery: opcua.DeliveryDropNewest, DeliveryQueueSize: 1}, ch)
	require.NoError(t, err)
	_, _ = o.subscribe()
	o.republish(func(req *ua.RepublishRequest) (*ua.NotificationMessage, ua.StatusCode) {
		return dataMsg(req.RetransmitSequenceNumber), ua.StatusOK
	})

	o.respond(sub.SubscriptionID, dataMsg(1), 1)
	o.respond(sub.SubscriptionID, dataMsg(5), 2, 3, 4, 5)
	o.respond(sub.SubscriptionID, dataMsg(6), 6)
	o.respond(sub.SubscriptionID, dataMsg(7), 7)
	require.Eventually(t, func() bool {
		st := sub.DeliveryStats()
		return st.Dropped > 0 && len(o.asked()) == 3
	}, recoveryTimeout, time.Millisecond)
	got := drainQueued(t, sub, ch, 7)
	require.Equal(t, int64(1), got[0])
	require.Equal(t, []uint32{2, 3, 4}, o.asked())

	o.respond(sub.SubscriptionID, dataMsg(8), 8)
	requireValues(t, ch, 8)
	require.Equal(t, []uint32{2, 3, 4}, o.asked())
	require.NoError(t, sub.Cancel(ctx))
	requireEnded(t, sub)
}

// subscribeQueued is recoveryRig.subscribe for a subscription with a
// delivery queue whose channel has no buffer.
func (r *recoveryRig) subscribeQueued(node string, policy opcua.DeliveryPolicy, size int) *rigSub {
	r.t.Helper()
	ctx := context.Background()
	s := &rigSub{r: r, node: node, ch: make(chan *opcua.PublishNotificationData)}
	r.set(node, 0)
	var err error
	s.sub, err = r.c.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: 10 * time.Millisecond, Delivery: policy, DeliveryQueueSize: size}, s.ch)
	require.NoError(r.t, err)
	s.id = s.sub.SubscriptionID
	cleanup.Register(r.t, func() { _ = s.sub.Cancel(ctx) })
	res, err := s.sub.Monitor(ctx, ua.TimestampsToReturnBoth,
		opcua.NewMonitoredItemCreateRequestWithDefaults(ua.NewStringNodeID(r.ns.ID(), node), ua.AttributeIDValue, 1))
	require.NoError(r.t, err)
	require.Equal(r.t, ua.StatusOK, res.Results[0].StatusCode)
	require.Equal(r.t, int32(0), s.next())
	return s
}

// TestDelivery_ReconnectRepublish: the messages lost with the connection are
// republished after the reconnect and go through the queue of a consumer that
// does not read meanwhile. The recovery is complete, whatever the queue drops:
// each lost message is asked for once, and the values after it arrive without
// another Republish.
func TestDelivery_ReconnectRepublish(t *testing.T) {
	t.Parallel()
	for _, policy := range []opcua.DeliveryPolicy{opcua.DeliveryDropNewest, opcua.DeliveryDropOldest} {
		t.Run(policy.String(), func(t *testing.T) {
			t.Parallel()
			r := newRecoveryRig(t)
			s := r.subscribeQueued("IntVar", policy, 1)

			// Two values the consumer does not read: they fill what the
			// queue and its goroutine hold.
			var received atomic.Int32
			r.on(func(msg any) verdict {
				if p, ok := msg.(*ua.PublishResponse); ok && p.NotificationMessage != nil && len(p.NotificationMessage.NotificationData) > 0 {
					received.Add(1)
				}
				return forward
			})
			for i, v := range []int32{5, 6} {
				r.set(s.node, v)
				require.Eventually(t, func() bool { return received.Load() == int32(i+1) }, recoveryTimeout, time.Millisecond)
			}
			s.miss(10, 20)
			r.recover(r.proxy.DropAll)

			evs := r.outcomes()
			require.Len(t, evs[s.id], 1)
			require.Equal(t, opcua.SubscriptionRecoveryRepublished, evs[s.id][0].Outcome)
			require.Contains(t, evs[s.id][0].Detail, "2 notifications")
			// The messages 4 and 5 that were lost, and 6 to find that there
			// is no more: as without a queue.
			asked := r.republished()
			require.Equal(t, []uint32{4, 5, 6}, asked)
			// One queued and one handed over at most, of four.
			require.GreaterOrEqual(t, s.sub.DeliveryStats().Dropped, uint64(2))

			got := drainQueued(t, s.sub, s.ch, 4)
			if policy == opcua.DeliveryDropNewest {
				require.Equal(t, int64(5), got[0])
			} else {
				require.Equal(t, int64(20), got[len(got)-1])
			}

			r.set(s.node, 50)
			require.Equal(t, int32(50), s.next())
			require.Equal(t, asked, r.republished())
			require.Equal(t, []uint32{s.id}, r.c.SubscriptionIDs())
		})
	}
}

// TestDelivery_Live runs subscriptions with and without a delivery queue
// against the server of this module: a consumer that reads nothing does not
// hold up another subscription of the client, its queue drops and counts,
// and the goroutine of the queue ends with Cancel and with Close.
func TestDelivery_Live(t *testing.T) {
	t.Parallel()
	srv, url := testutil.NewTestServer(t)
	ns := testutil.AddTestNodes(t, srv)
	c := testutil.NewTestClient(t, url)
	ctx := context.Background()
	nodeID := ua.NewStringNodeID(ns.ID(), "IntVar")

	slowCh := make(chan *opcua.PublishNotificationData)
	slow, _, err := c.NewSubscription().
		Interval(10*time.Millisecond).
		DeliveryQueue(1, opcua.DeliveryDropOldest).
		NotifyChannel(slowCh).
		Monitor(nodeID).
		Start(ctx)
	require.NoError(t, err)
	fast, fastCh, err := c.NewSubscription().Interval(10 * time.Millisecond).Monitor(nodeID).Start(ctx)
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = fast.Cancel(ctx) })

	set := func(v int32) {
		n := ns.Node(nodeID)
		require.NoError(t, n.SetAttribute(ua.AttributeIDValue, &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(v)}))
		ns.ChangeNotification(nodeID)
	}
	waitValue := func(want int32) {
		deadline := time.After(recoveryTimeout)
		for {
			select {
			case n := <-fastCh:
				if n.Error == nil && value(t, n) == int64(want) {
					return
				}
			case <-deadline:
				t.Fatalf("the subscription without a queue did not receive %d", want)
			}
		}
	}
	waitValue(42)
	// Above the initial value, so that the values the slow consumer gets
	// increase.
	for v := int32(100); v <= 110 || slow.DeliveryStats().Dropped == 0; v++ {
		require.Less(t, v, int32(1000), "the queue never dropped")
		set(v)
		waitValue(v)
	}

	st := slow.DeliveryStats()
	require.Equal(t, opcua.DeliveryDropOldest, st.Policy)
	require.Equal(t, 1, st.QueueSize)
	require.LessOrEqual(t, st.Queued, 1)
	// The consumer reads now: what the queue kept, in order.
	var got []int64
	for range 2 {
		got = append(got, value(t, <-slowCh))
	}
	require.Less(t, got[0], got[1])

	require.NoError(t, slow.Cancel(ctx))
	requireEnded(t, slow)

	other, err := c.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: time.Second, Delivery: opcua.DeliveryDropNewest, DeliveryQueueSize: 4}, make(chan *opcua.PublishNotificationData))
	require.NoError(t, err)
	require.NoError(t, c.Close(ctx))
	requireEnded(t, other)
}

// errorLog keeps the messages logged at level Error.
type errorLog struct {
	mu   sync.Mutex
	msgs []string
}

func (l *errorLog) Enabled(_ context.Context, level slog.Level) bool { return level >= slog.LevelError }
func (l *errorLog) WithAttrs([]slog.Attr) slog.Handler               { return l }
func (l *errorLog) WithGroup(string) slog.Handler                    { return l }

func (l *errorLog) Handle(_ context.Context, r slog.Record) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.msgs = append(l.msgs, r.Message)
	return nil
}

// count returns how many messages contain s.
func (l *errorLog) count(s string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, m := range l.msgs {
		if strings.Contains(m, s) {
			n++
		}
	}
	return n
}

// TestDelivery_ClosedChannel: an application that closes the channel of a
// subscription while it is in use, against the contract of Subscribe, does
// not take the process down, whatever the delivery. The client logs the
// error, discards and counts the notifications, and cancels that
// subscription, which the server no longer knows then. Another subscription
// of the client keeps receiving.
func TestDelivery_ClosedChannel(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		policy opcua.DeliveryPolicy
		size   int
	}{{opcua.DeliveryBlock, 0}, {opcua.DeliveryDropNewest, 2}, {opcua.DeliveryDropOldest, 2}} {
		t.Run(tc.policy.String(), func(t *testing.T) {
			t.Parallel()
			srv, url := testutil.NewTestServer(t)
			ns := testutil.AddTestNodes(t, srv)
			logs := &errorLog{}
			c := testutil.NewTestClientWithACK(t, url,
				&uacp.Acknowledge{ReceiveBufSize: uacp.DefaultReceiveBufSize, SendBufSize: uacp.DefaultSendBufSize},
				opcua.WithLogger(slog.New(callback.SyncHandler{Handler: logs})))
			ctx := context.Background()
			nodeID := ua.NewStringNodeID(ns.ID(), "IntVar")

			ch := make(chan *opcua.PublishNotificationData, 1)
			closed, err := c.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: 10 * time.Millisecond, Delivery: tc.policy, DeliveryQueueSize: tc.size}, ch)
			require.NoError(t, err)
			res, err := closed.Monitor(ctx, ua.TimestampsToReturnBoth, opcua.NewMonitoredItemCreateRequestWithDefaults(nodeID, ua.AttributeIDValue, 1))
			require.NoError(t, err)
			require.Equal(t, ua.StatusOK, res.Results[0].StatusCode)
			fast, fastCh, err := c.NewSubscription().Interval(10 * time.Millisecond).Monitor(nodeID).Start(ctx)
			require.NoError(t, err)
			cleanup.Register(t, func() { _ = fast.Cancel(ctx) })

			set := func(v int32) {
				n := ns.Node(nodeID)
				require.NoError(t, n.SetAttribute(ua.AttributeIDValue, &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(v)}))
				ns.ChangeNotification(nodeID)
			}
			waitValue := func(want int32) {
				deadline := time.After(recoveryTimeout)
				for {
					select {
					case n := <-fastCh:
						if n.Error == nil && value(t, n) == int64(want) {
							return
						}
					case <-deadline:
						t.Fatalf("the other subscription did not receive %d", want)
					}
				}
			}
			waitValue(42)
			require.Equal(t, int64(42), value(t, <-ch))
			close(ch)

			// The next values are sent on the closed channel.
			gone := func() bool { return len(c.SubscriptionIDs()) == 1 }
			for v := int32(100); !gone(); v++ {
				require.Less(t, v, int32(1000), "the subscription with the closed channel was not cancelled")
				set(v)
				waitValue(v)
			}
			require.Equal(t, []uint32{fast.SubscriptionID}, c.SubscriptionIDs())
			if tc.policy != opcua.DeliveryBlock {
				requireEnded(t, closed)
			}
			st := closed.DeliveryStats()
			require.Equal(t, tc.policy, st.Policy)
			require.GreaterOrEqual(t, st.Discarded, uint64(1))
			if tc.policy != opcua.DeliveryBlock {
				require.Equal(t, uint64(1), st.Delivered)
			}
			require.Equal(t, 1, logs.count("the application closed the notification channel of a subscription"))
			// Deleted on the server, once the cancellation the client sent
			// there was served: cancelling it again is refused.
			require.Eventually(t, func() bool {
				return errors.Is(closed.Cancel(ctx), ua.StatusBadSubscriptionIDInvalid)
			}, 10*time.Second, 10*time.Millisecond)

			set(500)
			waitValue(500)
			fst := fast.DeliveryStats()
			require.Equal(t, opcua.DeliveryBlock, fst.Policy)
			require.Zero(t, fst.Dropped+fst.Discarded)
			require.Zero(t, logs.count("deleting a subscription that delivers nothing any more failed"))
		})
	}
}
