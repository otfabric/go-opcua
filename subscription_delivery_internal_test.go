// SPDX-License-Identifier: MIT

package opcua

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
)

// deliverySub returns a subscription of c with a delivery queue to ch, as
// Subscribe makes it, and starts the queue.
func deliverySub(c *Client, id uint32, policy DeliveryPolicy, size int, ch chan *PublishNotificationData) *Subscription {
	sub := &Subscription{
		SubscriptionID: id,
		Notifs:         ch,
		items:          make(map[uint32]*monitoredItem),
		params:         &SubscriptionParameters{},
		c:              c,
		cancelled:      make(chan struct{}),
	}
	sub.delivery = newDeliveryQueue(sub, policy, size)
	c.startDelivery(sub.delivery)
	return sub
}

// note is the notification with the marker n.
func note(n uint32) *PublishNotificationData { return &PublishNotificationData{SubscriptionID: n} }

// markers reads n notifications from ch and returns their markers.
func markers(t *testing.T, ch <-chan *PublishNotificationData, n int) []uint32 {
	t.Helper()
	var got []uint32
	for range n {
		got = append(got, (<-ch).SubscriptionID)
	}
	return got
}

// closeClient ends the publish loop's context and the delivery queues of c,
// as Close does, without the network.
func closeClient(c *Client) {
	c.mcancel()
	c.closeDeliveries(context.Background())
}

func TestCheckDelivery(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		policy DeliveryPolicy
		size   int
		err    string
	}{
		{DeliveryBlock, 0, ""},
		{DeliveryBlock, 5, "DeliveryQueueSize 5 needs DeliveryDropNewest or DeliveryDropOldest"},
		{DeliveryBlock, -1, "DeliveryQueueSize -1 needs"},
		{DeliveryDropNewest, 1, ""},
		{DeliveryDropOldest, 1 << 20, ""},
		{DeliveryDropNewest, 0, "DeliveryDropNewest needs a positive DeliveryQueueSize, not 0"},
		{DeliveryDropOldest, -3, "DeliveryDropOldest needs a positive DeliveryQueueSize, not -3"},
		{DeliveryPolicy(9), 4, "unknown DeliveryPolicy(9)"},
	} {
		t.Run(fmt.Sprintf("%v/%d", tc.policy, tc.size), func(t *testing.T) {
			p := &SubscriptionParameters{Delivery: tc.policy, DeliveryQueueSize: tc.size}
			err := p.checkDelivery()
			if tc.err == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tc.err)
		})
	}
}

// A delivery the client does not support is refused before anything is sent:
// the client is not even connected.
func TestSubscribeRefusesDelivery(t *testing.T) {
	t.Parallel()
	c := newNotifyTestClient(t)
	_, err := c.Subscribe(context.Background(), &SubscriptionParameters{Delivery: DeliveryDropOldest}, make(chan *PublishNotificationData))
	require.ErrorContains(t, err, "needs a positive DeliveryQueueSize")
	_, _, err = c.NewSubscription().DeliveryQueue(-1, DeliveryDropNewest).Start(context.Background())
	require.ErrorContains(t, err, "not -1")
	require.Empty(t, c.SubscriptionIDs())
}

// The queue keeps the notifications it can hold in the order they were
// pushed; what does not fit is dropped by the policy and counted. The one the
// goroutine is handing over is not in the queue.
func TestDeliveryQueueOverflow(t *testing.T) {
	for _, tc := range []struct {
		policy   DeliveryPolicy
		retained []uint32
	}{
		{DeliveryDropNewest, []uint32{2, 3, 4}},
		{DeliveryDropOldest, []uint32{4, 5, 6}},
	} {
		t.Run(tc.policy.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := newNotifyTestClient(t)
				ch := make(chan *PublishNotificationData)
				sub := deliverySub(c, 7, tc.policy, 3, ch)
				require.Equal(t, DeliveryStats{Policy: tc.policy, QueueSize: 3}, sub.DeliveryStats())

				sub.notify(context.Background(), note(1))
				synctest.Wait() // the goroutine holds 1 and waits for the channel
				for n := uint32(2); n <= 6; n++ {
					sub.notify(context.Background(), note(n))
				}
				require.Equal(t, DeliveryStats{Policy: tc.policy, QueueSize: 3, Queued: 3, Dropped: 2}, sub.DeliveryStats())

				require.Equal(t, append([]uint32{1}, tc.retained...), markers(t, ch, 4))
				synctest.Wait()
				require.Equal(t, DeliveryStats{Policy: tc.policy, QueueSize: 3, Delivered: 4, Dropped: 2}, sub.DeliveryStats())

				// Room again: nothing more is dropped.
				sub.notify(context.Background(), note(7))
				require.Equal(t, []uint32{7}, markers(t, ch, 1))
				synctest.Wait()
				require.Equal(t, uint64(2), sub.DeliveryStats().Dropped)
				closeClient(c)
			})
		})
	}
}

// The ring grows as it is needed, up to its size, and keeps the order when it
// wraps around.
func TestDeliveryQueueRing(t *testing.T) {
	t.Parallel()
	c := newNotifyTestClient(t)
	sub := &Subscription{c: c}
	q := newDeliveryQueue(sub, DeliveryDropOldest, 40)
	var want []uint32
	for n := range uint32(20) {
		q.push(note(n))
		want = append(want, n)
	}
	require.Len(t, q.buf, 32)
	for range 10 {
		d, ok := q.pop()
		require.True(t, ok)
		require.Equal(t, want[0], d.SubscriptionID)
		want = want[1:]
	}
	for n := uint32(20); n < 70; n++ {
		q.push(note(n))
		want = append(want, n)
	}
	require.Len(t, q.buf, 40)
	want = want[len(want)-40:]
	require.Equal(t, uint64(20), q.dropped.Load())
	for _, n := range want {
		d, ok := q.pop()
		require.True(t, ok)
		require.Equal(t, n, d.SubscriptionID)
	}
	_, ok := q.pop()
	require.False(t, ok)
}

// Cancel ends the goroutine of the queue and waits for it, also when the
// server cannot be asked to delete the subscription; what was queued, the
// notification being handed over and what comes later are discarded.
func TestDeliveryQueueCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newNotifyTestClient(t)
		ch := make(chan *PublishNotificationData)
		sub := deliverySub(c, 7, DeliveryDropNewest, 4, ch)
		for n := range uint32(3) {
			sub.notify(context.Background(), note(n))
		}
		synctest.Wait()
		require.Error(t, sub.Cancel(context.Background())) // not connected
		select {
		case <-sub.delivery.done:
		default:
			t.Fatal("the goroutine of the queue did not end with Cancel")
		}
		sub.notify(context.Background(), note(9))
		require.Equal(t, DeliveryStats{Policy: DeliveryDropNewest, QueueSize: 4, Discarded: 4}, sub.DeliveryStats())
		require.Empty(t, c.deliveries)
		require.Empty(t, ch)
		closeClient(c)
	})
}

// Close ends the goroutines of the queues of all subscriptions, and a queue
// is not started any more.
func TestDeliveryQueueClientClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newNotifyTestClient(t)
		a := deliverySub(c, 1, DeliveryDropNewest, 4, make(chan *PublishNotificationData))
		b := deliverySub(c, 2, DeliveryDropOldest, 4, make(chan *PublishNotificationData, 1))
		a.notify(context.Background(), note(1))
		a.notify(context.Background(), note(2))
		b.notify(context.Background(), note(1))
		synctest.Wait()
		require.NoError(t, c.Close(context.Background()))
		for _, s := range []*Subscription{a, b} {
			select {
			case <-s.delivery.done:
			default:
				t.Fatalf("the goroutine of the queue of %d did not end with Close", s.SubscriptionID)
			}
		}
		require.Equal(t, uint64(2), a.DeliveryStats().Discarded)
		require.Equal(t, DeliveryStats{Policy: DeliveryDropOldest, QueueSize: 4, Delivered: 1}, b.DeliveryStats())

		late := deliverySub(c, 3, DeliveryDropNewest, 4, make(chan *PublishNotificationData, 1))
		late.notify(context.Background(), note(1))
		<-late.delivery.done
		require.Equal(t, uint64(1), late.DeliveryStats().Discarded)
	})
}

// An application that closes the channel makes the send panic: the panic is
// recovered and logged, and the notifications are discarded from then on.
// The other subscriptions are not affected.
func TestDeliveryQueueClosedChannel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, logs := callbackClient(t)
		closed := make(chan *PublishNotificationData)
		close(closed)
		sub := deliverySub(c, 1, DeliveryDropNewest, 4, closed)
		other := make(chan *PublishNotificationData, 1)
		ok := deliverySub(c, 2, DeliveryDropNewest, 4, other)
		sub.notify(context.Background(), note(1))
		synctest.Wait()
		<-sub.delivery.done
		sub.notify(context.Background(), note(2))
		require.Equal(t, uint64(2), sub.DeliveryStats().Discarded)
		require.Contains(t, logs.String(), "the notification channel of a Subscription")
		require.Contains(t, logs.String(), "send on closed channel")

		ok.notify(context.Background(), note(3))
		require.Equal(t, []uint32{3}, markers(t, other, 1))
		closeClient(c)
	})
}

// The first notification dropped is logged, once.
func TestDeliveryQueueDropLogged(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, logs := callbackClient(t)
		sub := deliverySub(c, 5, DeliveryDropNewest, 1, make(chan *PublishNotificationData))
		for n := range uint32(5) {
			sub.notify(context.Background(), note(n))
			synctest.Wait()
		}
		require.Equal(t, uint64(3), sub.DeliveryStats().Dropped)
		out := logs.String()
		require.Contains(t, out, "the delivery queue of a subscription is full")
		require.Contains(t, out, "policy=DeliveryDropNewest")
		require.Contains(t, out, "queue_size=1")
		require.Equal(t, 1, strings.Count(out, "the delivery queue of a subscription is full"))
		closeClient(c)
	})
}

// The errors of a subscription and the notifications of its messages go
// through the queue too, in order, and so do the errors the client sends
// from a goroutine of their own.
func TestDeliveryQueueNotifySubscription(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newNotifyTestClient(t)
		ch := make(chan *PublishNotificationData, 8)
		sub := deliverySub(c, 4, DeliveryDropNewest, 8, ch)
		c.subs[4] = sub
		c.notifySubscription(context.Background(), sub, &ua.NotificationMessage{
			NotificationData: []*ua.ExtensionObject{
				ua.NewExtensionObject(&ua.DataChangeNotification{}),
				nil,
				ua.NewExtensionObject(&ua.StatusChangeNotification{Status: ua.StatusBadTimeout}),
			},
		})
		c.notifySubscriptionOfError(context.Background(), 4, ua.StatusBadInternalError)
		synctest.Wait()
		require.Len(t, ch, 4)
		_, isDC := (<-ch).Value.(*ua.DataChangeNotification)
		require.True(t, isDC)
		require.Error(t, (<-ch).Error)
		_, isSC := (<-ch).Value.(*ua.StatusChangeNotification)
		require.True(t, isSC)
		require.ErrorIs(t, (<-ch).Error, ua.StatusBadInternalError)
		require.Equal(t, uint64(4), sub.DeliveryStats().Delivered)
		closeClient(c)
	})
}

// The default delivery allocates nothing; neither does a queue that has
// grown.
func TestDeliveryAllocs(t *testing.T) {
	c := newNotifyTestClient(t)
	ch := make(chan *PublishNotificationData, 1)
	block := &Subscription{Notifs: ch, cancelled: make(chan struct{})}
	d := note(1)
	ctx := context.Background()
	require.Zero(t, testing.AllocsPerRun(100, func() {
		block.notify(ctx, d)
		<-ch
	}))

	queued := &Subscription{c: c}
	queued.delivery = newDeliveryQueue(queued, DeliveryDropOldest, 4)
	for range 4 {
		queued.notify(ctx, d)
	}
	require.Zero(t, testing.AllocsPerRun(100, func() {
		queued.notify(ctx, d) // full: drops the oldest
		_, _ = queued.delivery.pop()
		queued.notify(ctx, d)
	}))
}

// A subscription without a queue has no counters.
func TestDeliveryStatsBlock(t *testing.T) {
	t.Parallel()
	sub, _ := newNotifyTestSub(1)
	require.Equal(t, DeliveryStats{Policy: DeliveryBlock}, sub.DeliveryStats())
	require.Equal(t, "DeliveryBlock", DeliveryBlock.String())
	require.Equal(t, "DeliveryDropOldest", DeliveryDropOldest.String())
}

// Waiting for the goroutine of a queue ends with ctx; the queue stays known
// to the client, whose Close waits for it.
func TestEndDeliveryContext(t *testing.T) {
	t.Parallel()
	c := newNotifyTestClient(t)
	q := newDeliveryQueue(&Subscription{c: c}, DeliveryDropNewest, 1)
	c.deliveries = map[*deliveryQueue]struct{}{q: {}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c.endDelivery(ctx, q)
	require.Contains(t, c.deliveries, q)
}
