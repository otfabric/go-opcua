// SPDX-License-Identifier: MIT

package opcua

import (
	"context"
	"fmt"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
)

// errorSub is a subscription with DeliveryBlock whose consumer reads errors
// only when the test does.
func errorSub(t *testing.T, c *Client, id uint32) (*Subscription, chan *PublishNotificationData) {
	t.Helper()
	ch := make(chan *PublishNotificationData)
	sub := &Subscription{
		SubscriptionID: id, Notifs: ch, c: c,
		items:     make(map[uint32]*monitoredItem),
		params:    &SubscriptionParameters{},
		cancelled: make(chan struct{}),
	}
	c.subMux.Lock()
	c.subs[id] = sub
	c.subMux.Unlock()
	cleanup.Register(t, func() { close(sub.cancelled) })
	return sub, ch
}

// fault is the i-th error of a test.
func fault(i int) error {
	return fmt.Errorf("fault %d: %w", i, ua.StatusBadSubscriptionIDInvalid)
}

// sending reports whether a goroutine hands errors of sub to its channel.
func sending(sub *Subscription) bool {
	sub.errMu.Lock()
	defer sub.errMu.Unlock()
	return sub.errSending
}

// TestErrorNotificationsBounded: however many Publish responses report an
// error, a subscription whose consumer does not read keeps one goroutine and
// one error waiting; the errors between are counted as dropped, and the
// consumer gets the first and the latest one.
func TestErrorNotificationsBounded(t *testing.T) {
	c := newNotifyTestClient(t)
	const subs, faults = 3, 500
	var chans []chan *PublishNotificationData
	var all []*Subscription
	for i := range uint32(subs) {
		sub, ch := errorSub(t, c, i+1)
		all, chans = append(all, sub), append(chans, ch)
	}
	ctx := context.Background()
	before := runtime.NumGoroutine()
	for i := range faults {
		err := fault(i)
		if i%2 == 0 {
			c.notifyAllSubscriptionsOfError(ctx, err)
		} else {
			c.notifySubscriptionOfError(ctx, 1, err)
		}
	}
	require.LessOrEqual(t, runtime.NumGoroutine()-before, subs, "one goroutine per subscription")

	last, lastAll := fault(faults-1).Error(), fault(faults-2).Error()
	for i, ch := range chans {
		first := <-ch
		require.EqualError(t, first.Error, fault(0).Error(), "the first error")
		want, n := lastAll, uint64(faults/2)
		if i == 0 {
			want, n = last, faults
		}
		require.EqualError(t, (<-ch).Error, want, "the latest error")
		require.Eventually(t, func() bool { return !sending(all[i]) }, 5*time.Second, time.Millisecond)
		require.Equal(t, n-2, all[i].DeliveryStats().Dropped)
		select {
		case d := <-ch:
			t.Fatalf("a third error: %v", d.Error)
		default:
		}
	}

	// The next error is handed over by a goroutine again.
	c.notifySubscriptionOfError(ctx, 2, ua.StatusBadTimeout)
	require.Equal(t, ua.StatusBadTimeout, (<-chans[1]).Error)
}

// TestErrorNotificationsQueued: with a delivery queue the errors are queued
// like the data, with no goroutine.
func TestErrorNotificationsQueued(t *testing.T) {
	c := newNotifyTestClient(t)
	sub, _ := errorSub(t, c, 1)
	sub.delivery = newDeliveryQueue(sub, DeliveryDropOldest, 2)
	before := runtime.NumGoroutine()
	for range 10 {
		c.notifySubscriptionOfError(context.Background(), 1, ua.StatusBadTimeout)
	}
	require.Equal(t, before, runtime.NumGoroutine())
	require.Equal(t, uint64(8), sub.DeliveryStats().Dropped)
}

// TestErrorNotificationsEnd: an error that cannot be handed over because the
// subscription ended does not keep the goroutine, and the errors after it are
// handed over by another.
func TestErrorNotificationsEnd(t *testing.T) {
	c := newNotifyTestClient(t)
	sub, _ := errorSub(t, c, 1)
	ctx, cancel := context.WithCancel(context.Background())
	c.notifySubscriptionOfError(ctx, 1, ua.StatusBadTimeout)
	c.notifySubscriptionOfError(ctx, 1, ua.StatusBadTimeout)
	cancel()
	require.Eventually(t, func() bool { return !sending(sub) }, 5*time.Second, time.Millisecond)
}
