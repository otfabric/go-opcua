// SPDX-License-Identifier: MIT

package opcua

import (
	"context"
	"fmt"
	"runtime"
	"testing"
	"testing/synctest"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
)

// fault is the i-th error of a test.
func fault(i int) error {
	return fmt.Errorf("fault %d: %w", i, ua.StatusBadSubscriptionIDInvalid)
}

// TestErrorNotificationsBounded: however many Publish responses report an
// error, a subscription with DeliveryBlock whose consumer does not read
// keeps one error waiting, with no goroutine of its own; the errors between
// are counted as dropped, and the consumer gets the first and the latest
// one.
func TestErrorNotificationsBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newNotifyTestClient(t)
		const subs, faults = 3, 500
		var chans []chan *PublishNotificationData
		var all []*Subscription
		for i := range uint32(subs) {
			ch := make(chan *PublishNotificationData)
			sub := deliverySub(c, i+1, DeliveryBlock, 0, ch)
			c.subs[i+1] = sub
			all, chans = append(all, sub), append(chans, ch)
		}
		ctx := context.Background()
		c.notifyAllSubscriptionsOfError(ctx, fault(0))
		synctest.Wait() // the first errors wait in the sends
		before := runtime.NumGoroutine()
		for i := 1; i < faults; i++ {
			err := fault(i)
			if i%2 == 0 {
				c.notifyAllSubscriptionsOfError(ctx, err)
			} else {
				c.notifySubscriptionOfError(ctx, 1, err)
			}
		}
		require.Equal(t, before, runtime.NumGoroutine(), "no goroutine per error")

		last, lastAll := fault(faults-1).Error(), fault(faults-2).Error()
		for i, ch := range chans {
			require.EqualError(t, (<-ch).Error, fault(0).Error(), "the first error")
			want, n := lastAll, uint64(faults/2)
			if i == 0 {
				want, n = last, faults
			}
			require.EqualError(t, (<-ch).Error, want, "the latest error")
			synctest.Wait()
			require.Equal(t, n-2, all[i].DeliveryStats().Dropped)
			select {
			case d := <-ch:
				t.Fatalf("a third error: %v", d.Error)
			default:
			}
		}
		closeClient(c)
	})
}

// TestErrorNotificationsQueued: with a policy that drops the errors are
// queued like the data.
func TestErrorNotificationsQueued(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newNotifyTestClient(t)
		sub := deliverySub(c, 1, DeliveryDropOldest, 2, make(chan *PublishNotificationData))
		c.subs[1] = sub
		c.notifySubscriptionOfError(context.Background(), 1, ua.StatusBadTimeout)
		synctest.Wait()
		for range 10 {
			c.notifySubscriptionOfError(context.Background(), 1, ua.StatusBadTimeout)
		}
		require.Equal(t, uint64(8), sub.DeliveryStats().Dropped)
		closeClient(c)
	})
}
