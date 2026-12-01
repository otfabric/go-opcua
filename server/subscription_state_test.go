// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// stateFixture is a Subscription that runs on the clock of a synctest bubble:
// its publishing interval is 100 ms, its keep-alive count 3 and its lifetime
// count 10. Its connection is gone, so that only the Publish requests it takes
// are seen.
type stateFixture struct {
	t    *testing.T
	srv  *Server
	svc  *SubscriptionService
	sub  *Subscription
	hdr  *ua.RequestHeader
	done chan struct{}
}

func runState(t *testing.T, test func(f *stateFixture)) {
	t.Helper()
	newTestServer() // what is cached for all tests is not of the bubble
	synctest.Test(t, func(t *testing.T) {
		f := &stateFixture{t: t, srv: newTestServer(), done: make(chan struct{})}
		f.svc, f.sub, f.hdr = newTestSubscription(f.srv)
		f.sub.Channel = scNone()
		f.sub.publishingEnabled = true
		f.srv.diag.enabled.Store(true)
		go func() { defer close(f.done); f.sub.run() }()
		test(f)
		f.svc.DeleteSubscription(f.sub.ID)
		<-f.done
	})
}

// at lets the time pass to ms milliseconds after begin.
func (f *stateFixture) at(begin time.Time, ms int) {
	time.Sleep(time.Until(begin.Add(time.Duration(ms) * time.Millisecond)))
	synctest.Wait()
}

func (f *stateFixture) publish(sess *session, id uint32) {
	sess.PublishRequests <- PubReq{ID: id, Channel: f.sub.Channel, Req: &ua.PublishRequest{RequestHeader: &ua.RequestHeader{}}}
	synctest.Wait()
}

// queued requires n Publish requests to wait in the queue of the session.
func (f *stateFixture) queued(n int, msg string) {
	f.t.Helper()
	require.Len(f.t, f.sub.Session.PublishRequests, n, msg)
}

func (f *stateFixture) ended() bool {
	synctest.Wait()
	select {
	case <-f.done:
		return true
	default:
		return false
	}
}

// TestSubscriptionState_FirstMessage: "the first Message is sent at the end of
// the first publishing cycle", a keep-alive if there is nothing to report, and
// the next keep-alives "when the maximum keep-alive count is reached" (Part 4
// §5.14.1.1, §5.14.1.2 rows 7 and 15), also while publishing is disabled.
func TestSubscriptionState_FirstMessage(t *testing.T) {
	for name, enabled := range map[string]bool{"Enabled": true, "Disabled": false} {
		t.Run(name, func(t *testing.T) {
			runState(t, func(f *stateFixture) {
				f.sub.Mu.Lock()
				f.sub.publishingEnabled = enabled
				f.sub.Mu.Unlock()
				begin := time.Now()
				for id := range uint32(3) {
					f.publish(f.sub.Session, id)
				}
				f.at(begin, 50)
				f.queued(3, "the first publishing cycle")
				f.at(begin, 150)
				f.queued(2, "its end")
				f.at(begin, 350)
				f.queued(2, "two cycles without notifications")
				f.at(begin, 450)
				f.queued(1, "three")
				f.at(begin, 650)
				f.queued(1, "two more")
				f.at(begin, 750)
				f.queued(0, "three more")
				require.Zero(t, f.sub.seq.Load(), "keep-alives use no sequence number")
				require.Zero(t, f.sub.lifetimeCount.Load())
			})
		})
	}
}

// TestSubscriptionState_LateKeepAlive: without a queued Publish request "the
// Server waits for the next one to be received and sends the keep-alive
// immediately" (Part 4 §5.14.1.1, §5.14.1.2 rows 8, 11 and 17).
func TestSubscriptionState_LateKeepAlive(t *testing.T) {
	runState(t, func(f *stateFixture) {
		begin := time.Now()
		f.at(begin, 250)
		require.Equal(t, uint32(2), f.sub.lifetimeCount.Load())
		f.publish(f.sub.Session, 1)
		f.queued(0, "the first message")
		require.Equal(t, 250*time.Millisecond, time.Since(begin))
		require.Zero(t, f.sub.lifetimeCount.Load())

		f.at(begin, 550)
		f.publish(f.sub.Session, 2)
		f.queued(0, "the keep-alive due at 500 ms")
		f.publish(f.sub.Session, 3)
		f.queued(1, "one keep-alive")

		// Publishing is disabled and nothing is due until 800 ms.
		f.at(begin, 750)
		f.queued(1, "two cycles")
		f.at(begin, 850)
		f.queued(0, "three")
		f.sub.Mu.Lock()
		f.sub.publishingEnabled = false
		f.sub.Mu.Unlock()
		f.at(begin, 1250)
		f.publish(f.sub.Session, 4)
		f.queued(0, "the keep-alive of a disabled subscription")
		require.Zero(t, f.sub.seq.Load())
	})
}

// TestSubscriptionState_LateModify: ModifySubscription changes the publishing
// interval also while the subscription waits for a Publish request.
func TestSubscriptionState_LateModify(t *testing.T) {
	runState(t, func(f *stateFixture) {
		begin := time.Now()
		f.at(begin, 150)
		resp, err := f.svc.ModifySubscription(context.Background(), nil, &ua.ModifySubscriptionRequest{
			RequestHeader: f.hdr, SubscriptionID: f.sub.ID,
			RequestedPublishingInterval: 1000, RequestedLifetimeCount: 10, RequestedMaxKeepAliveCount: 3,
		}, 1)
		require.NoError(t, err)
		require.Equal(t, ua.StatusOK, resp.Header().ServiceResult)
		synctest.Wait()
		require.Zero(t, f.sub.lifetimeCount.Load())
		f.at(begin, 1100)
		require.Zero(t, f.sub.lifetimeCount.Load())
		f.at(begin, 1200)
		require.Equal(t, uint32(1), f.sub.lifetimeCount.Load())
		f.publish(f.sub.Session, 1)
		f.queued(0, "the first message")

		// While it counts, and by the request itself.
		f.sub.ModifyChannel <- &ua.ModifySubscriptionRequest{
			RequestedPublishingInterval: 100, RequestedLifetimeCount: 10, RequestedMaxKeepAliveCount: 3,
		}
		f.at(begin, 1350)
		require.Equal(t, uint32(1), f.sub.lifetimeCount.Load())
	})
}

// TestSubscriptionState_LateTransfer: a subscription that waits for a Publish
// request and is transferred leaves those of its old session to the others
// there (Part 4 §5.14.7: they are requests of that session).
func TestSubscriptionState_LateTransfer(t *testing.T) {
	runState(t, func(f *stateFixture) {
		begin := time.Now()
		f.at(begin, 150)
		old, sess := f.sub.Session, f.srv.sb.NewSession()
		f.other()
		f.sub.Mu.Lock()
		f.sub.moveLocked(sess)
		f.sub.Mu.Unlock()
		f.publish(old, 1)
		require.Len(t, old.PublishRequests, 1)
		f.publish(sess, 2)
		f.queued(0, "the first message")
		require.Len(t, old.PublishRequests, 1)
	})
}

// TestSubscriptionState_Lifetime: the Subscription is closed "when this
// counter reaches the value calculated for the lifetime of a Subscription",
// and "Any Service call that uses the SubscriptionId ... resets the lifetime
// counter" (Part 4 §5.14.1.1).
func TestSubscriptionState_Lifetime(t *testing.T) {
	runState(t, func(f *stateFixture) {
		begin := time.Now()
		f.at(begin, 950)
		require.Equal(t, uint32(9), f.sub.lifetimeCount.Load())
		_, err := f.svc.SetPublishingMode(context.Background(), nil, &ua.SetPublishingModeRequest{
			RequestHeader: f.hdr, SubscriptionIDs: []uint32{f.sub.ID}, PublishingEnabled: true,
		}, 1)
		require.NoError(t, err)
		f.at(begin, 1850)
		require.False(t, f.ended())
		f.at(begin, 1950)
		require.True(t, f.ended())
		require.Empty(t, f.svc.Subs)
	})
	// Before a keep-alive is due.
	runState(t, func(f *stateFixture) {
		begin := time.Now()
		f.sub.Mu.Lock()
		f.sub.RevisedMaxKeepAliveCount, f.sub.RevisedLifetimeCount = 100, 3
		f.sub.Mu.Unlock()
		f.publish(f.sub.Session, 1)
		f.at(begin, 350)
		f.queued(0, "the first message")
		require.False(t, f.ended())
		f.at(begin, 450)
		require.True(t, f.ended())
	})
}

// TestSubscriptionLifetime_Services: the Services that reset the lifetime
// counter, when the Subscription is assigned to the Session of the call (Part
// 4 §5.14.1.2, Table 79 rows 18 to 27).
func TestSubscriptionLifetime_Services(t *testing.T) {
	srv := newTestServer()
	svc, sub, hdr := newTestSubscription(srv)
	items := srv.MonitoredItemService
	other := &ua.RequestHeader{AuthenticationToken: srv.sb.NewSession().AuthTokenID}
	ctx := context.Background()
	calls := []struct {
		name string
		call func(h *ua.RequestHeader) (ua.Response, error)
	}{
		{"ModifySubscription", func(h *ua.RequestHeader) (ua.Response, error) {
			return svc.ModifySubscription(ctx, nil, &ua.ModifySubscriptionRequest{RequestHeader: h, SubscriptionID: sub.ID}, 1)
		}},
		{"SetPublishingMode", func(h *ua.RequestHeader) (ua.Response, error) {
			return svc.SetPublishingMode(ctx, nil, &ua.SetPublishingModeRequest{RequestHeader: h, SubscriptionIDs: []uint32{sub.ID}}, 1)
		}},
		{"Republish", func(h *ua.RequestHeader) (ua.Response, error) {
			return svc.Republish(ctx, nil, &ua.RepublishRequest{RequestHeader: h, SubscriptionID: sub.ID, RetransmitSequenceNumber: 1}, 1)
		}},
		{"CreateMonitoredItems", func(h *ua.RequestHeader) (ua.Response, error) {
			return items.CreateMonitoredItems(ctx, nil, &ua.CreateMonitoredItemsRequest{RequestHeader: h, SubscriptionID: sub.ID}, 1)
		}},
		{"ModifyMonitoredItems", func(h *ua.RequestHeader) (ua.Response, error) {
			return items.ModifyMonitoredItems(ctx, nil, &ua.ModifyMonitoredItemsRequest{RequestHeader: h, SubscriptionID: sub.ID}, 1)
		}},
		{"SetMonitoringMode", func(h *ua.RequestHeader) (ua.Response, error) {
			return items.SetMonitoringMode(ctx, nil, &ua.SetMonitoringModeRequest{RequestHeader: h, SubscriptionID: sub.ID}, 1)
		}},
		{"SetTriggering", func(h *ua.RequestHeader) (ua.Response, error) {
			return items.SetTriggering(ctx, nil, &ua.SetTriggeringRequest{RequestHeader: h, SubscriptionID: sub.ID}, 1)
		}},
		{"DeleteMonitoredItems", func(h *ua.RequestHeader) (ua.Response, error) {
			return items.DeleteMonitoredItems(ctx, nil, &ua.DeleteMonitoredItemsRequest{RequestHeader: h, SubscriptionID: sub.ID}, 1)
		}},
		{"TransferSubscriptions", func(h *ua.RequestHeader) (ua.Response, error) {
			return svc.TransferSubscriptions(ctx, nil, &ua.TransferSubscriptionsRequest{RequestHeader: h, SubscriptionIDs: []uint32{sub.ID}}, 1)
		}},
	}
	for _, c := range calls {
		t.Run(c.name, func(t *testing.T) {
			sub.lifetimeCount.Store(5)
			if c.name != "TransferSubscriptions" {
				_, _ = c.call(other)
				require.Equal(t, uint32(5), sub.lifetimeCount.Load(), "another session")
			}
			_, _ = c.call(hdr)
			require.Zero(t, sub.lifetimeCount.Load())
		})
	}

	// A transfer that is refused leaves it, one that moves the subscription
	// does not (rows 23 to 27).
	sub.lifetimeCount.Store(5)
	transfer := func() ua.StatusCode {
		resp, err := svc.TransferSubscriptions(ctx, scNone(), &ua.TransferSubscriptionsRequest{RequestHeader: other, SubscriptionIDs: []uint32{sub.ID}}, 1)
		require.NoError(t, err)
		return resp.(*ua.TransferSubscriptionsResponse).Results[0].StatusCode
	}
	require.Equal(t, ua.StatusBadUserAccessDenied, transfer())
	require.Equal(t, uint32(5), sub.lifetimeCount.Load())
	asAlice(sub.Session)
	asAlice(srv.sb.peek(other.AuthenticationToken))
	require.Equal(t, ua.StatusOK, transfer())
	require.Zero(t, sub.lifetimeCount.Load())
}
