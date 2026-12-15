// SPDX-License-Identifier: MIT

package opcua

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/internal/receipt"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// keepAliveFor is the response to a Publish request without acknowledgements
// with a keep-alive of the subscription id.
func keepAliveFor(id, seq uint32) *ua.PublishResponse {
	return &ua.PublishResponse{SubscriptionID: id, NotificationMessage: &ua.NotificationMessage{SequenceNumber: seq}}
}

// TestReceivePublish: a response is queued once, in the order of receipt, and
// not for a request that was given up.
func TestReceivePublish(t *testing.T) {
	t.Parallel()
	c := newNotifyTestClient(t)
	a, b, given := &receivedPublish{}, &receivedPublish{}, &receivedPublish{}
	require.Nil(t, c.nextReceived())
	c.receivePublish(b, &ua.ReadResponse{})
	require.Nil(t, c.nextReceived(), "not a PublishResponse")

	c.receivePublish(b, keepAliveFor(1, 2))
	c.receivePublish(a, keepAliveFor(1, 1))
	c.receivePublish(b, keepAliveFor(1, 3))
	require.False(t, c.abandonPublish(a), "its response was received")
	require.True(t, c.abandonPublish(given))
	c.receivePublish(given, keepAliveFor(1, 4))
	require.Same(t, b, c.nextReceived())
	require.Same(t, a, c.nextReceived())
	require.Nil(t, c.nextReceived())
	require.Equal(t, uint32(2), b.res.NotificationMessage.SequenceNumber)
}

// TestPublish_ReceivedAsItFails: a request that times out just as its
// response is received has its response; its acknowledgements are not sent
// again. Not parallel: the Publish hook is global.
func TestPublish_ReceivedAsItFails(t *testing.T) {
	c, err := NewClient("opc.tcp://example.com:4840", InsecureNoSecurity())
	require.NoError(t, err)
	sub, _ := newNotifyTestSub(5)
	sub.c = c
	c.subMux.Lock()
	c.subs[5] = sub
	c.pendingAcks = []*ua.SubscriptionAcknowledgement{{SubscriptionID: 5, SequenceNumber: 1}}
	c.subMux.Unlock()
	hook := func(ctx context.Context, _ *Client, _ []*ua.SubscriptionAcknowledgement) (*ua.PublishResponse, error) {
		res := keepAliveFor(5, 7)
		res.Results = []ua.StatusCode{ua.StatusOK}
		receipt.From(ctx).Notify(res)
		return nil, ua.StatusBadTimeout
	}
	prev := publishRequestFn.Swap(&hook)
	cleanup.Register(t, func() { publishRequestFn.Store(prev) })
	require.NoError(t, c.publish(context.Background()))
	require.Empty(t, c.pendingAcks)
	require.Equal(t, uint32(7), sub.nextSeq)
}

// TestProcessResponse_HeldWithoutBound: the goroutines of the responses held
// beyond the MaxPublishRequests bound wait for the gap, or the end of ctx.
func TestProcessResponse_HeldWithoutBound(t *testing.T) {
	t.Parallel()
	c, err := NewClient("opc.tcp://example.com:4840", InsecureNoSecurity(), MaxPublishRequests(1))
	require.NoError(t, err)
	sub, _ := newNotifyTestSub(5)
	c.subs[5] = sub
	g := &subscriptionGap{id: 5, sub: sub, done: make(chan struct{})}
	c.gaps[5] = g
	deliver := func(ctx context.Context) <-chan struct{} {
		p := &receivedPublish{}
		c.receivePublish(p, keepAliveFor(5, 9))
		done := make(chan struct{})
		go func() {
			defer close(done)
			c.deliverReceived(ctx, p)
		}()
		return done
	}
	returns := func(done <-chan struct{}) {
		t.Helper()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("it waits")
		}
	}
	returns(deliver(context.Background())) // within the bound
	ctx, cancel := context.WithCancel(context.Background())
	second := deliver(ctx)
	select {
	case <-second:
		t.Fatal("it does not wait")
	case <-time.After(20 * time.Millisecond):
	}
	cancel()
	returns(second)
	third := deliver(context.Background())
	close(g.done)
	returns(third)
	require.Len(t, g.held, 3)
}

// TestAwaitGap: the recreation of a subscription waits for its gap as long
// as a Republish may take.
func TestAwaitGap(t *testing.T) {
	t.Parallel()
	c, err := NewClient("opc.tcp://example.com:4840", InsecureNoSecurity(), RequestTimeout(time.Hour))
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	c.awaitGap(ctx, 5) // no gap
	g := &subscriptionGap{id: 5, done: make(chan struct{})}
	c.gaps[5] = g
	cancel()
	c.awaitGap(ctx, 5) // given up
	close(g.done)
	c.awaitGap(context.Background(), 5) // filled
	g = &subscriptionGap{id: 5, done: make(chan struct{})}
	c.gaps[5] = g
	c.cfg.sechan.RequestTimeout = time.Millisecond
	c.awaitGap(context.Background(), 5) // not filled in time
}

// TestDeliverRepublished_Late: a republished message that a reconnect
// delivered meanwhile is not delivered again.
func TestDeliverRepublished_Late(t *testing.T) {
	t.Parallel()
	c := newNotifyTestClient(t)
	sub, ch := newNotifyTestSub(5)
	sub.nextSeq = 8
	c.subs[5] = sub
	g := &subscriptionGap{id: 5, sub: sub}
	c.deliverRepublished(context.Background(), g, &ua.NotificationMessage{SequenceNumber: 7})
	require.Equal(t, uint32(8), sub.nextSeq)
	require.Empty(t, c.pendingAcks)
	require.Empty(t, ch)
}

// TestSubscriptionGone_Recreated: the end of a subscription that has been
// recreated since is no news.
func TestSubscriptionGone_Recreated(t *testing.T) {
	t.Parallel()
	c := newNotifyTestClient(t)
	sub, ch := newNotifyTestSub(6)
	c.subs[6] = sub
	c.subscriptionGone(context.Background(), &subscriptionGap{id: 5, sub: sub}, ua.StatusBadSubscriptionIDInvalid)
	require.False(t, sub.needsRecreate)
	require.Empty(t, ch)
	require.Empty(t, c.subRecoverCh)
}

func TestCompareSeq(t *testing.T) {
	t.Parallel()
	require.Zero(t, compareSeq(4, 4))
	require.Equal(t, -1, compareSeq(0xFFFFFFFF, 1))
	require.Equal(t, 1, compareSeq(1, 0xFFFFFFFF))
}

// Two Publish requests are outstanding when another session takes the last
// subscription: the server answers one with Good_SubscriptionTransferred and
// then the other with Bad_NoSubscription. The goroutine of the second may run
// first; the message received before it counts, so the subscription is
// forgotten and not recreated.
func TestPublish_NoSubscriptionAfterTransferred(t *testing.T) {
	for _, tt := range []struct {
		name   string
		status ua.StatusCode
		subs   []uint32 // the subscriptions that are left
	}{
		{"taken by another session", ua.StatusGoodSubscriptionTransferred, nil},
		{"ended", ua.StatusBadTimeout, []uint32{7}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c, err := NewClient("opc.tcp://example.com:4840", InsecureNoSecurity(), AutoReconnect(true))
			require.NoError(t, err)
			in := &Session{resp: &ua.CreateSessionResponse{AuthenticationToken: ua.NewNumericNodeID(0, 1)}}
			c.setSession(in)
			sub, ch := newNotifyTestSub(7)
			sub.c = c
			c.subMux.Lock()
			require.NoError(t, c.registerSubscriptionNeedsSubMuxLock(sub, in))
			c.subMux.Unlock()

			first := &receivedPublish{sentIn: new(atomic.Pointer[Session])}
			first.sentIn.Store(in)
			withPublishHook(t, func(context.Context, *Client) (*ua.PublishResponse, error) {
				// The secure channel receives the response to the first
				// request; its goroutine does not run yet.
				c.receivePublish(first, &ua.PublishResponse{
					SubscriptionID: 7,
					Results:        []ua.StatusCode{},
					NotificationMessage: &ua.NotificationMessage{SequenceNumber: 1, NotificationData: []*ua.ExtensionObject{
						ua.NewExtensionObject(&ua.StatusChangeNotification{Status: tt.status}),
					}},
				})
				return nil, ua.StatusBadNoSubscription
			})
			require.ErrorIs(t, c.publish(context.Background()), ua.StatusBadNoSubscription)
			flushDelivery(sub)
			require.Len(t, ch, 1, "the consumer sees the notification")
			_, broken := c.partitionSubscriptions()
			require.Equal(t, tt.subs, broken)
			require.Equal(t, tt.subs, c.SubscriptionIDs())
			require.Len(t, c.subRecoverCh, len(tt.subs))

			// Its goroutine finds the response processed.
			require.Zero(t, c.deliverReceived(context.Background(), first))
			require.Len(t, ch, 1)
		})
	}
}
