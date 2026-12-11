// SPDX-License-Identifier: MIT

package opcua

import (
	"bytes"
	"context"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/internal/callback"

	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

func TestMaxPublishRequestsOption(t *testing.T) {
	t.Parallel()
	cfg, err := ApplyConfig()
	require.NoError(t, err)
	require.Equal(t, DefaultMaxPublishRequests, cfg.publishRequestBound())
	cfg, err = ApplyConfig(MaxPublishRequests(3))
	require.NoError(t, err)
	require.Equal(t, 3, cfg.publishRequestBound())
	_, err = ApplyConfig(MaxPublishRequests(0))
	require.ErrorContains(t, err, "MaxPublishRequests")
}

// TestPublishRequestTarget: one Publish request per subscription and one
// more, within the MaxPublishRequests bound and the limit the server set in
// the current session; a limit learnt in another session does not count.
func TestPublishRequestTarget(t *testing.T) {
	t.Parallel()
	c, err := NewClient("opc.tcp://example.com:4840", InsecureNoSecurity(), MaxPublishRequests(4))
	require.NoError(t, err)
	session := &Session{}
	c.setSession(session)
	require.Equal(t, 1, c.publishRequestTarget(), "without subscriptions")
	c.subMux.Lock()
	for id := range uint32(2) {
		c.subs[id+1] = &Subscription{}
	}
	c.subMux.Unlock()
	require.Equal(t, 3, c.publishRequestTarget())
	c.subMux.Lock()
	for id := range uint32(5) {
		c.subs[id+10] = &Subscription{}
	}
	c.subMux.Unlock()
	require.Equal(t, 4, c.publishRequestTarget(), "the bound")

	c.lowerPublishLimit(session, 3)
	require.Equal(t, 2, c.publishRequestTarget(), "the server held the 2 others")
	c.lowerPublishLimit(session, 5)
	require.Equal(t, 2, c.publishRequestTarget(), "a higher limit does not raise it")
	c.lowerPublishLimit(session, 1)
	require.Equal(t, 1, c.publishRequestTarget(), "at least one")
	c.lowerPublishLimit(session, 0)
	require.Equal(t, 1, c.publishRequestTarget())

	c.setSession(&Session{})
	require.Equal(t, 4, c.publishRequestTarget(), "a new session starts from the bound")
	c.lowerPublishLimit(c.Session(), 3)
	require.Equal(t, 2, c.publishRequestTarget(), "a limit of an earlier session is replaced")
}

// TestPublish_TooManyPublishRequestsLowersLimit: Bad_TooManyPublishRequests
// for one of three outstanding Publish requests leaves the session with two.
func TestPublish_TooManyPublishRequestsLowersLimit(t *testing.T) {
	c, err := NewClient("opc.tcp://example.com:4840", InsecureNoSecurity())
	require.NoError(t, err)
	session := &Session{}
	c.setSession(session)
	c.publishOutstanding.Store(2)
	ack := &ua.SubscriptionAcknowledgement{SubscriptionID: 1, SequenceNumber: 2}
	c.subMux.Lock()
	c.pendingAcks = []*ua.SubscriptionAcknowledgement{ack}
	c.subMux.Unlock()
	var sent []*ua.SubscriptionAcknowledgement
	hook := func(_ context.Context, _ *Client, acks []*ua.SubscriptionAcknowledgement) (*ua.PublishResponse, error) {
		sent = acks
		return nil, ua.StatusBadTooManyPublishRequests
	}
	prev := publishRequestFn.Swap(&hook)
	cleanup.Register(t, func() { publishRequestFn.Store(prev) })

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.ErrorIs(t, c.publish(ctx), context.Canceled)
	require.Equal(t, []*ua.SubscriptionAcknowledgement{ack}, sent, "the request carried the pending acks")
	require.Equal(t, []*ua.SubscriptionAcknowledgement{ack}, c.pendingAcks, "and got them back when it failed")
	l := c.publishLimit.Load()
	require.NotNil(t, l)
	require.Same(t, session, l.session)
	require.Equal(t, 2, l.limit)
}

// TestPublish_DeletesOrphanSubscription: a Publish response for a
// subscription the client does not know, after a CreateSubscription request
// was lost, makes the publish loop delete that subscription; the delete
// fails here without a connection, so the lost request stays counted.
func TestPublish_DeletesOrphanSubscription(t *testing.T) {
	var logs bytes.Buffer
	c, err := NewClient("opc.tcp://example.com:4840", InsecureNoSecurity(),
		WithLogger(slog.New(callback.SyncHandler{Handler: slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})})))
	require.NoError(t, err)
	c.setSession(&Session{})
	c.subCreatesLost.Store(1)
	hook := func(context.Context, *Client, []*ua.SubscriptionAcknowledgement) (*ua.PublishResponse, error) {
		return &ua.PublishResponse{SubscriptionID: 9, Results: []ua.StatusCode{},
			NotificationMessage: &ua.NotificationMessage{SequenceNumber: 1}}, nil
	}
	prev := publishRequestFn.Swap(&hook)
	cleanup.Register(t, func() { publishRequestFn.Store(prev) })

	require.NoError(t, c.publish(context.Background()))
	require.Contains(t, logs.String(), "publish: deleting unknown subscription failed")
	require.Contains(t, logs.String(), "sub_id=9")
	require.Equal(t, int32(1), c.subCreatesLost.Load())
}

// TestMonitorSubscriptions_Outstanding: the publish loop keeps
// publishRequestTarget requests outstanding at once, takes a request that
// returns while it is paused, and waits for the outstanding requests when it
// stops.
func TestMonitorSubscriptions_Outstanding(t *testing.T) {
	c, err := NewClient("opc.tcp://example.com:4840", InsecureNoSecurity(), MaxPublishRequests(3))
	require.NoError(t, err)
	c.setSession(&Session{})
	c.subMux.Lock()
	for id := range uint32(5) {
		c.subs[id+1] = &Subscription{}
	}
	c.subMux.Unlock()

	var mu sync.Mutex
	inflight, peak := 0, 0
	started := make(chan struct{}, 16)
	release := make(chan struct{})
	hook := func(ctx context.Context, cl *Client, _ []*ua.SubscriptionAcknowledgement) (*ua.PublishResponse, error) {
		if cl != c {
			return nil, ua.StatusBadServerNotConnected
		}
		mu.Lock()
		inflight++
		peak = max(peak, inflight)
		mu.Unlock()
		started <- struct{}{}
		select {
		case <-release:
		case <-ctx.Done():
		}
		mu.Lock()
		inflight--
		mu.Unlock()
		return nil, ua.StatusBadTimeout
	}
	prev := publishRequestFn.Swap(&hook)
	cleanup.Register(t, func() { publishRequestFn.Store(prev) })

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	c.setPublishPaused(false)
	go func() {
		defer close(done)
		c.monitorSubscriptions(ctx)
	}()
	for range 3 {
		<-started
	}
	select {
	case <-started:
		t.Fatal("a fourth request")
	case <-time.After(50 * time.Millisecond):
	}

	// Paused, the loop takes the requests that return and sends no new one.
	c.setPublishPaused(true)
	release <- struct{}{}
	mu.Lock()
	require.Equal(t, 3, peak)
	mu.Unlock()

	// Stopped, it waits for the requests still outstanding.
	cancel()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("the publish loop did not stop")
	}
	mu.Lock()
	defer mu.Unlock()
	require.Zero(t, inflight, "no request outlives the loop")
}

// TestHandleNotification_OlderKeepAlive: a keep-alive with a sequence number
// before the next expected one does not take the sequence numbers back.
func TestHandleNotification_OlderKeepAlive(t *testing.T) {
	t.Parallel()
	c := newNotifyTestClient(t)
	sub, _ := newNotifyTestSub(5)
	sub.nextSeq = 10
	c.subMux.Lock()
	defer c.subMux.Unlock()
	c.handleNotificationNeedsSubMuxLock(sub, &ua.PublishResponse{SubscriptionID: 5, NotificationMessage: &ua.NotificationMessage{SequenceNumber: 9}})
	require.Equal(t, uint32(10), sub.nextSeq)
	c.handleNotificationNeedsSubMuxLock(sub, &ua.PublishResponse{SubscriptionID: 5, NotificationMessage: &ua.NotificationMessage{SequenceNumber: 12}})
	require.Equal(t, uint32(12), sub.nextSeq)
}

func TestSeqBefore(t *testing.T) {
	t.Parallel()
	require.True(t, seqBefore(1, 2))
	require.False(t, seqBefore(2, 2))
	require.False(t, seqBefore(3, 2))
	require.True(t, seqBefore(0xFFFFFFFF, 1), "across the wrap")
	require.False(t, seqBefore(1, 0xFFFFFFFF))
}

func TestMissingSequenceNumbers(t *testing.T) {
	t.Parallel()
	res := func(seq uint32, available ...uint32) *ua.PublishResponse {
		return &ua.PublishResponse{NotificationMessage: &ua.NotificationMessage{SequenceNumber: seq}, AvailableSequenceNumbers: available}
	}
	require.Nil(t, missingSequenceNumbers(1, &ua.PublishResponse{}), "no message")
	require.Nil(t, missingSequenceNumbers(5, res(5, 3, 4, 5)), "the expected one")
	require.Nil(t, missingSequenceNumbers(5, res(4, 3, 4)), "an older one")
	require.Nil(t, missingSequenceNumbers(5, res(8)), "no retransmission queue")
	require.Equal(t, []uint32{5, 6, 7}, missingSequenceNumbers(5, res(8, 8, 7, 3, 6, 5, 6, 9)), "in order, once, between next and the message")
	require.Equal(t, []uint32{0xFFFFFFFF, 0, 1}, missingSequenceNumbers(0xFFFFFFFF, res(2, 1, 0, 0xFFFFFFFF)), "across the wrap")
}

func TestRestorePendingAcks(t *testing.T) {
	t.Parallel()
	c := newNotifyTestClient(t)
	a := &ua.SubscriptionAcknowledgement{SubscriptionID: 1, SequenceNumber: 1}
	b := &ua.SubscriptionAcknowledgement{SubscriptionID: 1, SequenceNumber: 2}
	c.pendingAcks = []*ua.SubscriptionAcknowledgement{b}
	c.restorePendingAcks(nil)
	require.Equal(t, []*ua.SubscriptionAcknowledgement{b}, c.pendingAcks)
	c.restorePendingAcks([]*ua.SubscriptionAcknowledgement{a})
	require.Equal(t, []*ua.SubscriptionAcknowledgement{a, b}, c.pendingAcks, "the older ones first")
}

// TestDeliverPublishResponse_DuringRecoveryHandlesAcks: a response that
// arrives during a recovery is left to the republishing, but answers for the
// acknowledgements its request carried.
func TestDeliverPublishResponse_DuringRecoveryHandlesAcks(t *testing.T) {
	t.Parallel()
	c := newNotifyTestClient(t)
	retry := &ua.SubscriptionAcknowledgement{SubscriptionID: 1, SequenceNumber: 3}
	done := &ua.SubscriptionAcknowledgement{SubscriptionID: 1, SequenceNumber: 2}
	c.setPublishRecovering(true)
	require.Zero(t, c.deliverPublishResponseOf(context.Background(), &ua.PublishResponse{
		SubscriptionID:      1,
		Results:             []ua.StatusCode{ua.StatusOK, ua.StatusBadTimeout},
		NotificationMessage: &ua.NotificationMessage{SequenceNumber: 4},
	}, nil, []*ua.SubscriptionAcknowledgement{done, retry}))
	require.Equal(t, []*ua.SubscriptionAcknowledgement{retry}, c.pendingAcks)
}
