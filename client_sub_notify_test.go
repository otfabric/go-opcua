// SPDX-License-Identifier: MIT

package opcua

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/internal/callback"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newNotifyTestClient(t *testing.T) *Client {
	t.Helper()
	c, err := NewClient("opc.tcp://example.com:4840", InsecureNoSecurity())
	require.NoError(t, err)
	return c
}

func newNotifyTestSub(id uint32) (*Subscription, <-chan *PublishNotificationData) {
	ch := make(chan *PublishNotificationData, 8)
	sub := &Subscription{
		SubscriptionID:            id,
		RevisedPublishingInterval: time.Second,
		RevisedMaxKeepAliveCount:  10,
		Notifs:                    ch,
		items:                     make(map[uint32]*monitoredItem),
		params:                    &SubscriptionParameters{},
		cancelled:                 make(chan struct{}),
		appliedID:                 id,
		appliedEnabled:            true,
	}
	sub.delivery = newDeliveryQueue(sub, DeliveryBlock, 0, 22)
	return sub, ch
}

// withQueue gives sub a DeliveryBlock queue, as Subscribe does, and a
// buffered channel if it has none.
func withQueue(sub *Subscription) *Subscription {
	if sub.Notifs == nil {
		sub.Notifs = make(chan *PublishNotificationData, 8)
	}
	sub.delivery = newDeliveryQueue(sub, DeliveryBlock, 0, 22)
	sub.appliedID, sub.appliedEnabled = sub.id(), true
	return sub
}

// flushDelivery hands what the delivery queues of subs hold to their
// channels, on the goroutine of the test, without decoding: the
// subscriptions of newNotifyTestSub have no goroutine of their own.
func flushDelivery(subs ...*Subscription) {
	for _, s := range subs {
		for {
			e, ok, _ := s.delivery.pop()
			if !ok {
				break
			}
			if e.one != nil {
				s.delivery.send(context.Background(), e.one)
			}
			for _, d := range e.many {
				s.delivery.send(context.Background(), d)
			}
		}
	}
}

// startNotifyTestSub makes sub a subscription of c and starts its delivery
// queue, until the test ends.
func startNotifyTestSub(t *testing.T, c *Client, sub *Subscription) *Subscription {
	t.Helper()
	sub.c = c
	if sub.cancelled == nil {
		sub.cancelled = make(chan struct{})
	}
	if sub.delivery == nil {
		sub.delivery = newDeliveryQueue(sub, DeliveryBlock, 0, 22)
		sub.appliedID, sub.appliedEnabled = sub.id(), true
	}
	c.startDelivery(sub.delivery)
	cleanup.Register(t, func() { closeClient(c) })
	return sub
}

func TestRegisterSubscriptionNeedsSubMuxLock(t *testing.T) {
	t.Parallel()
	c := newNotifyTestClient(t)
	c.subMux.Lock()
	defer c.subMux.Unlock()

	sub0, _ := newNotifyTestSub(0)
	require.ErrorIs(t, c.registerSubscriptionNeedsSubMuxLock(sub0, c.Session()), ua.StatusBadSubscriptionIDInvalid)

	sub, _ := newNotifyTestSub(7)
	require.NoError(t, c.registerSubscriptionNeedsSubMuxLock(sub, c.Session()))
	dup, _ := newNotifyTestSub(7)
	err := c.registerSubscriptionNeedsSubMuxLock(dup, c.Session())
	require.Error(t, err)
	assert.ErrorIs(t, err, errors.ErrInvalidSubscriptionID)
}

func TestRepublishSubscription_UnknownID(t *testing.T) {
	t.Parallel()
	c := newNotifyTestClient(t)
	_, err := c.republishSubscription(context.Background(), 404, nil)
	require.ErrorIs(t, err, errors.ErrInvalidSubscriptionID)
}

func TestRecreateSubscription_UnknownID(t *testing.T) {
	t.Parallel()
	c := newNotifyTestClient(t)
	_, err := c.recreateSubscription(context.Background(), 404)
	require.ErrorIs(t, err, ua.StatusBadSubscriptionIDInvalid)
}

func TestUpdatePublishTimeout_UsesMinSubTimeout(t *testing.T) {
	t.Parallel()
	c := newNotifyTestClient(t)
	c.cfg.sechan.RequestTimeout = 100 * time.Millisecond

	slow, _ := newNotifyTestSub(1)
	slow.RevisedPublishingInterval = time.Second
	slow.RevisedMaxKeepAliveCount = 30
	slow.c = c

	fast, _ := newNotifyTestSub(2)
	fast.RevisedPublishingInterval = 200 * time.Millisecond
	fast.RevisedMaxKeepAliveCount = 2
	fast.c = c

	c.subMux.Lock()
	c.subs[1] = slow
	c.subs[2] = fast
	c.updatePublishTimeoutNeedsSubMuxLock()
	c.subMux.Unlock()

	assert.Equal(t, fast.publishTimeout(), c.publishTimeout())
}

func TestNotifySubscription_NilAndInvalid(t *testing.T) {
	t.Parallel()
	c := newNotifyTestClient(t)
	sub, ch := newNotifyTestSub(11)
	startNotifyTestSub(t, c, sub)

	c.notifySubscription(sub, nil)
	msg := <-ch
	require.ErrorIs(t, msg.Error, errors.ErrEmptyResponse)

	c.notifySubscription(sub, &ua.NotificationMessage{
		NotificationData: []*ua.ExtensionObject{nil, {}},
	})
	msg = <-ch
	require.ErrorIs(t, msg.Error, errors.ErrEmptyResponse)
	msg = <-ch
	require.ErrorIs(t, msg.Error, errors.ErrEmptyResponse, "an ExtensionObject without a value")

	c.notifySubscription(sub, &ua.NotificationMessage{
		NotificationData: []*ua.ExtensionObject{
			{Value: "not-a-notification"},
		},
	})
	msg = <-ch
	require.ErrorIs(t, msg.Error, errors.ErrInvalidResponseType)
}

func TestNotifySubscription_DataChange(t *testing.T) {
	t.Parallel()
	c := newNotifyTestClient(t)
	sub, ch := newNotifyTestSub(12)
	startNotifyTestSub(t, c, sub)
	dcn := &ua.DataChangeNotification{}

	c.notifySubscription(sub, &ua.NotificationMessage{
		NotificationData: []*ua.ExtensionObject{{Value: dcn}},
	})
	msg := <-ch
	require.NoError(t, msg.Error)
	assert.Equal(t, dcn, msg.Value)
	assert.Equal(t, uint32(12), msg.SubscriptionID)
}

func TestNotifySubscriptionOfError_KnownAndUnknown(t *testing.T) {
	t.Parallel()
	c := newNotifyTestClient(t)
	sub, ch := newNotifyTestSub(3)
	startNotifyTestSub(t, c, sub)
	c.subMux.Lock()
	c.subs[3] = sub
	c.subMux.Unlock()

	c.notifySubscriptionOfError(context.Background(), 999, assert.AnError)
	c.notifySubscriptionOfError(context.Background(), 3, assert.AnError)
	select {
	case msg := <-ch:
		require.ErrorIs(t, msg.Error, assert.AnError)
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for error notification")
	}
}

func TestNotifyAllSubscriptionsOfError(t *testing.T) {
	t.Parallel()
	c := newNotifyTestClient(t)
	a, ach := newNotifyTestSub(1)
	b, bch := newNotifyTestSub(2)
	startNotifyTestSub(t, c, a)
	startNotifyTestSub(t, c, b)
	c.subMux.Lock()
	c.subs[1] = a
	c.subs[2] = b
	c.subMux.Unlock()

	c.notifyAllSubscriptionsOfError(context.Background(), assert.AnError)
	for _, ch := range []<-chan *PublishNotificationData{ach, bch} {
		select {
		case msg := <-ch:
			require.ErrorIs(t, msg.Error, assert.AnError)
		case <-time.After(10 * time.Second):
			t.Fatal("timed out waiting for error notification")
		}
	}
}

func TestHandleAcksNeedsSubMuxLock(t *testing.T) {
	t.Parallel()
	c := newNotifyTestClient(t)
	c.cfg.logger = callback.NewLogger(slog.Default())
	ackOK := &ua.SubscriptionAcknowledgement{SubscriptionID: 1, SequenceNumber: 1}
	ackRetry := &ua.SubscriptionAcknowledgement{SubscriptionID: 1, SequenceNumber: 2}
	ackBadSub := &ua.SubscriptionAcknowledgement{SubscriptionID: 9, SequenceNumber: 3}
	ackUnknownSeq := &ua.SubscriptionAcknowledgement{SubscriptionID: 1, SequenceNumber: 4}

	c.subMux.Lock()
	c.pendingAcks = []*ua.SubscriptionAcknowledgement{}
	c.handleAcksNeedsSubMuxLock([]*ua.SubscriptionAcknowledgement{ackOK, ackRetry, ackBadSub, ackUnknownSeq}, []ua.StatusCode{
		ua.StatusOK,
		ua.StatusBadTimeout,
		ua.StatusBadSubscriptionIDInvalid,
		ua.StatusBadSequenceNumberUnknown,
	})
	require.Len(t, c.pendingAcks, 1)
	assert.Equal(t, ackRetry, c.pendingAcks[0])

	// A response with another number of results says nothing about the
	// acknowledgements: they are dropped, and the pending ones are kept.
	ackPending := &ua.SubscriptionAcknowledgement{SubscriptionID: 1, SequenceNumber: 5}
	c.pendingAcks = []*ua.SubscriptionAcknowledgement{ackPending}
	c.handleAcksNeedsSubMuxLock([]*ua.SubscriptionAcknowledgement{ackOK}, nil)
	assert.Equal(t, []*ua.SubscriptionAcknowledgement{ackPending}, c.pendingAcks)
	c.handleAcksNeedsSubMuxLock([]*ua.SubscriptionAcknowledgement{ackRetry}, []ua.StatusCode{ua.StatusBadTimeout})
	assert.Equal(t, []*ua.SubscriptionAcknowledgement{ackPending, ackRetry}, c.pendingAcks, "a retry is added to the pending ones")

	// A refused acknowledgement is not sent again without end.
	ackRetry = &ua.SubscriptionAcknowledgement{SubscriptionID: 1, SequenceNumber: 6}
	c.ackRetries = map[*ua.SubscriptionAcknowledgement]int{}
	for range maxAckRetries + 1 {
		c.pendingAcks = nil
		c.handleAcksNeedsSubMuxLock([]*ua.SubscriptionAcknowledgement{ackRetry}, []ua.StatusCode{ua.StatusBadTimeout})
	}
	assert.Empty(t, c.pendingAcks)
	assert.Empty(t, c.ackRetries)
	c.handleAcksNeedsSubMuxLock([]*ua.SubscriptionAcknowledgement{ackRetry}, []ua.StatusCode{ua.StatusBadTimeout})
	assert.NotEmpty(t, c.ackRetries)
	c.handleAcksNeedsSubMuxLock([]*ua.SubscriptionAcknowledgement{ackRetry}, nil)
	assert.Empty(t, c.ackRetries)
	c.subMux.Unlock()
}

func TestHandleNotificationNeedsSubMuxLock(t *testing.T) {
	t.Parallel()
	c := newNotifyTestClient(t)
	sub, _ := newNotifyTestSub(5)
	sub.nextSeq = 10

	c.subMux.Lock()
	c.handleNotificationNeedsSubMuxLock(sub, &ua.PublishResponse{
		SubscriptionID: 5,
		NotificationMessage: &ua.NotificationMessage{
			SequenceNumber:   10,
			NotificationData: nil,
		},
	})
	assert.Equal(t, uint32(10), sub.nextSeq)
	assert.Empty(t, c.pendingAcks)

	c.handleNotificationNeedsSubMuxLock(sub, &ua.PublishResponse{
		SubscriptionID: 5,
		NotificationMessage: &ua.NotificationMessage{
			SequenceNumber: 10,
			NotificationData: []*ua.ExtensionObject{
				{Value: &ua.DataChangeNotification{}},
			},
		},
	})
	assert.Equal(t, uint32(10), sub.lastSeq)
	assert.Equal(t, uint32(11), sub.nextSeq)
	require.Len(t, c.pendingAcks, 1)
	assert.Equal(t, uint32(5), c.pendingAcks[0].SubscriptionID)
	assert.Equal(t, uint32(10), c.pendingAcks[0].SequenceNumber)
	c.subMux.Unlock()
}

func TestResumeSubscriptions_Signals(t *testing.T) {
	t.Parallel()
	c := newNotifyTestClient(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c.resumeSubscriptions(ctx)

	ctx = context.Background()
	c.resumeSubscriptions(ctx)
	select {
	case <-c.resumech:
	default:
		t.Fatal("expected resume signal")
	}
}
