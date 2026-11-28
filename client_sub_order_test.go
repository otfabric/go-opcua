// SPDX-License-Identifier: MIT

package opcua_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/receipt"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
	"github.com/stretchr/testify/require"
)

// scriptedPublish is a Publish request the test answers: receive is the
// secure channel receiving the response, finish the goroutine that sent the
// request getting it.
type scriptedPublish struct {
	ctx  context.Context
	acks []*ua.SubscriptionAcknowledgement
	res  *ua.PublishResponse
	ret  chan error
}

// orderTest is a client whose Publish requests the test answers, on a server
// whose Republish the test answers.
type orderTest struct {
	t        *testing.T
	c        *opcua.Client
	requests chan *scriptedPublish

	mu          sync.Mutex
	states      []opcua.ConnState
	recoveries  []opcua.SubscriptionRecoveryEvent
	republished []uint32
	onRepublish func(*ua.RepublishRequest) (*ua.NotificationMessage, ua.StatusCode)
}

func newOrderTest(t *testing.T, opts ...opcua.Option) *orderTest {
	t.Helper()
	o := &orderTest{t: t, requests: make(chan *scriptedPublish, 64)}
	republish := func(_ context.Context, _ *uasc.SecureChannel, r ua.Request, _ uint32) (ua.Response, error) {
		req := r.(*ua.RepublishRequest)
		o.mu.Lock()
		o.republished = append(o.republished, req.RetransmitSequenceNumber)
		fn := o.onRepublish
		o.mu.Unlock()
		res := &ua.RepublishResponse{ResponseHeader: okHeader(req)}
		if fn == nil {
			res.ResponseHeader.ServiceResult = ua.StatusBadMessageNotAvailable
			return res, nil
		}
		res.NotificationMessage, res.ResponseHeader.ServiceResult = fn(req)
		return res, nil
	}
	_, url := newScriptedServer(t, map[uint16]server.Handler{id.RepublishRequestEncodingDefaultBinary: republish})
	o.c = connectCovClient(t, url, append([]opcua.Option{
		opcua.RequestTimeout(30 * time.Second),
		opcua.WithConnStateHandler(func(s opcua.ConnState) {
			o.mu.Lock()
			defer o.mu.Unlock()
			o.states = append(o.states, s)
		}),
		opcua.WithSubscriptionRecoveryHandler(func(ev opcua.SubscriptionRecoveryEvent) {
			o.mu.Lock()
			defer o.mu.Unlock()
			o.recoveries = append(o.recoveries, ev)
		}),
	}, opts...)...)
	restore := opcua.TestingPublishHook(o.c, func(ctx context.Context, _ func([]*ua.SubscriptionAcknowledgement) (*ua.PublishResponse, error), acks []*ua.SubscriptionAcknowledgement) (*ua.PublishResponse, error) {
		p := &scriptedPublish{ctx: ctx, acks: acks, ret: make(chan error, 1)}
		select {
		case o.requests <- p:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		select {
		case err := <-p.ret:
			return p.res, err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})
	cleanup.Register(t, restore)
	return o
}

// subscribe makes a subscription that no Publish response of the server
// reaches.
func (o *orderTest) subscribe() (*opcua.Subscription, chan *opcua.PublishNotificationData) {
	o.t.Helper()
	ch := make(chan *opcua.PublishNotificationData, 64)
	sub, err := o.c.Subscribe(context.Background(), &opcua.SubscriptionParameters{Interval: time.Second}, ch)
	require.NoError(o.t, err)
	return sub, ch
}

// republish sets the answer to Republish requests.
func (o *orderTest) republish(fn func(*ua.RepublishRequest) (*ua.NotificationMessage, ua.StatusCode)) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.onRepublish = fn
}

// asked returns the sequence numbers of the Republish requests.
func (o *orderTest) asked() []uint32 {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]uint32(nil), o.republished...)
}

func (o *orderTest) recovered() []opcua.SubscriptionRecoveryEvent {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]opcua.SubscriptionRecoveryEvent(nil), o.recoveries...)
}

func (o *orderTest) stateLog() []opcua.ConnState {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]opcua.ConnState(nil), o.states...)
}

// receive makes the client receive m for subscription sub as the response to
// its next Publish request.
func (o *orderTest) receive(sub uint32, m *ua.NotificationMessage, available ...uint32) *scriptedPublish {
	o.t.Helper()
	select {
	case p := <-o.requests:
		p.res = &ua.PublishResponse{
			ResponseHeader:           &ua.ResponseHeader{ServiceResult: ua.StatusOK},
			SubscriptionID:           sub,
			NotificationMessage:      m,
			AvailableSequenceNumbers: available,
			Results:                  make([]ua.StatusCode, len(p.acks)),
		}
		receipt.From(p.ctx).Notify(p.res)
		return p
	case <-time.After(10 * time.Second):
		o.t.Fatal("no Publish request outstanding")
		return nil
	}
}

// finish lets the goroutine of the request have the response.
func (p *scriptedPublish) finish() { p.ret <- nil }

// respond receives and finishes.
func (o *orderTest) respond(sub uint32, m *ua.NotificationMessage, available ...uint32) {
	o.t.Helper()
	o.receive(sub, m, available...).finish()
}

// dataMsg is the NotificationMessage with the sequence number seq and a data
// change with the value seq.
func dataMsg(seq uint32) *ua.NotificationMessage {
	return &ua.NotificationMessage{SequenceNumber: seq, PublishTime: time.Now(),
		NotificationData: []*ua.ExtensionObject{ua.NewExtensionObject(&ua.DataChangeNotification{
			MonitoredItems: []*ua.MonitoredItemNotification{{ClientHandle: 1, Value: valueDV(seq)}},
		})}}
}

// keepAliveMsg is a keep-alive with the next sequence number seq.
func keepAliveMsg(seq uint32) *ua.NotificationMessage {
	return &ua.NotificationMessage{SequenceNumber: seq, PublishTime: time.Now()}
}

// requireValues expects the data changes with the values want on ch, in
// order.
func requireValues(t *testing.T, ch <-chan *opcua.PublishNotificationData, want ...uint32) {
	t.Helper()
	var got []uint32
	deadline := time.After(10 * time.Second)
	for range want {
		select {
		case n := <-ch:
			require.NoError(t, n.Error)
			dc, ok := n.Value.(*ua.DataChangeNotification)
			require.True(t, ok, "%T", n.Value)
			got = append(got, dc.MonitoredItems[0].Value.Value.Value().(uint32))
		case <-deadline:
			t.Fatalf("received the values %v, want %v", got, want)
		}
	}
	require.Equal(t, want, got)
}

// requireNoMore expects nothing more on ch. Everything the client was to
// deliver has to be delivered already.
func requireNoMore(t *testing.T, ch <-chan *opcua.PublishNotificationData) {
	t.Helper()
	select {
	case n := <-ch:
		t.Fatalf("delivered: %+v", n)
	case <-time.After(50 * time.Millisecond):
	}
}

// TestPublishOrder_ReceivedFirstIsNoGap: the responses with the messages 2
// and 3 are received in this order, but the goroutine that holds 3 runs first.
// 2 is not missing (it was received), so nothing is republished, and the
// messages are delivered in order, once.
//
// The tests of this file are not parallel: the Publish hook is global while
// it is installed.
func TestPublishOrder_ReceivedFirstIsNoGap(t *testing.T) {
	o := newOrderTest(t)
	sub, ch := o.subscribe()
	_, _ = o.subscribe() // three Publish requests outstanding
	o.respond(sub.SubscriptionID, dataMsg(1), 1)
	requireValues(t, ch, 1)

	two := o.receive(sub.SubscriptionID, dataMsg(2), 1, 2)
	o.respond(sub.SubscriptionID, dataMsg(3), 1, 2, 3)
	requireValues(t, ch, 2, 3)
	two.finish()
	// The goroutine that held 2 is done with it: a Publish request of its
	// own takes the next response.
	o.respond(sub.SubscriptionID, dataMsg(4), 4)
	requireValues(t, ch, 4)
	requireNoMore(t, ch)
	require.Empty(t, o.asked(), "a received message was republished")
}

// TestPublishOrder_FailedRepublishKeepsReceived: 3 is received and shows that
// 2 is missing. While the Republish of 2 is under way 2 itself is received
// (its response had a connection of its own, as on opc.https), and then the
// Republish fails. 2 is delivered, before 3.
func TestPublishOrder_FailedRepublishKeepsReceived(t *testing.T) {
	for name, status := range map[string]ua.StatusCode{
		"not available": ua.StatusBadMessageNotAvailable,
		"error":         ua.StatusBadInternalError,
	} {
		t.Run(name, func(t *testing.T) {
			o := newOrderTest(t)
			sub, ch := o.subscribe()
			_, _ = o.subscribe()
			started, release := make(chan struct{}), make(chan struct{})
			o.republish(func(*ua.RepublishRequest) (*ua.NotificationMessage, ua.StatusCode) {
				close(started)
				<-release
				return nil, status
			})
			o.respond(sub.SubscriptionID, dataMsg(1), 1)
			requireValues(t, ch, 1)

			o.respond(sub.SubscriptionID, dataMsg(3), 1, 2, 3)
			<-started
			two := o.receive(sub.SubscriptionID, dataMsg(2), 1, 2)
			close(release)
			two.finish()
			requireValues(t, ch, 2, 3)
			requireNoMore(t, ch)
			require.Equal(t, []uint32{2}, o.asked())
		})
	}
}

// TestPublishOrder_HeldDuringRepublish: the messages received while a missing
// one is republished wait for it, in order, and a missing message that is
// both received and republished is delivered once.
func TestPublishOrder_HeldDuringRepublish(t *testing.T) {
	o := newOrderTest(t)
	sub, ch := o.subscribe()
	_, _ = o.subscribe()
	started, release := make(chan struct{}), make(chan struct{})
	o.republish(func(req *ua.RepublishRequest) (*ua.NotificationMessage, ua.StatusCode) {
		if req.RetransmitSequenceNumber == 2 {
			close(started)
			<-release
		}
		return dataMsg(req.RetransmitSequenceNumber), ua.StatusOK
	})
	o.respond(sub.SubscriptionID, dataMsg(1), 1)
	requireValues(t, ch, 1)

	o.respond(sub.SubscriptionID, dataMsg(4), 2, 3, 4)
	<-started
	o.respond(sub.SubscriptionID, dataMsg(5), 2, 3, 4, 5)
	o.respond(sub.SubscriptionID, keepAliveMsg(6), 2, 3, 4, 5)
	two := o.receive(sub.SubscriptionID, dataMsg(2), 2)
	close(release)
	requireValues(t, ch, 2, 3, 4, 5)
	two.finish()
	o.respond(sub.SubscriptionID, dataMsg(6), 6)
	requireValues(t, ch, 6)
	requireNoMore(t, ch)
	require.Equal(t, []uint32{2, 3}, o.asked())
}

// TestPublishOrder_OtherSubscriptionDuringRepublish: a Republish that takes
// its time holds up the messages of its own subscription only.
func TestPublishOrder_OtherSubscriptionDuringRepublish(t *testing.T) {
	o := newOrderTest(t)
	sub, ch := o.subscribe()
	other, otherCh := o.subscribe()
	started, release := make(chan struct{}), make(chan struct{})
	o.republish(func(*ua.RepublishRequest) (*ua.NotificationMessage, ua.StatusCode) {
		close(started)
		<-release
		return dataMsg(2), ua.StatusOK
	})
	var once sync.Once
	defer once.Do(func() { close(release) })
	o.respond(sub.SubscriptionID, dataMsg(1), 1)
	requireValues(t, ch, 1)

	o.respond(sub.SubscriptionID, dataMsg(3), 2, 3)
	<-started
	o.respond(other.SubscriptionID, dataMsg(1), 1)
	requireValues(t, otherCh, 1)
	requireNoMore(t, ch)
	once.Do(func() { close(release) })
	requireValues(t, ch, 2, 3)
}

// TestPublishOrder_RepublishFaults: the result codes of a Republish (OPC
// 10000-4 §5.14.6.3) and other faults of it. In a live session none of them
// changes the connection state or touches another subscription, and the
// received message is delivered. Bad_SubscriptionIdInvalid says that the
// subscription is gone: it is recreated, and it alone.
func TestPublishOrder_RepublishFaults(t *testing.T) {
	for _, tc := range []struct {
		status   ua.StatusCode
		recreate bool
	}{
		{ua.StatusBadSubscriptionIDInvalid, true},
		{ua.StatusBadMessageNotAvailable, false},
		{ua.StatusBadServiceUnsupported, false},
		{ua.StatusBadTooManyOperations, false},
		{ua.StatusBadUserAccessDenied, false},
		{ua.StatusBadInternalError, false},
	} {
		t.Run(tc.status.Error(), func(t *testing.T) {
			o := newOrderTest(t, opcua.AutoReconnect(true))
			sub, ch := o.subscribe()
			oldID := sub.SubscriptionID
			sibling, _ := o.subscribe()
			siblingID := sibling.SubscriptionID
			o.republish(func(*ua.RepublishRequest) (*ua.NotificationMessage, ua.StatusCode) { return nil, tc.status })
			o.respond(oldID, dataMsg(1), 1)
			requireValues(t, ch, 1)
			states := len(o.stateLog())

			o.respond(oldID, dataMsg(3), 2, 3)
			requireValues(t, ch, 3)
			if tc.recreate {
				require.Eventually(t, func() bool { return len(o.recovered()) > 0 }, 10*time.Second, time.Millisecond)
				require.NotContains(t, o.c.SubscriptionIDs(), oldID)
			} else {
				require.Contains(t, o.c.SubscriptionIDs(), oldID)
			}
			// A request of the session goes through: whatever the fault was
			// going to start has started.
			_, err := o.c.ReadValue(context.Background(), ua.NewNumericNodeID(0, id.ServerServerStatusState))
			require.NoError(t, err)
			time.Sleep(50 * time.Millisecond)
			require.Len(t, o.stateLog(), states, "the connection state changed: %v", o.stateLog())
			require.Contains(t, o.c.SubscriptionIDs(), siblingID)
			require.Len(t, o.c.SubscriptionIDs(), 2)
			var events []opcua.SubscriptionRecoveryOutcome
			for _, ev := range o.recovered() {
				require.Equal(t, oldID, ev.SubscriptionID)
				events = append(events, ev.Outcome)
			}
			if tc.recreate {
				require.Equal(t, []opcua.SubscriptionRecoveryOutcome{opcua.SubscriptionRecoveryRecreated}, events)
			} else {
				require.Empty(t, events)
			}
		})
	}
}

// TestPublishOrder_RepublishSessionFault: a Republish answered with
// Bad_SessionIdInvalid says that the session is gone, as every other service
// may: the client makes a new one.
func TestPublishOrder_RepublishSessionFault(t *testing.T) {
	o := newOrderTest(t, opcua.AutoReconnect(true), opcua.ReconnectInterval(10*time.Millisecond))
	sub, ch := o.subscribe()
	_, _ = o.subscribe()
	var once sync.Once
	o.republish(func(*ua.RepublishRequest) (*ua.NotificationMessage, ua.StatusCode) {
		st := ua.StatusBadMessageNotAvailable
		once.Do(func() { st = ua.StatusBadSessionIDInvalid })
		return nil, st
	})
	o.respond(sub.SubscriptionID, dataMsg(1), 1)
	requireValues(t, ch, 1)
	states := len(o.stateLog())
	o.respond(sub.SubscriptionID, dataMsg(3), 2, 3)
	requireValues(t, ch, 3)
	require.Eventually(t, func() bool {
		s := o.stateLog()
		return len(s) > states && s[len(s)-1] == opcua.Connected
	}, 10*time.Second, time.Millisecond)
	require.Contains(t, o.stateLog()[states:], opcua.Reconnecting)
}

// TestPublishOrder_GoneWithoutAutoReconnect: without AutoReconnect the
// consumer of a subscription that a Republish finds gone gets the error; the
// connection stays up.
func TestPublishOrder_GoneWithoutAutoReconnect(t *testing.T) {
	o := newOrderTest(t)
	sub, ch := o.subscribe()
	_, _ = o.subscribe()
	o.republish(func(*ua.RepublishRequest) (*ua.NotificationMessage, ua.StatusCode) {
		return nil, ua.StatusBadSubscriptionIDInvalid
	})
	o.respond(sub.SubscriptionID, dataMsg(1), 1)
	requireValues(t, ch, 1)
	o.respond(sub.SubscriptionID, dataMsg(3), 2, 3)
	requireValues(t, ch, 3)
	select {
	case n := <-ch:
		require.ErrorIs(t, n.Error, ua.StatusBadSubscriptionIDInvalid)
	case <-time.After(10 * time.Second):
		t.Fatal("the consumer was not told")
	}
	require.Equal(t, opcua.Connected, o.c.State())
}

// TestPublishOrder_Wire: the secure channel hands the responses over in the
// order it receives them. The goroutine that sent the request answered with
// the value 1 is held up; the value is delivered nevertheless, before the
// next, and nothing is republished.
func TestPublishOrder_Wire(t *testing.T) {
	srv, url := testutil.NewTestServer(t)
	ns := testutil.AddTestNodes(t, srv)
	counter := &requestCounter{}
	c := connectCovClient(t, url, opcua.RequestTimeout(30*time.Second), opcua.WithMetrics(counter))
	ctx := context.Background()
	node := ua.NewStringNodeID(ns.ID(), "IntVar")
	write := func(v int32) {
		t.Helper()
		st, err := c.WriteNodeValue(ctx, node, v)
		require.NoError(t, err)
		require.Equal(t, ua.StatusOK, st)
	}
	write(0)
	value := func(m *ua.NotificationMessage) (int32, bool) {
		for _, d := range m.NotificationData {
			if dc, ok := d.Value.(*ua.DataChangeNotification); ok {
				v, ok := dc.MonitoredItems[0].Value.Value.Value().(int32)
				return v, ok
			}
		}
		return 0, false
	}
	held, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	cleanup.Register(t, opcua.TestingPublishReturnHook(c, func(ctx context.Context, res *ua.PublishResponse) {
		if v, ok := value(res.NotificationMessage); ok && v == 1 {
			once.Do(func() { close(held) })
			select {
			case <-release:
			case <-ctx.Done():
			}
		}
	}))
	ch := make(chan *opcua.PublishNotificationData, 16)
	sub, err := c.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: 20 * time.Millisecond}, ch)
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = sub.Cancel(ctx) })
	_, err = sub.Monitor(ctx, ua.TimestampsToReturnBoth, opcua.NewMonitoredItemCreateRequestWithDefaults(node, ua.AttributeIDValue, 1))
	require.NoError(t, err)
	next := func() int32 {
		t.Helper()
		select {
		case n := <-ch:
			require.NoError(t, n.Error)
			return n.Value.(*ua.DataChangeNotification).MonitoredItems[0].Value.Value.Value().(int32)
		case <-time.After(10 * time.Second):
			t.Fatal("no data change")
			return 0
		}
	}
	require.Equal(t, int32(0), next())
	write(1)
	<-held
	write(2)
	require.Equal(t, int32(1), next())
	require.Equal(t, int32(2), next())
	close(release)
	write(3)
	require.Equal(t, int32(3), next())
	require.Zero(t, counter.take("Republish"), "a received message was republished")
}

// TestPublishOrder_CancelledDuringRepublish: the messages held for a
// subscription cancelled while a Republish is under way are dropped, and the
// republished one with them.
func TestPublishOrder_CancelledDuringRepublish(t *testing.T) {
	o := newOrderTest(t)
	sub, ch := o.subscribe()
	other, otherCh := o.subscribe()
	started, release := make(chan struct{}), make(chan struct{})
	o.republish(func(*ua.RepublishRequest) (*ua.NotificationMessage, ua.StatusCode) {
		close(started)
		<-release
		return dataMsg(2), ua.StatusOK
	})
	o.respond(sub.SubscriptionID, dataMsg(1), 1)
	requireValues(t, ch, 1)
	o.respond(sub.SubscriptionID, dataMsg(3), 2, 3)
	<-started
	o.c.TestingForgetSubscription(sub.SubscriptionID)
	close(release)
	o.respond(other.SubscriptionID, dataMsg(1), 1)
	requireValues(t, otherCh, 1)
	requireNoMore(t, ch)
}

// TestPublishOrder_GapFoundDuringRepublish: a gap in another subscription
// found while a Republish is under way is filled too.
func TestPublishOrder_GapFoundDuringRepublish(t *testing.T) {
	o := newOrderTest(t)
	sub, ch := o.subscribe()
	other, otherCh := o.subscribe()
	started, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	o.republish(func(req *ua.RepublishRequest) (*ua.NotificationMessage, ua.StatusCode) {
		if req.SubscriptionID == sub.SubscriptionID {
			once.Do(func() { close(started) })
			<-release
		}
		return dataMsg(req.RetransmitSequenceNumber), ua.StatusOK
	})
	o.respond(sub.SubscriptionID, dataMsg(1), 1)
	requireValues(t, ch, 1)
	o.respond(other.SubscriptionID, dataMsg(1), 1)
	requireValues(t, otherCh, 1)

	o.respond(sub.SubscriptionID, dataMsg(3), 2, 3)
	<-started
	three := o.receive(other.SubscriptionID, dataMsg(3), 2, 3) // its goroutine is late
	close(release)
	requireValues(t, ch, 2, 3)
	requireValues(t, otherCh, 2, 3)
	three.finish()
	o.respond(other.SubscriptionID, dataMsg(4), 4)
	requireValues(t, otherCh, 4)
}

// TestPublishOrder_RecreationWaitsForRepublish: a subscription that is to be
// recreated (for whatever reason) while a Republish for it is under way
// delivers what it received first.
func TestPublishOrder_RecreationWaitsForRepublish(t *testing.T) {
	o := newOrderTest(t, opcua.AutoReconnect(true))
	sub, ch := o.subscribe()
	oldID := sub.SubscriptionID
	started, release := make(chan struct{}), make(chan struct{})
	o.republish(func(*ua.RepublishRequest) (*ua.NotificationMessage, ua.StatusCode) {
		close(started)
		<-release
		return nil, ua.StatusBadSubscriptionIDInvalid
	})
	o.respond(oldID, dataMsg(1), 1)
	requireValues(t, ch, 1)
	o.respond(oldID, dataMsg(3), 2, 3)
	<-started
	o.c.TestingRecoverSubscription(oldID)
	requireNoMore(t, ch)
	require.Contains(t, o.c.SubscriptionIDs(), oldID, "it waits for the Republish")
	close(release)
	requireValues(t, ch, 3)
	require.Eventually(t, func() bool { return len(o.recovered()) == 1 }, 10*time.Second, time.Millisecond)
	require.NotContains(t, o.c.SubscriptionIDs(), oldID)
}
