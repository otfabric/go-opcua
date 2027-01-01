// SPDX-License-Identifier: MIT

package opcua_test

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uacp"
	"github.com/otfabric/go-opcua/uasc"
)

// What recoveryRig does with a message between client and server.
type verdict int

const (
	forward verdict = iota
	drop            // the message is lost, the connection stays up
	cut             // the message is lost with the connection
)

// recoveryRig is a client that is connected to a server through a proxy that
// sees every request and response, on a connection without security.
type recoveryRig struct {
	t     *testing.T
	srv   *server.Server
	proxy *testutil.ChaosProxy
	ns    *server.NodeNameSpace
	c     *opcua.Client
	rec   *recorder

	mu       sync.Mutex
	requests []ua.Request
	hide     bool // drop the notification messages
	hidden   int  // the notification messages dropped
	onMsg    func(msg any) verdict
	// answer replaces the response of the server to Republish and
	// TransferSubscriptions when it returns one or an error.
	answer func(req ua.Request, res ua.Response) (ua.Response, error)
	// refuse replaces a response by a fault with the status it returns.
	refuse func(msg any) (ua.StatusCode, bool)
}

// newRecoveryRig returns a rig whose client is the user alice: an anonymous
// one cannot transfer its subscriptions without message security.
func newRecoveryRig(t *testing.T, opts ...opcua.Option) *recoveryRig {
	t.Helper()
	return newAnonymousRecoveryRig(t, append(testutil.AsUser("alice"), opts...)...)
}

func newAnonymousRecoveryRig(t *testing.T, opts ...opcua.Option) *recoveryRig {
	t.Helper()
	r := &recoveryRig{t: t, rec: &recorder{}, proxy: testutil.NewChaosProxy(t, "", 1)}
	var srv atomic.Pointer[server.Server]
	answered := func(h func() server.Handler) server.Handler {
		return func(ctx context.Context, sc *uasc.SecureChannel, req ua.Request, reqID uint32) (ua.Response, error) {
			r.mu.Lock()
			answer := r.answer
			r.mu.Unlock()
			res, err := h()(ctx, sc, req, reqID)
			if answer != nil && err == nil {
				return answer(req, res)
			}
			return res, err
		}
	}
	r.srv = startScriptedServer(t, map[uint16]server.Handler{
		id.RepublishRequestEncodingDefaultBinary: answered(func() server.Handler {
			return srv.Load().SubscriptionService.Republish
		}),
		id.TransferSubscriptionsRequestEncodingDefaultBinary: answered(func() server.Handler {
			return srv.Load().SubscriptionService.TransferSubscriptions
		}),
	}, append(testutil.UserServer(), server.EndPoint("localhost", r.proxy.Port()), server.ListenOn("localhost:0"))...)
	srv.Store(r.srv)
	r.ns = testutil.AddTestNodes(t, r.srv)
	r.proxy.SetBackend(fmt.Sprintf("localhost:%d", r.srv.Port()))
	r.proxy.SetFrameMangle(testutil.ClientToServer, r.message)
	r.proxy.SetFrameMangle(testutil.ServerToClient, r.message)
	r.c = newCovClient(t, r.proxy.EndpointURL(), append(r.rec.options(), opts...)...)
	if err := r.c.Connect(context.Background()); err != nil {
		t.Fatalf("connect: %v (proxy to server: %v)", err, r.proxy.DialErr())
	}
	return r
}

// messageHeaders is the size of the message, symmetric security and sequence
// header of a message without security.
const messageHeaders = 24

// message is the frame mangle function of the proxy.
func (r *recoveryRig) message(frame []byte) [][]byte {
	if string(frame[:4]) != "MSGF" || len(frame) < messageHeaders {
		return [][]byte{frame}
	}
	_, msg, err := ua.DecodeService(frame[messageHeaders:])
	if err != nil {
		return [][]byte{frame}
	}
	r.mu.Lock()
	if req, ok := msg.(ua.Request); ok {
		r.requests = append(r.requests, req)
	}
	v := forward
	if p, ok := msg.(*ua.PublishResponse); ok && r.hide && p.NotificationMessage != nil && len(p.NotificationMessage.NotificationData) > 0 {
		r.hidden++
		v = drop
	}
	if v == forward && r.onMsg != nil {
		v = r.onMsg(msg)
	}
	if res, ok := msg.(ua.Response); ok && r.refuse != nil {
		if status, ok := r.refuse(msg); ok {
			frame = serviceFault(r.t, frame, res, status)
		}
	}
	r.mu.Unlock()
	if v == cut {
		r.proxy.DropAll()
	}
	if v != forward {
		return nil
	}
	return [][]byte{frame}
}

// on sets what happens to the messages between client and server.
func (r *recoveryRig) on(f func(msg any) verdict) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.onMsg = f
}

// answers sets what the server answers to Republish and
// TransferSubscriptions.
func (r *recoveryRig) answers(f func(req ua.Request, res ua.Response) (ua.Response, error)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.answer = f
}

// refuses sets which responses are replaced by a fault.
func (r *recoveryRig) refuses(f func(msg any) (ua.StatusCode, bool)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.refuse = f
}

// serviceFault is frame with a fault in place of the response res.
func serviceFault(t *testing.T, frame []byte, res ua.Response, status ua.StatusCode) []byte {
	h := *res.Header()
	h.ServiceResult = status
	fault := &ua.ServiceFault{ResponseHeader: &h}
	buf := ua.NewBuffer(slices.Clone(frame[:messageHeaders]))
	buf.WriteStruct(ua.NewFourByteExpandedNodeID(0, ua.ServiceTypeID(fault)))
	buf.WriteStruct(fault)
	if err := buf.Error(); err != nil {
		t.Errorf("fault: %v", err)
	}
	out := buf.Bytes()
	binary.LittleEndian.PutUint32(out[4:], uint32(len(out)))
	return out
}

// republished returns the sequence numbers asked for so far.
func (r *recoveryRig) republished() (seqs []uint32) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, req := range r.requests {
		if req, ok := req.(*ua.RepublishRequest); ok {
			seqs = append(seqs, req.RetransmitSequenceNumber)
		}
	}
	return seqs
}

// count returns the number of requests of type T so far.
func count[T ua.Request](r *recoveryRig) (n int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, req := range r.requests {
		if _, ok := req.(T); ok {
			n++
		}
	}
	return n
}

// set gives the node a value on the server.
func (r *recoveryRig) set(node string, v int32) {
	r.t.Helper()
	nodeID := ua.NewStringNodeID(r.ns.ID(), node)
	n := r.ns.Node(nodeID)
	require.NotNil(r.t, n)
	require.NoError(r.t, n.SetAttribute(ua.AttributeIDValue, valueDV(v)))
	r.ns.ChangeNotification(nodeID)
}

// rigSub is a subscription to one node.
type rigSub struct {
	r    *recoveryRig
	sub  *opcua.Subscription
	id   uint32
	node string
	ch   chan *opcua.PublishNotificationData
}

func (r *recoveryRig) subscribe(node string) *rigSub {
	r.t.Helper()
	ctx := context.Background()
	s := &rigSub{r: r, node: node, ch: make(chan *opcua.PublishNotificationData, 64)}
	if node != "IntVar" {
		r.ns.Objects().AddRef(r.ns.AddNewVariableStringNode(node, int32(0)), id.HasComponent, true)
	}
	r.set(node, 0)
	var err error
	// No keep-alives: the server answers Publish requests with values only.
	s.sub, err = r.c.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: 10 * time.Millisecond}, s.ch)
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

// next returns the next value the consumer receives; an error fails the test.
func (s *rigSub) next() int32 {
	s.r.t.Helper()
	select {
	case n := <-s.ch:
		require.NoError(s.r.t, n.Error)
		dc, ok := n.Value.(*ua.DataChangeNotification)
		require.True(s.r.t, ok, "%T", n.Value)
		require.Len(s.r.t, dc.MonitoredItems, 1)
		return dc.MonitoredItems[0].Value.Value.Value().(int32)
	case <-time.After(recoveryTimeout):
		states, events := s.r.rec.snapshot()
		s.r.t.Fatalf("no value; states %v, events %+v, republished %v", states, events, s.r.republished())
		return 0
	}
}

// miss sets the values one by one; the notification messages with them are
// sent by the server and lost.
func (s *rigSub) miss(values ...int32) {
	s.r.t.Helper()
	s.r.mu.Lock()
	s.r.hide = true
	s.r.mu.Unlock()
	for _, v := range values {
		s.r.mu.Lock()
		want := s.r.hidden + 1
		s.r.mu.Unlock()
		s.r.set(s.node, v)
		require.Eventually(s.r.t, func() bool {
			s.r.mu.Lock()
			defer s.r.mu.Unlock()
			return s.r.hidden == want
		}, recoveryTimeout, time.Millisecond, "notification with %d not sent", v)
	}
}

// recover makes the client recover from lost, the first loss of the
// connection or session, and waits until it is connected again.
func (r *recoveryRig) recover(lost func()) {
	r.t.Helper()
	r.mu.Lock()
	r.hide = false
	r.mu.Unlock()
	r.rec.reset()
	lost()
	// Longer than recoveryTimeout: a recovery that starts over reconnects up
	// to maxRecoveryAttempts times.
	require.Eventually(r.t, func() bool {
		states, _ := r.rec.snapshot()
		return slices.Contains(states, opcua.Disconnected) &&
			states[len(states)-1] == opcua.Connected && r.c.State() == opcua.Connected
	}, 6*recoveryTimeout, 5*time.Millisecond, "client did not recover")
}

// outcomes returns the recovery events by subscription.
func (r *recoveryRig) outcomes() map[uint32][]opcua.SubscriptionRecoveryEvent {
	_, events := r.rec.snapshot()
	out := map[uint32][]opcua.SubscriptionRecoveryEvent{}
	for _, ev := range events {
		out[ev.SubscriptionID] = append(out[ev.SubscriptionID], ev)
	}
	return out
}

// nth returns a function that returns v for the n-th message f matches and
// forwards the others.
func nth(n int, v verdict, f func(msg any) bool) func(msg any) verdict {
	seen := 0
	return func(msg any) verdict {
		if f(msg) {
			if seen++; seen == n {
				return v
			}
		}
		return forward
	}
}

func isMsg[T any](msg any) bool { _, ok := msg.(T); return ok }

// The connection or the session is lost again while the recovery is under
// way. "The goal is to reconnect without losing information" (OPC 10000-4
// §6.7): the client re-establishes the connection once more, transfers the
// subscription if the server has not answered TransferSubscriptions (§5.14.7),
// and continues with the Republish (§5.14.6) of the message it expects next.
//
// Regression: the client took the lost connection for the refusal of the
// server to republish or transfer, and created a new subscription. The
// consumer lost the messages and received an error.
func TestRecovery_InterruptedAgain(t *testing.T) {
	t.Parallel()
	var (
		dropped = func(r *recoveryRig) { r.proxy.DropAll() }
		invalid = func(r *recoveryRig) { r.c.TestingInjectChannelError(ua.StatusBadSessionIDInvalid) }

		republish = func(status ua.StatusCode) func(r *recoveryRig) {
			return func(r *recoveryRig) {
				n := 0
				r.answers(func(req ua.Request, res ua.Response) (ua.Response, error) {
					if isMsg[*ua.RepublishRequest](req) {
						if n++; n == 2 {
							return nil, status
						}
					}
					return res, nil
				})
			}
		}
		message = func(n int, v verdict, f func(msg any) bool) func(r *recoveryRig) {
			return func(r *recoveryRig) { r.on(nth(n, v, f)) }
		}
	)
	tests := []struct {
		name  string
		lost  func(r *recoveryRig) // the first loss
		again func(r *recoveryRig) // arms the second one
		// want are the sequence numbers asked for until the last missed
		// message is there.
		want      []uint32
		transfers int // TransferSubscriptions requests
		// nothingToDo: the second one is answered with Bad_NothingToDo
		// (OPC 10000-4 §5.14.7.4), without available sequence numbers.
		nothingToDo bool
		opts        []opcua.Option
	}{
		{"restored/republish request", dropped, message(2, cut, isMsg[*ua.RepublishRequest]), []uint32{2, 3, 3}, 0, false, nil},
		{"restored/republish response", dropped, message(2, cut, isMsg[*ua.RepublishResponse]), []uint32{2, 3, 3}, 0, false, nil},
		{"restored/first republish request", dropped, message(1, cut, isMsg[*ua.RepublishRequest]), []uint32{2, 2, 3}, 0, false, nil},
		{"transferred/republish request", invalid, message(2, cut, isMsg[*ua.RepublishRequest]), []uint32{2, 3, 3}, 1, false, nil},
		{"transferred/republish response", invalid, message(1, cut, isMsg[*ua.RepublishResponse]), []uint32{2, 2, 3}, 1, false, nil},
		{"transferred/republish not answered", invalid, message(2, drop, isMsg[*ua.RepublishResponse]), []uint32{2, 3, 3}, 1, false,
			[]opcua.Option{opcua.RequestTimeout(5 * time.Second)}},
		{"transfer request", invalid, message(1, cut, isMsg[*ua.TransferSubscriptionsRequest]), []uint32{2, 3}, 2, false, nil},
		{"transfer response", invalid, message(1, cut, isMsg[*ua.TransferSubscriptionsResponse]), []uint32{2, 3}, 2, true, nil},
		{"namespaces of the new session", invalid, message(1, cut, isMsg[*ua.ReadRequest]), []uint32{2, 3}, 1, false, nil},
		{"activate request", dropped, message(1, cut, isMsg[*ua.ActivateSessionRequest]), []uint32{2, 3}, 0, false, nil},
		{"activate response", dropped, message(1, cut, isMsg[*ua.ActivateSessionResponse]), []uint32{2, 3}, 0, false, nil},
		{"activate not answered", dropped, message(1, drop, isMsg[*ua.ActivateSessionResponse]), []uint32{2, 3}, 0, false,
			[]opcua.Option{opcua.RequestTimeout(5 * time.Second)}},
		{"activate request of the new session", invalid, message(1, cut, isMsg[*ua.ActivateSessionRequest]), []uint32{2, 3}, 1, false, nil},
		{"activate response of the new session", invalid, message(1, cut, isMsg[*ua.ActivateSessionResponse]), []uint32{2, 3}, 1, false, nil},
		{"republish/session invalid", dropped, republish(ua.StatusBadSessionIDInvalid), []uint32{2, 3, 3}, 0, false, nil},
		{"republish/session closed", dropped, republish(ua.StatusBadSessionClosed), []uint32{2, 3, 3}, 0, false, nil},
		{"republish/session not activated", dropped, republish(ua.StatusBadSessionNotActivated), []uint32{2, 3, 3}, 0, false, nil},
		{"republish/secure channel invalid", dropped, republish(ua.StatusBadSecureChannelIDInvalid), []uint32{2, 3, 3}, 0, false, nil},
		{"transfer/session invalid", invalid, func(r *recoveryRig) {
			var once sync.Once
			r.answers(func(req ua.Request, res ua.Response) (_ ua.Response, err error) {
				if isMsg[*ua.TransferSubscriptionsRequest](req) {
					once.Do(func() { res, err = nil, ua.StatusBadSessionIDInvalid })
				}
				return res, err
			})
		}, []uint32{2, 3}, 2, true, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := newRecoveryRig(t, tt.opts...)
			s := r.subscribe("IntVar")
			session := r.c.Session().SessionID().String()
			s.miss(10, 20)
			tt.again(r)
			r.recover(func() { tt.lost(r) })

			require.Equal(t, int32(10), s.next())
			require.Equal(t, int32(20), s.next())
			got := r.republished()
			require.GreaterOrEqual(t, len(got), len(tt.want), "%v", got)
			require.Equal(t, tt.want, got[:len(tt.want)])
			require.Equal(t, []uint32{s.id}, r.c.SubscriptionIDs(), "the subscription is not recreated")
			require.Equal(t, tt.transfers, count[*ua.TransferSubscriptionsRequest](r))
			require.Equal(t, tt.transfers > 0, session != r.c.Session().SessionID().String())

			// One event, for the recovery as a whole.
			evs := r.outcomes()
			require.Len(t, evs, 1)
			require.Len(t, evs[s.id], 1)
			require.Equal(t, opcua.SubscriptionRecoveryRepublished, evs[s.id][0].Outcome, "%+v", evs)
			require.Contains(t, evs[s.id][0].Detail, "2 notifications")
			require.Equal(t, tt.transfers == 0, evs[s.id][0].SessionReactivated, "%+v", evs)
			require.Equal(t, tt.transfers > 0 && !tt.nothingToDo, slices.Contains(evs[s.id][0].AvailableSequenceNumbers, 3), "%+v", evs)

			// Publishing goes on.
			r.set("IntVar", 30)
			require.Equal(t, int32(30), s.next())
			require.Empty(t, s.ch)
		})
	}
}

// The event tells a subscription that was transferred to a new session from one
// that stayed in the session of the client, which was activated again.
//
// Regression: both were reported as transferred.
func TestRecovery_SessionReactivated(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name        string
		lost        func(r *recoveryRig)
		transfers   int
		detail      string
		reactivated bool
	}{
		{"reactivated", func(r *recoveryRig) { r.proxy.DropAll() }, 0, "kept, its session was reactivated", true},
		{"transferred", func(r *recoveryRig) { r.c.TestingInjectChannelError(ua.StatusBadSessionIDInvalid) }, 1, "transferred", false},
	} {
		for _, missed := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/missed %v", tt.name, missed), func(t *testing.T) {
				t.Parallel()
				r := newRecoveryRig(t)
				s := r.subscribe("IntVar")
				want := opcua.SubscriptionRecoveryTransferred
				if missed {
					s.miss(10)
					want = opcua.SubscriptionRecoveryRepublished
				}
				r.recover(func() { tt.lost(r) })
				if missed {
					require.Equal(t, int32(10), s.next())
				}
				require.Equal(t, tt.transfers, count[*ua.TransferSubscriptionsRequest](r))
				evs := r.outcomes()[s.id]
				require.Len(t, evs, 1)
				require.Equal(t, want, evs[0].Outcome)
				require.Equal(t, tt.reactivated, evs[0].SessionReactivated)
				require.True(t, strings.HasPrefix(evs[0].Detail, tt.detail), evs[0].Detail)
			})
		}
	}
}

// The server keeps a notification message that the client did not get, so that
// Republish returns it, and drops it once the client has acknowledged it
// (OPC 10000-4 §5.14.1.1 and §5.14.6).
func TestRepublish_UntilAcknowledged(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	r := newRecoveryRig(t)
	s := r.subscribe("IntVar") // the message 1
	s.miss(10)                 // the message 2

	for range 2 { // Republish does not acknowledge it
		res, err := r.c.Republish(ctx, s.id, 2)
		require.NoError(t, err)
		require.EqualValues(t, 2, res.NotificationMessage.SequenceNumber)
		require.Len(t, res.NotificationMessage.NotificationData, 1)
		dc, ok := res.NotificationMessage.NotificationData[0].Value.(*ua.DataChangeNotification)
		require.True(t, ok)
		require.Equal(t, int32(10), dc.MonitoredItems[0].Value.Value.Value())
	}

	// With the message 3 the client finds the gap, fetches the message 2 and
	// acknowledges both in its next Publish requests.
	r.mu.Lock()
	r.hide = false
	r.mu.Unlock()
	r.set("IntVar", 20)
	require.Equal(t, int32(10), s.next())
	require.Equal(t, int32(20), s.next())
	for _, seq := range []uint32{1, 2, 3} {
		require.Eventually(t, func() bool {
			_, err := r.c.Republish(ctx, s.id, seq)
			return errors.Is(err, ua.StatusBadMessageNotAvailable)
		}, recoveryTimeout, time.Millisecond, "the server still has the message %d", seq)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var acked []uint32
	for _, req := range r.requests {
		if p, ok := req.(*ua.PublishRequest); ok {
			for _, a := range p.SubscriptionAcknowledgements {
				acked = append(acked, a.SequenceNumber)
			}
		}
	}
	require.Subset(t, acked, []uint32{1, 2, 3})
}

// The connection is lost in one subscription's turn: the others continue from
// where they are as well, and each has one event for the recovery.
func TestRecovery_InterruptedAgainSubscriptions(t *testing.T) {
	t.Parallel()
	r := newRecoveryRig(t)
	a, b := r.subscribe("IntVar"), r.subscribe("IntVar2")
	a.miss(10)
	b.miss(11)
	// The messages 2 and 3 (there is none) of one, the message 2 of the other.
	r.on(nth(3, cut, isMsg[*ua.RepublishRequest]))
	r.recover(r.proxy.DropAll)

	require.Equal(t, int32(10), a.next())
	require.Equal(t, int32(11), b.next())
	require.ElementsMatch(t, []uint32{a.id, b.id}, r.c.SubscriptionIDs())
	evs := r.outcomes()
	require.Len(t, evs, 2)
	for _, s := range []*rigSub{a, b} {
		require.Len(t, evs[s.id], 1)
		require.Equal(t, opcua.SubscriptionRecoveryRepublished, evs[s.id][0].Outcome)
		require.Contains(t, evs[s.id][0].Detail, "1 notifications")
		require.Empty(t, s.ch)
	}
}

// A message the server does not have any more is a gap, also when the
// connection is lost before the client has asked for it.
func TestRecovery_InterruptedAgainGap(t *testing.T) {
	t.Parallel()
	r := newRecoveryRig(t)
	s := r.subscribe("IntVar")
	r.answers(func(_ ua.Request, res ua.Response) (ua.Response, error) {
		switch res := res.(type) {
		case *ua.TransferSubscriptionsResponse:
			res.Results[0].AvailableSequenceNumbers = []uint32{5}
		case *ua.RepublishResponse:
			return nil, ua.StatusBadMessageNotAvailable
		}
		return res, nil
	})
	r.on(nth(1, cut, isMsg[*ua.RepublishRequest]))
	r.recover(func() { r.c.TestingInjectChannelError(ua.StatusBadSessionIDInvalid) })

	evs := r.outcomes()
	require.Len(t, evs[s.id], 1)
	require.Equal(t, opcua.SubscriptionRecoveryUnrecoverableGap, evs[s.id][0].Outcome)
	require.Equal(t, []uint32{5}, evs[s.id][0].AvailableSequenceNumbers)
}

// TransferSubscriptions whose response was lost is sent again, and the server
// answers Bad_NothingToDo: "the Subscription is already owned by the Session"
// (OPC 10000-4 §5.14.7.4). The subscription counts as one of the new session.
func TestRecovery_TransferNothingToDo(t *testing.T) {
	t.Parallel()
	r := newRecoveryRig(t)
	s := r.subscribe("IntVar")
	s.miss(10)
	var transfers int
	r.answers(func(_ ua.Request, res ua.Response) (ua.Response, error) {
		if res, ok := res.(*ua.TransferSubscriptionsResponse); ok {
			if transfers++; transfers == 2 {
				res.Results[0] = &ua.TransferResult{StatusCode: ua.StatusBadNothingToDo}
			}
		}
		return res, nil
	})
	r.on(nth(1, cut, isMsg[*ua.TransferSubscriptionsResponse]))
	r.recover(func() { r.c.TestingInjectChannelError(ua.StatusBadSessionIDInvalid) })
	require.Equal(t, int32(10), s.next())
	require.Equal(t, []uint32{s.id}, r.c.SubscriptionIDs())
	require.Equal(t, opcua.SubscriptionRecoveryRepublished, r.outcomes()[s.id][0].Outcome)

	require.Equal(t, 2, count[*ua.TransferSubscriptionsRequest](r))
	require.True(t, s.sub.TestingInSession(r.c.Session()))
}

// A server that refuses to transfer the subscription, as it has to when the
// client is anonymous and has no message security (OPC 10000-4 §5.14.7.1): the
// subscription is recreated, and its consumer and the recovery event tell. The
// client does not republish the one it was refused.
func TestRecovery_TransferRefused(t *testing.T) {
	t.Parallel()
	r := newAnonymousRecoveryRig(t)
	s := r.subscribe("IntVar")
	s.miss(10)
	r.recover(func() { r.c.TestingInjectChannelError(ua.StatusBadSessionIDInvalid) })
	evs := r.outcomes()
	require.Len(t, evs[s.id], 1)
	require.Equal(t, opcua.SubscriptionRecoveryRecreated, evs[s.id][0].Outcome)
	require.Contains(t, evs[s.id][0].Detail, "StatusBadUserAccessDenied")
	require.Empty(t, r.republished())
	require.NotContains(t, r.c.SubscriptionIDs(), s.id)
	require.Equal(t, int32(10), s.next(), "the value missed is the initial one of the new subscription")
}

// The server says that the subscription is gone: "If the Republish returns
// Bad_SubscriptionIdInvalid, then the Client needs to create a new
// Subscription" (OPC 10000-4 §6.7).
func TestRecovery_SubscriptionGone(t *testing.T) {
	t.Parallel()
	r := newRecoveryRig(t)
	s := r.subscribe("IntVar")
	r.answers(func(ua.Request, ua.Response) (ua.Response, error) { return nil, ua.StatusBadSubscriptionIDInvalid })
	r.recover(r.proxy.DropAll)
	evs := r.outcomes()
	require.Len(t, evs[s.id], 1)
	require.Equal(t, opcua.SubscriptionRecoveryRecreated, evs[s.id][0].Outcome)
	require.NotContains(t, r.c.SubscriptionIDs(), s.id)
	require.Len(t, r.republished(), 1)
	require.Equal(t, int32(0), s.next())
}

// A server that loses the connection, or the session, whenever the client
// sends the same request does not keep the client from ever being connected
// again: after maxRecoveryAttempts the subscription is recreated.
func TestRecovery_AttemptsBounded(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		lost  func(r *recoveryRig)
		again func(r *recoveryRig)
		count func(r *recoveryRig) int
	}{
		{"republish cut", func(r *recoveryRig) { r.proxy.DropAll() }, func(r *recoveryRig) {
			r.on(func(msg any) verdict {
				if isMsg[*ua.RepublishRequest](msg) {
					return cut
				}
				return forward
			})
		}, count[*ua.RepublishRequest]},
		{"republish session invalid", func(r *recoveryRig) { r.proxy.DropAll() }, func(r *recoveryRig) {
			r.answers(func(ua.Request, ua.Response) (ua.Response, error) { return nil, ua.StatusBadSessionIDInvalid })
		}, count[*ua.RepublishRequest]},
		{"transfer cut", func(r *recoveryRig) { r.c.TestingInjectChannelError(ua.StatusBadSessionIDInvalid) }, func(r *recoveryRig) {
			r.on(func(msg any) verdict {
				if isMsg[*ua.TransferSubscriptionsRequest](msg) {
					return cut
				}
				return forward
			})
		}, count[*ua.TransferSubscriptionsRequest]},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := newRecoveryRig(t)
			s := r.subscribe("IntVar")
			tt.again(r)
			r.recover(func() { tt.lost(r) })
			require.Equal(t, opcua.TestingMaxRecoveryAttempts, tt.count(r))
			evs := r.outcomes()
			require.Len(t, evs[s.id], 1)
			require.Equal(t, opcua.SubscriptionRecoveryRecreated, evs[s.id][0].Outcome)
			// the initial value of the new subscription, and no error before it
			require.Equal(t, int32(0), s.next())
			r.set("IntVar", 30)
			require.Equal(t, int32(30), s.next())
		})
	}
}

// token returns the authentication token of the client's first session.
func (r *recoveryRig) token() *ua.NodeID {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, req := range r.requests {
		if req, ok := req.(*ua.ActivateSessionRequest); ok {
			return req.RequestHeader.AuthenticationToken
		}
	}
	return nil
}

// activations returns the number of ActivateSession requests of the session
// with the authentication token.
func (r *recoveryRig) activations(token *ua.NodeID) (n int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, req := range r.requests {
		if req, ok := req.(*ua.ActivateSessionRequest); ok && req.RequestHeader.AuthenticationToken.Equal(token) {
			n++
		}
	}
	return n
}

// A server that closes the connection whenever the client activates its
// session, as one may that does not know the session any more, gets a new
// session after maxRecoveryAttempts: the subscriptions are transferred and no
// message is lost.
func TestRecovery_ActivateAttemptsBounded(t *testing.T) {
	t.Parallel()
	r := newRecoveryRig(t)
	s := r.subscribe("IntVar")
	s.miss(10, 20)
	session := r.c.Session().SessionID().String()
	token := r.token()
	require.Equal(t, 1, r.activations(token))
	r.on(func(msg any) verdict {
		if req, ok := msg.(*ua.ActivateSessionRequest); ok && req.RequestHeader.AuthenticationToken.Equal(token) {
			return cut
		}
		return forward
	})
	r.recover(r.proxy.DropAll)

	require.Equal(t, 1+opcua.TestingMaxRecoveryAttempts, r.activations(token))
	require.NotEqual(t, session, r.c.Session().SessionID().String())
	require.Equal(t, 1, count[*ua.TransferSubscriptionsRequest](r))
	require.Equal(t, int32(10), s.next())
	require.Equal(t, int32(20), s.next())
	require.Equal(t, []uint32{s.id}, r.c.SubscriptionIDs())
	require.Equal(t, opcua.SubscriptionRecoveryRepublished, r.outcomes()[s.id][0].Outcome)
}

// The attempts are those of one loss: an activation that succeeds starts the
// count again.
func TestRecovery_ActivateAttemptsPerLoss(t *testing.T) {
	t.Parallel()
	r := newRecoveryRig(t)
	s := r.subscribe("IntVar")
	s.miss(10)
	session := r.c.Session().SessionID().String()
	var activated, republished int
	r.on(func(msg any) verdict {
		switch msg.(type) {
		case *ua.ActivateSessionRequest:
			// Every attempt but the last is lost, then those after the
			// Republish once more.
			if activated++; activated%opcua.TestingMaxRecoveryAttempts != 0 {
				return cut
			}
		case *ua.RepublishRequest:
			if republished++; republished == 1 {
				return cut
			}
		}
		return forward
	})
	r.recover(r.proxy.DropAll)
	require.Equal(t, 2*opcua.TestingMaxRecoveryAttempts, activated)
	require.Equal(t, session, r.c.Session().SessionID().String())
	require.Equal(t, int32(10), s.next())
	require.Equal(t, []uint32{s.id}, r.c.SubscriptionIDs())
}

// A server that answers ActivateSession with a fault gets a new session right
// away: "The Client shall only create a new Session if ActivateSession fails"
// (OPC 10000-4 §6.7).
func TestRecovery_ActivateRefused(t *testing.T) {
	t.Parallel()
	for _, status := range []ua.StatusCode{
		ua.StatusBadSessionIDInvalid,
		ua.StatusBadSessionClosed,
		ua.StatusBadSecureChannelIDInvalid,
		ua.StatusBadApplicationSignatureInvalid,
	} {
		t.Run(status.Error(), func(t *testing.T) {
			t.Parallel()
			r := newRecoveryRig(t)
			s := r.subscribe("IntVar")
			s.miss(10, 20)
			session := r.c.Session().SessionID().String()
			token := r.token()
			refused := false
			r.refuses(func(msg any) (ua.StatusCode, bool) {
				if !isMsg[*ua.ActivateSessionResponse](msg) || refused {
					return 0, false
				}
				refused = true
				return status, true
			})
			r.recover(r.proxy.DropAll)

			require.Equal(t, 2, r.activations(token))
			require.NotEqual(t, session, r.c.Session().SessionID().String())
			require.Equal(t, 1, count[*ua.TransferSubscriptionsRequest](r))
			require.Equal(t, int32(10), s.next())
			require.Equal(t, int32(20), s.next())
			require.Equal(t, []uint32{s.id}, r.c.SubscriptionIDs())
		})
	}
}

// A recovery that gets a message has made progress: the attempts are counted
// per message.
func TestRecovery_AttemptsPerMessage(t *testing.T) {
	t.Parallel()
	r := newRecoveryRig(t)
	s := r.subscribe("IntVar")
	s.miss(10, 20)
	n := map[uint32]int{}
	r.on(func(msg any) verdict {
		req, ok := msg.(*ua.RepublishRequest)
		if !ok {
			return forward
		}
		// One attempt less than the limit for the message 2, and one more
		// attempt for the message 3.
		seq := req.RetransmitSequenceNumber
		n[seq]++
		if seq == 2 && n[seq] < opcua.TestingMaxRecoveryAttempts || seq == 3 && n[seq] == 1 {
			return cut
		}
		return forward
	})
	r.recover(r.proxy.DropAll)
	require.Equal(t, int32(10), s.next())
	require.Equal(t, int32(20), s.next())
	require.Equal(t, []uint32{s.id}, r.c.SubscriptionIDs())
	require.Contains(t, r.outcomes()[s.id][0].Detail, "2 notifications")
}

// Which errors of a request of the recovery say that the connection or the
// session was lost, and which are an answer.
func TestRecovery_Interrupted(t *testing.T) {
	t.Parallel()
	r := newRecoveryRig(t)
	ctx := context.Background()
	for _, err := range []error{
		io.EOF,
		fmt.Errorf("https: %w", io.EOF),
		errors.ErrSecureChannelClosed,
		&uacp.Error{ErrorCode: uint32(ua.StatusBadTCPInternalError)},
		&net.OpError{Op: "write", Err: syscall.EPIPE},
		ua.StatusBadTimeout,
		ua.StatusBadNotConnected,
		ua.StatusBadServerNotConnected,
		ua.StatusBadConnectionClosed,
		ua.StatusBadSecureChannelClosed,
		ua.StatusBadSecureChannelIDInvalid,
		ua.StatusBadSessionIDInvalid,
		ua.StatusBadSessionClosed,
		ua.StatusBadSessionNotActivated,
	} {
		require.True(t, r.c.TestingRecoveryInterrupted(ctx, err), "%v", err)
	}
	for _, err := range []error{
		ua.StatusBadSubscriptionIDInvalid,
		ua.StatusBadMessageNotAvailable,
		ua.StatusBadServiceUnsupported,
		ua.StatusBadTooManyOperations,
		ua.StatusBadResponseTooLarge,
		ua.StatusBadDecodingError,
		errors.ErrMessageTooLarge,
		&opcua.InvalidResponseTypeError{},
	} {
		require.False(t, r.c.TestingRecoveryInterrupted(ctx, err), "%v", err)
	}

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	require.True(t, r.c.TestingRecoveryInterrupted(cancelled, ua.StatusBadServiceUnsupported), "the client is closing")

	require.NoError(t, r.c.Close(ctx))
	require.True(t, r.c.TestingRecoveryInterrupted(ctx, ua.StatusBadServiceUnsupported), "no secure channel")
}

// Another session takes the subscription while two Publish requests are
// outstanding. Good_SubscriptionTransferred is received first (OPC 10000-4
// §5.14.7.1), and Bad_NoSubscription, the answer to the other request, is
// handled first: the subscription is not this client's any more, and is not
// recreated.
//
// Regression: it was recreated, and the client asked the server to delete the
// one it no longer owns.
//
// Not parallel: the hook is global while it is installed.
func TestRecovery_TransferredBeforeNoSubscription(t *testing.T) {
	r := newRecoveryRig(t)
	noSub := make(chan struct{})
	var noSubOnce sync.Once
	r.on(func(msg any) verdict {
		if f, ok := msg.(*ua.ServiceFault); ok && f.ResponseHeader.ServiceResult == ua.StatusBadNoSubscription {
			noSubOnce.Do(func() { close(noSub) })
		}
		return forward
	})
	// The hook applies to the Publish requests sent from now on.
	release := make(chan struct{})
	cleanup.Register(t, opcua.TestingPublishReturnHook(r.c, func(_ context.Context, res *ua.PublishResponse) {
		if len(res.NotificationMessage.NotificationData) == 1 {
			if _, ok := res.NotificationMessage.NotificationData[0].Value.(*ua.StatusChangeNotification); ok {
				<-release
			}
		}
	}))
	var once sync.Once
	free := func() { once.Do(func() { close(release) }) }
	s := r.subscribe("IntVar")
	cleanup.Register(t, free)

	other := connectCovClient(t, r.proxy.EndpointURL(), testutil.AsUser("alice")...)
	res, err := other.TransferSubscriptions(context.Background(), []uint32{s.id}, false)
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, res.Results[0].StatusCode)
	select {
	case <-noSub:
	case <-time.After(recoveryTimeout):
		t.Fatal("no Bad_NoSubscription")
	}
	require.Eventually(t, func() bool { return len(r.c.SubscriptionIDs()) == 0 }, recoveryTimeout, time.Millisecond,
		"the goroutine of the transferred message is still held")
	free()
	n := <-s.ch
	require.NoError(t, n.Error)
	sc, ok := n.Value.(*ua.StatusChangeNotification)
	require.True(t, ok, "%T", n.Value)
	require.Equal(t, ua.StatusGoodSubscriptionTransferred, sc.Status)
	require.Equal(t, 1, count[*ua.CreateSubscriptionRequest](r))
	require.Zero(t, count[*ua.DeleteSubscriptionsRequest](r))
	_, events := r.rec.snapshot()
	require.Empty(t, events)
}
