// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// How a faultySink fails.
const (
	sinkPanics = "panic"
	sinkExits  = "goexit" // runtime.Goexit
)

// faultySink is an EventHistoryProvider of the application: the library's
// Historian, whose RecordEvent fails for the events of the types it is armed
// for, once per arming.
type faultySink struct {
	*server.Historian
	mu     sync.Mutex
	armed  map[uint32][]string
	failed atomic.Int32
}

func newFaultySink() *faultySink {
	s := &faultySink{Historian: server.NewHistorian(), armed: map[uint32][]string{}}
	s.EnableEvents(ua.NewNumericNodeID(0, id.Server), 1000)
	return s
}

// arm makes the next RecordEvent of an event of type typ fail by how.
func (s *faultySink) arm(typ uint32, how string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.armed[typ] = append(s.armed[typ], how)
}

func (s *faultySink) RecordEvent(notifier *ua.NodeID, ev *server.HistoricalEvent) {
	var how string
	if et := ev.EventType(); et != nil {
		s.mu.Lock()
		if q := s.armed[et.IntID()]; len(q) > 0 {
			how, s.armed[et.IntID()] = q[0], q[1:]
		}
		s.mu.Unlock()
	}
	switch how {
	case sinkPanics:
		s.failed.Add(1)
		panic("the audit sink fails")
	case sinkExits:
		s.failed.Add(1)
		runtime.Goexit()
	}
	s.Historian.RecordEvent(notifier, ev)
}

// recorded returns the SourceNames of the events of type typ recorded for the
// Server Object.
func (s *faultySink) recorded(typ uint32) []string {
	evs, _, _ := s.ReadEvents(ua.NewNumericNodeID(0, id.Server), time.Now().Add(-time.Hour), time.Now().Add(time.Hour), 0,
		func(*server.HistoricalEvent) bool { return true }, nil)
	var out []string
	for _, ev := range evs {
		if et := ev.EventType(); et != nil && et.IntID() == typ {
			name, _ := ev.Fields["SourceName"].Value().(string)
			out = append(out, name)
		}
	}
	return out
}

// endGuard is a SessionEndGuard that holds a lock for each session that
// CheckWrite saw, as the Locks of OPC 10000-100 do, until the session ends.
type endGuard struct {
	mu    sync.Mutex
	held  map[string]bool
	ended map[string]bool
}

func (g *endGuard) CheckWrite(_ context.Context, sess *server.Session, _ *ua.NodeID) ua.StatusCode {
	if sess != nil {
		g.mu.Lock()
		g.held[sess.ID().String()] = true
		g.mu.Unlock()
	}
	return ua.StatusOK
}

func (g *endGuard) CheckCall(context.Context, *server.Session, *ua.NodeID, *ua.NodeID) ua.StatusCode {
	return ua.StatusOK
}

func (g *endGuard) SessionEnded(sess *server.Session) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.held, sess.ID().String())
	g.ended[sess.ID().String()] = true
}

func (g *endGuard) locks() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.held)
}

func (g *endGuard) hasEnded(sid *ua.NodeID) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.ended[sid.String()]
}

// closedObserver counts the sessions the SessionObserver is told have ended.
type closedObserver struct {
	server.BaseSessionObserver
	closed atomic.Int32
}

func (o *closedObserver) OnSessionClosed(server.SessionInfo, server.SessionCloseReason) {
	o.closed.Add(1)
}

// sinkFixture is a server that audits into a faultySink.
type sinkFixture struct {
	*enforcement
	sink  *faultySink
	guard *endGuard
	obs   *closedObserver
	value *server.Node
}

func newSinkFixture(t *testing.T, opts ...server.Option) *sinkFixture {
	t.Helper()
	x := &sinkFixture{sink: newFaultySink(), guard: &endGuard{held: map[string]bool{}, ended: map[string]bool{}}, obs: &closedObserver{}}
	x.enforcement = newEnforcement(t, func(f *enforcement) {
		f.srv.SetHistorian(x.sink)
		require.NoError(t, f.srv.EnableEventHistory(ua.NewNumericNodeID(0, id.Server), server.EventHistoryOptions{}))
		f.srv.AddGuard(x.guard)
		x.value = f.ns.AddNode(server.NewVariableNode(ua.NewStringNodeID(f.ns.ID(), "value"), "value", int32(10)))
		rw := server.DataValueFromValue(byte(ua.AccessLevelTypeCurrentRead | ua.AccessLevelTypeCurrentWrite))
		require.NoError(t, x.value.SetAttribute(ua.AttributeIDAccessLevel, rw))
		require.NoError(t, x.value.SetAttribute(ua.AttributeIDUserAccessLevel, rw))
	}, append([]server.Option{server.WithAuditing(true), server.WithSessionObserver(x.obs), server.EnableNodeManagement()}, opts...)...)
	return x
}

// unactivated creates a session that is never activated, with the shortest
// timeout, and returns its id.
func (x *sinkFixture) unactivated(t *testing.T) *ua.NodeID {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c, err := opcua.NewClient(x.url, opcua.InsecureNoSecurity(), opcua.AutoReconnect(false))
	require.NoError(t, err)
	require.NoError(t, c.Dial(ctx))
	cleanup.Register(t, func() { _ = c.Close(context.Background()) })
	sess, err := c.CreateSession(ctx, &uasc.SessionConfig{
		SessionTimeout: 100 * time.Millisecond, ClientDescription: &ua.ApplicationDescription{ApplicationURI: "urn:test"},
		UserIdentityToken: &ua.AnonymousIdentityToken{PolicyID: "Anonymous"},
	})
	require.NoError(t, err)
	return sess.SessionID()
}

// TestAuditSink_SessionTimeout: an EventHistoryProvider that fails on the
// audit event of a session that timed out, one that was never activated,
// loses that event only. The goroutine that ends sessions goes on, every
// step of the end of the session is taken, and the next session that times
// out is audited.
func TestAuditSink_SessionTimeout(t *testing.T) {
	t.Parallel()
	for _, how := range []string{sinkPanics, sinkExits} {
		t.Run(how, func(t *testing.T) {
			x := newSinkFixture(t)
			x.sink.arm(id.AuditSessionEventType, how)
			first := x.unactivated(t)
			require.Eventually(t, func() bool { return x.guard.hasEnded(first) }, 30*time.Second, time.Millisecond, "the SessionEndGuard is told")
			require.ErrorIs(t, x.srv.CloseSession(first), ua.StatusBadSessionIDInvalid, "the session is removed")
			require.Eventually(t, func() bool { return x.sink.failed.Load() == 1 }, 30*time.Second, time.Millisecond, "the provider is called off the request")
			require.Eventually(t, func() bool { return server.EventsNotRecorded(x.srv) == 1 }, 30*time.Second, time.Millisecond)
			require.Empty(t, x.sink.recorded(id.AuditSessionEventType), "the event is lost")

			// Control: the server ends and audits the next session.
			second := x.unactivated(t)
			require.Eventually(t, func() bool { return x.guard.hasEnded(second) }, 30*time.Second, time.Millisecond)
			require.Eventually(t, func() bool { return len(x.sink.recorded(id.AuditSessionEventType)) == 1 }, 30*time.Second, time.Millisecond)
			require.Equal(t, []string{"Session/Timeout"}, x.sink.recorded(id.AuditSessionEventType))
			require.Eventually(t, func() bool { return server.EventsNotRecorded(x.srv) == 1 }, 30*time.Second, time.Millisecond)
		})
	}
}

// TestAuditSink_ActivatedSessionTimeout: an EventHistoryProvider that fails
// on the audit event of an activated session that timed out, with a
// subscription and a lock of a SessionEndGuard, loses that event only: the
// session is removed, the lock is released, the SessionObserver is told, and
// the next session that times out is audited.
func TestAuditSink_ActivatedSessionTimeout(t *testing.T) {
	t.Parallel()
	for _, how := range []string{sinkPanics, sinkExits} {
		t.Run(how, func(t *testing.T) {
			x := newSinkFixture(t)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			leave := func(v int32) *ua.NodeID {
				c, err := opcua.NewClient(x.url, opcua.InsecureNoSecurity(), opcua.AutoReconnect(false), opcua.SessionTimeout(200*time.Millisecond))
				require.NoError(t, err)
				require.NoError(t, c.Connect(ctx))
				cleanup.Register(t, func() { _ = c.Close(context.Background()) })
				_, err = c.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: 50 * time.Millisecond}, make(chan *opcua.PublishNotificationData, 16))
				require.NoError(t, err)
				res, err := c.Write(ctx, &ua.WriteRequest{NodesToWrite: []*ua.WriteValue{{NodeID: x.value.ID(), AttributeID: ua.AttributeIDValue,
					Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(v)}}}})
				require.NoError(t, err)
				require.Equal(t, ua.StatusOK, res.Results[0])
				// The client closes its connection only, as after a lost one.
				sess, err := c.DetachSession(ctx)
				require.NoError(t, err)
				require.NoError(t, c.Close(ctx))
				return sess.SessionID()
			}

			x.sink.arm(id.AuditSessionEventType, how)
			first := leave(21)
			require.Eventually(t, func() bool { return x.guard.hasEnded(first) }, 30*time.Second, time.Millisecond, "the SessionEndGuard is told")
			require.Eventually(t, func() bool { return x.obs.closed.Load() == 1 }, 30*time.Second, time.Millisecond, "the SessionObserver is told")
			require.Eventually(t, func() bool { return x.guard.locks() == 0 }, 30*time.Second, time.Millisecond, "the lock is released")
			// The subscription outlives the session until its lifetime ends,
			// to be transferred (TransferSubscriptions): CloseSession deletes
			// it (TestAuditSink_CloseSession).
			require.ErrorIs(t, x.srv.CloseSession(first), ua.StatusBadSessionIDInvalid, "the session is removed")
			require.Eventually(t, func() bool { return x.sink.failed.Load() == 1 }, 30*time.Second, time.Millisecond, "the provider is called off the request")

			// Control: the next session that times out is ended and audited.
			second := leave(22)
			require.Eventually(t, func() bool { return x.guard.hasEnded(second) }, 30*time.Second, time.Millisecond)
			require.Eventually(t, func() bool { return x.obs.closed.Load() == 2 }, 30*time.Second, time.Millisecond)
			require.Eventually(t, func() bool {
				return slices.Contains(x.sink.recorded(id.AuditSessionEventType), "Session/Timeout")
			}, 30*time.Second, time.Millisecond)
		})
	}
}

// TestAuditSink_CloseSession: a CloseSession that deletes the subscriptions
// takes every step of the end of the session when the EventHistoryProvider
// fails on its audit event: the SessionEndGuard releases the lock of the
// session, the SessionObserver is told, the subscriptions are deleted, and
// the client gets Good.
func TestAuditSink_CloseSession(t *testing.T) {
	for _, how := range []string{sinkPanics, sinkExits} {
		t.Run(how, func(t *testing.T) {
			x := newSinkFixture(t)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			c := x.client(t, "")
			sub, err := c.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: 50 * time.Millisecond}, make(chan *opcua.PublishNotificationData, 16))
			require.NoError(t, err)
			_ = sub
			res, err := c.Write(ctx, &ua.WriteRequest{NodesToWrite: []*ua.WriteValue{{NodeID: x.value.ID(), AttributeID: ua.AttributeIDValue,
				Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(int32(11))}}}})
			require.NoError(t, err)
			require.Equal(t, ua.StatusOK, res.Results[0])
			require.Equal(t, 1, x.guard.locks(), "the session holds a lock")
			require.Equal(t, 1, subscriptions(t, x))

			x.sink.arm(id.AuditSessionEventType, how)
			require.NoError(t, c.Close(ctx), "CloseSession with DeleteSubscriptions")
			require.Eventually(t, func() bool { return x.sink.failed.Load() == 1 }, 30*time.Second, time.Millisecond, "the provider is called off the request")
			// The SessionEndGuards are called on their lane, after the end.
			require.Eventually(t, func() bool { return x.guard.locks() == 0 }, 30*time.Second, time.Millisecond, "the lock is released")
			// The SessionObserver is called on its own goroutine, after the
			// event.
			require.Eventually(t, func() bool { return x.obs.closed.Load() == 1 }, 30*time.Second, time.Millisecond, "the SessionObserver is told")
			require.Zero(t, subscriptions(t, x), "the subscription is deleted")

			// Control: the next session takes a lock and releases it.
			c2 := x.client(t, "")
			_, err = c2.Write(ctx, &ua.WriteRequest{NodesToWrite: []*ua.WriteValue{{NodeID: x.value.ID(), AttributeID: ua.AttributeIDValue,
				Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(int32(12))}}}})
			require.NoError(t, err)
			require.Equal(t, 1, x.guard.locks())
			require.NoError(t, c2.Close(ctx))
			require.Eventually(t, func() bool { return x.guard.locks() == 0 }, 30*time.Second, time.Millisecond)
		})
	}
}

// subscriptions returns the number of subscriptions of the server.
func subscriptions(t *testing.T, x *sinkFixture) int {
	t.Helper()
	ss := x.srv.SubscriptionService
	ss.Mu.Lock()
	defer ss.Mu.Unlock()
	return len(ss.Subs)
}

// TestAuditSink_CommittedOperations: what a request carried out is reported
// as carried out when the EventHistoryProvider fails on its audit event, and
// carried out once: a Write, an AddNodes and a CreateSession.
func TestAuditSink_CommittedOperations(t *testing.T) {
	t.Parallel()
	for _, how := range []string{sinkPanics, sinkExits} {
		t.Run(how, func(t *testing.T) {
			x := newSinkFixture(t)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			c := x.secured(t, signAndEncrypt, "alice")

			x.sink.arm(id.AuditWriteUpdateEventType, how)
			res, err := c.Write(ctx, &ua.WriteRequest{NodesToWrite: []*ua.WriteValue{{NodeID: x.value.ID(), AttributeID: ua.AttributeIDValue,
				Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(int32(42))}}}})
			require.NoError(t, err)
			require.Equal(t, ua.StatusOK, res.Results[0], "the Write is reported as done")
			require.Equal(t, int32(42), x.value.Value().Value.Value())

			x.sink.arm(id.AuditAddNodesEventType, how)
			added := ua.NewStringNodeID(x.ns.ID(), "added")
			addReq := &ua.AddNodesRequest{NodesToAdd: []*ua.AddNodesItem{{
				ParentNodeID:       ua.NewExpandedNodeID(ua.NewNumericNodeID(0, id.ObjectsFolder), "", 0),
				ReferenceTypeID:    ua.NewNumericNodeID(0, id.Organizes),
				RequestedNewNodeID: ua.NewExpandedNodeID(added, "", 0),
				BrowseName:         &ua.QualifiedName{NamespaceIndex: x.ns.ID(), Name: "added"},
				NodeClass:          ua.NodeClassObject,
				NodeAttributes:     ua.NewExtensionObject(&ua.ObjectAttributes{DisplayName: ua.NewLocalizedText("added")}),
				TypeDefinition:     ua.NewExpandedNodeID(ua.NewNumericNodeID(0, id.BaseObjectType), "", 0),
			}}}
			var addRes *ua.AddNodesResponse
			require.NoError(t, c.Send(ctx, addReq, func(r ua.Response) error { addRes = r.(*ua.AddNodesResponse); return nil }))
			require.Equal(t, ua.StatusOK, addRes.ResponseHeader.ServiceResult)
			require.Equal(t, ua.StatusOK, addRes.Results[0].StatusCode, "the AddNodes is reported as done")
			require.NotNil(t, x.srv.Node(added))

			x.sink.arm(id.AuditCreateSessionEventType, how)
			c2 := x.client(t, "")
			_, err = c2.Read(ctx, &ua.ReadRequest{NodesToRead: []*ua.ReadValueID{{NodeID: x.value.ID(), AttributeID: ua.AttributeIDValue}}})
			require.NoError(t, err, "the session that was created is used")

			require.Eventually(t, func() bool { return x.sink.failed.Load() == 3 }, 30*time.Second, time.Millisecond, "the provider is called off the request")
			require.Eventually(t, func() bool { return server.EventsNotRecorded(x.srv) == 3 }, 30*time.Second, time.Millisecond)

			// Control: the next Write is audited.
			res, err = c.Write(ctx, &ua.WriteRequest{NodesToWrite: []*ua.WriteValue{{NodeID: x.value.ID(), AttributeID: ua.AttributeIDValue,
				Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(int32(43))}}}})
			require.NoError(t, err)
			require.Equal(t, ua.StatusOK, res.Results[0])
			// The provider is called off the request, also for this Write.
			require.Eventually(t, func() bool { return len(x.sink.recorded(id.AuditWriteUpdateEventType)) == 1 }, 30*time.Second, time.Millisecond)
		})
	}
}
