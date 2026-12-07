// SPDX-License-Identifier: MIT

package server

import (
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// failingSink is an EventHistoryProvider of the application that fails once,
// by how ("panic" or "goexit"), on the first event of type typ.
type failingSink struct {
	*Historian
	typ    uint32
	how    string
	failed atomic.Int32
}

func (s *failingSink) RecordEvent(notifier *ua.NodeID, ev *HistoricalEvent) {
	if et := ev.EventType(); et != nil && et.IntID() == s.typ && s.failed.CompareAndSwap(0, 1) {
		if s.how == "panic" {
			panic("the audit sink fails")
		}
		runtime.Goexit()
	}
	s.Historian.RecordEvent(notifier, ev)
}

// auditInto has s audit into sink.
func auditInto(t *testing.T, s *Server, sink *failingSink) {
	t.Helper()
	serverObj := ua.NewNumericNodeID(0, id.Server)
	sink.Historian = NewHistorian()
	sink.EnableEvents(serverObj, 100)
	s.SetAuditing(true)
	s.SetHistorian(sink)
	require.NoError(t, s.EnableEventHistory(serverObj, EventHistoryOptions{}))
}

// TestAuditSink_IdentityExpiry: the goroutine that ends the sessions whose
// user identity expired closes such a session, with every step, when the
// EventHistoryProvider fails on the audit event of its end, and goes on.
func TestAuditSink_IdentityExpiry(t *testing.T) {
	t.Parallel()
	for _, how := range []string{"panic", "goexit"} {
		t.Run(how, func(t *testing.T) {
			closed := make(chan SessionCloseReason, 1)
			srv, sess, expires, activate := expiryServer(t, []ua.UserTokenType{ua.UserTokenTypeIssuedToken},
				WithSessionObserver(expiryObserver{ch: closed}))
			sink := &failingSink{typ: id.AuditSessionEventType, how: how}
			auditInto(t, srv, sink)
			expires.Store(time.Now().Add(50 * time.Millisecond).UnixNano())
			require.NoError(t, activate("token2"))
			select {
			case r := <-closed:
				require.Equal(t, SessionClosedByServer, r)
			case <-time.After(10 * time.Second):
				t.Fatal("the session was not closed")
			}
			require.False(t, srv.sb.has(sess))
			settle(srv)
			require.Equal(t, int32(1), sink.failed.Load())
			require.Equal(t, uint64(1), srv.eventsNotRecorded.Load())

			// The goroutine goes on: it ends a session that times out.
			svc, sc := &SessionService{srv: srv}, scNone()
			resp, err := svc.CreateSession(t.Context(), sc, &ua.CreateSessionRequest{
				RequestHeader: reqHeader(), EndpointURL: "opc.tcp://localhost:4840", RequestedSessionTimeout: 100, ClientNonce: make([]byte, 32),
			}, 3)
			require.NoError(t, err)
			token := resp.(*ua.CreateSessionResponse).AuthenticationToken
			require.Eventually(t, func() bool { return srv.sb.peek(token) == nil }, 10*time.Second, time.Millisecond)
			require.Eventually(t, func() bool {
				evs, _, _ := sink.ReadEvents(ua.NewNumericNodeID(0, id.Server), time.Now().Add(-time.Hour), time.Now().Add(time.Hour), 0,
					func(e *HistoricalEvent) bool { return e.EventType().IntID() == id.AuditSessionEventType }, nil)
				return len(evs) == 1
			}, 10*time.Second, time.Millisecond, "the timeout is audited")
		})
	}
}

// TestReapStep: a step of the goroutine that ends sessions that panics ends
// that step only.
func TestReapStep(t *testing.T) {
	s := newTestServer()
	ran := false
	s.reapStep("testing", func() { panic("step") })
	s.reapStep("testing", func() { ran = true })
	require.True(t, ran)
}

// TestSessionStep: so does a step of the end of a session.
func TestSessionStep(t *testing.T) {
	s := newTestServer()
	ran := false
	s.sessionStep("testing", func() { panic("step") })
	s.sessionStep("testing", func() { ran = true })
	require.True(t, ran)
}

// TestRecordEvent_OwnHistorian: the library's Historian is called on the
// goroutine of the recorder.
func TestRecordEvent_OwnHistorian(t *testing.T) {
	s := newTestServer()
	h := NewHistorian()
	n := ua.NewNumericNodeID(0, id.Server)
	h.EnableEvents(n, 10)
	s.recorder().add(pendingEvent{p: h, notifier: n, he: NewHistoricalEvent(&BaseEvent{EventID: []byte{1}, EventType: ua.NewNumericNodeID(0, id.BaseEventType), Time: time.Now()})})
	require.True(t, s.recorder().wait(t.Context()))
	evs, _, _ := h.ReadEvents(n, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), 0, func(*HistoricalEvent) bool { return true }, nil)
	require.Len(t, evs, 1)
	require.Zero(t, s.eventsNotRecorded.Load())
}
