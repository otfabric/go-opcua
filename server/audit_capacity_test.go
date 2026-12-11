// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
)

// TestAuditReservation: a request of an audited service reserves a record
// for each operation and one for the request; a session service the
// certificate audits too; other services none.
func TestAuditReservation(t *testing.T) {
	for _, c := range []struct {
		req  ua.Request
		want int64
	}{
		{&ua.WriteRequest{NodesToWrite: make([]*ua.WriteValue, 3)}, 4},
		{&ua.CallRequest{MethodsToCall: make([]*ua.CallMethodRequest, 2)}, 5},
		{&ua.HistoryUpdateRequest{HistoryUpdateDetails: make([]*ua.ExtensionObject, 1)}, 2},
		{&ua.AddNodesRequest{NodesToAdd: make([]*ua.AddNodesItem, 5)}, 6},
		{&ua.AddReferencesRequest{ReferencesToAdd: make([]*ua.AddReferencesItem, 1)}, 2},
		{&ua.DeleteNodesRequest{NodesToDelete: make([]*ua.DeleteNodesItem, 1)}, 2},
		{&ua.DeleteReferencesRequest{ReferencesToDelete: make([]*ua.DeleteReferencesItem, 1)}, 2},
		{&ua.TransferSubscriptionsRequest{SubscriptionIDs: []uint32{1, 2}}, 3},
		{&ua.CreateSessionRequest{}, sessionServiceAudits},
		{&ua.ActivateSessionRequest{}, sessionServiceAudits},
		{&ua.CloseSessionRequest{}, sessionServiceAudits},
		{&ua.CancelRequest{}, sessionServiceAudits},
		{&ua.ReadRequest{}, 0},
		{nil, 0},
	} {
		require.Equal(t, c.want, auditReservation(c.req), "%T", c.req)
	}
}

// TestInflightAuditBackpressure: a request whose audit records do not fit
// waits, never is refused, and is admitted when audit records leave the
// journal; a request that reserves none never waits for them, and the first
// request of a holder always goes.
func TestInflightAuditBackpressure(t *testing.T) {
	var pending atomic.Int64
	waited := make(chan string, 4)
	l := newInflightLimiter(&serverConfig{maxAuditsInFlight: 10}, &pending, nil, func(tr string) { waited <- tr })
	ctx := context.Background()
	var a, b inflightHolder
	require.True(t, l.admit(ctx, nil, &a, 1, 8, transportTCP), "the first request of a holder")
	require.True(t, l.admit(ctx, nil, &b, 1, 2, transportTCP), "within the limit")
	require.True(t, l.admit(ctx, nil, &a, 1, 0, transportTCP), "reserves no audit")
	pending.Store(5)
	got := make(chan bool, 1)
	go func() { got <- l.admit(ctx, nil, &b, 1, 9, transportTCP) }()
	require.Equal(t, transportTCP, <-waited)
	_, _, audits := l.usage()
	require.Equal(t, int64(15), audits)
	select {
	case <-got:
		t.Fatal("admitted beyond the audit records")
	case <-time.After(20 * time.Millisecond):
	}
	l.release(&a, 1, 8)
	pending.Store(0)
	l.wakeAudits()
	require.True(t, <-got)
	var nilLim *inflightLimiter
	nilLim.wakeAudits()
	require.Equal(t, defaultMaxAuditsInFlight, (&serverConfig{}).auditsInFlightLimit())
	o := &serverConfig{}
	require.NoError(t, WithMaxAuditsInFlight(7)(o))
	require.Equal(t, int64(7), o.auditsInFlightLimit())
}

// TestInflightRequestsAudits: requests with the same id share their audit
// records equally when they end.
func TestInflightRequestsAudits(t *testing.T) {
	l := newInflightLimiter(&serverConfig{}, new(atomic.Int64), nil, func(string) {})
	r := &inflightRequests{lim: l}
	ctx := context.Background()
	require.True(t, r.admit(ctx, nil, 1, 10, 4, transportTCP))
	require.True(t, r.admit(ctx, nil, 1, 10, 2, transportTCP))
	r.release(1)
	_, _, audits := l.usage()
	require.Equal(t, int64(3), audits)
	r.release(1)
	_, _, audits = l.usage()
	require.Equal(t, int64(0), audits)
}

// observedAuditing records the SecurityAuditing events of s.
func observedAuditing(t *testing.T, opts ...Option) (*Server, func() []SecurityEvent) {
	t.Helper()
	var mu sync.Mutex
	var evs []SecurityEvent
	obs := SecurityObserverFunc(func(e SecurityEvent) {
		if e.Kind == SecurityAuditing {
			mu.Lock()
			evs = append(evs, e)
			mu.Unlock()
		}
	})
	s, err := New(append([]Option{InsecureNoSecurity(), WithSecurityObserver(obs, SecurityObserverOptions{})}, opts...)...)
	require.NoError(t, err)
	s.startSecurityObserver()
	cleanup.Register(t, s.secq.Close)
	return s, func() []SecurityEvent {
		var out []SecurityEvent
		require.Eventually(t, func() bool {
			mu.Lock()
			defer mu.Unlock()
			out = append([]SecurityEvent(nil), evs...)
			return len(out) > 0
		}, 5*time.Second, time.Millisecond)
		mu.Lock()
		evs = nil
		mu.Unlock()
		return out
	}
}

// TestAuditingState: past the budget of the requests that fail before
// admission, the server is degraded and counts them; when the window ends it
// is lost, with the count per class, and stays so. Each change is a
// SecurityAuditing event, and the state is in ResourceUsage.
func TestAuditingState(t *testing.T) {
	s, events := observedAuditing(t, WithAuditing(true), WithUnauthenticatedAuditRate(1, 1))
	require.Equal(t, AuditingStatus{State: AuditingComplete}, s.AuditingStatus())
	u := s.unauthBudget()
	u.after = func(time.Duration, func()) func() bool { return func() bool { return true } }
	require.True(t, s.unauthAudit(unauthOpenRefused, "192.0.2.1"))
	require.False(t, s.unauthAudit(unauthOpenRefused, "192.0.2.1"))
	st := s.AuditingStatus()
	require.Equal(t, AuditingDegraded, st.State)
	require.Equal(t, map[string]uint64{"OpenSecureChannel refused": 1}, st.Lost)
	require.False(t, st.First.IsZero())
	require.Equal(t, AuditingDegraded, s.ResourceUsage().Auditing)
	ev := events()
	require.Len(t, ev, 1)
	require.Equal(t, string(AuditingDegraded), ev[0].Reason)
	require.Equal(t, "complete", ev[0].Detail["previous"])
	require.Equal(t, "1", ev[0].Detail["lost:OpenSecureChannel refused"])
	require.Equal(t, ua.StatusBadResourceUnavailable, ev[0].Status)

	s.reportAuditSummaries()
	require.Equal(t, AuditingLost, s.AuditingStatus().State)
	ev = events()
	require.Equal(t, string(AuditingLost), ev[0].Reason)

	// No change, no event; the count never resets.
	s.auditsRecovered()
	s.auditsLost("x", 0, false)
	require.Equal(t, uint64(1), s.AuditingStatus().Lost["OpenSecureChannel refused"])
	require.Equal(t, ua.StatusOK, auditingStatusCode(AuditingComplete))
}

// TestAuditingStateNoAuditing: without auditing, requests beyond the budget
// are paced for the SessionObserver only: no audit is owed, none is lost.
func TestAuditingStateNoAuditing(t *testing.T) {
	s, err := New(InsecureNoSecurity(), WithUnauthenticatedAuditRate(1, 1),
		WithSessionObserver(BaseSessionObserver{}))
	require.NoError(t, err)
	u := s.unauthBudget()
	u.after = func(time.Duration, func()) func() bool { return func() bool { return true } }
	require.True(t, s.unauthAudit(unauthOpenRefused, "192.0.2.1"))
	require.False(t, s.unauthAudit(unauthOpenRefused, "192.0.2.1"))
	require.Equal(t, AuditingComplete, s.AuditingStatus().State)
}

// nativeAudit returns an audit the server generates itself.
func nativeAudit(s *Server) *BaseEvent {
	return s.changeAuditEvent(id.AuditWriteUpdateEventType, "Attribute/Write", nil, "write", true, nil, nil)
}

// TestJournalNativeAudits: an audit the server generates is never dropped
// for the bound of the events; it counts as pending until it is handed to
// the event queues. One committed after Close, or that Close could not
// deliver in time, is lost and counted.
func TestJournalNativeAudits(t *testing.T) {
	s := newTestServer()
	j, release := asyncJournal(s)
	j.mu.Lock()
	j.events = journalMaxEvents
	j.mu.Unlock()
	s.emitEvent(ua.NewNumericNodeID(0, id.Server), nativeAudit(s), false)
	require.Equal(t, int64(1), s.auditPending.Load())
	require.Zero(t, j.statsSnapshot().Overflowed, "a mandatory audit is not bound by the events")
	j.mu.Lock()
	require.Equal(t, journalMaxEvents, j.events, "nor counted in them")
	j.events = 0
	j.mu.Unlock()
	release()
	j.waitIdle()
	require.Zero(t, s.auditPending.Load())
	require.Equal(t, AuditingComplete, s.AuditingStatus().State)

	// Close cannot deliver within its bound.
	hold := holdDispatcher(j)
	s.emitEvent(ua.NewNumericNodeID(0, id.Server), nativeAudit(s), false)
	j.mu.Lock()
	j.closed, j.until = true, time.Now().Add(-time.Second)
	j.mu.Unlock()
	hold()
	j.waitIdle()
	require.Zero(t, s.auditPending.Load())
	require.Equal(t, uint64(1), s.AuditingStatus().Lost[auditClassShutdown])

	// Committed after Close.
	s.emitEvent(ua.NewNumericNodeID(0, id.Server), nativeAudit(s), false)
	require.Equal(t, uint64(2), s.AuditingStatus().Lost[auditClassShutdown])
	require.Equal(t, AuditingLost, s.AuditingStatus().State)
}

// TestApplicationAuditBound: an audit the application reports is an event of
// the application: it is bound by the events like the others.
func TestApplicationAuditBound(t *testing.T) {
	s := newTestServer()
	s.SetAuditing(true)
	j, release := asyncJournal(s)
	j.mu.Lock()
	j.events = journalMaxEvents
	j.mu.Unlock()
	require.True(t, s.ReportAuditEvent(context.Background(), &BaseEvent{EventType: ua.NewNumericNodeID(0, id.AuditEventType)}))
	require.Equal(t, uint64(1), j.statsSnapshot().Overflowed)
	require.Zero(t, s.auditPending.Load())
	j.mu.Lock()
	j.events = 0
	j.mu.Unlock()
	release()
	j.waitIdle()
}

// TestOrdinarySecurityEvent: the allowed decisions and the responses are the
// ordinary observations; refusals, limits and the auditing state are facts,
// which a flood of ordinary ones never keeps out of the queue (OBS-R03).
func TestOrdinarySecurityEvent(t *testing.T) {
	require.True(t, ordinarySecurityEvent(SecurityEvent{Kind: SecurityResponsePrepared}))
	require.True(t, ordinarySecurityEvent(SecurityEvent{Kind: SecurityResponseSent}))
	require.True(t, ordinarySecurityEvent(SecurityEvent{Kind: SecurityDecision, Status: ua.StatusOK}))
	require.False(t, ordinarySecurityEvent(SecurityEvent{Kind: SecurityDecision, Status: ua.StatusBadUserAccessDenied}))
	require.False(t, ordinarySecurityEvent(SecurityEvent{Kind: SecurityAuditing}))
	require.False(t, ordinarySecurityEvent(SecurityEvent{Kind: SecurityLimit}))

	block, blocked := make(chan struct{}), make(chan struct{})
	var mu sync.Mutex
	var got []SecurityEventKind
	obs := SecurityObserverFunc(func(e SecurityEvent) {
		if e.Kind == SecurityChannelOpened {
			close(blocked)
			<-block
		}
		mu.Lock()
		got = append(got, e.Kind)
		mu.Unlock()
	})
	s, err := New(InsecureNoSecurity(), WithSecurityObserver(obs, SecurityObserverOptions{QueueSize: 8, Decisions: true, Responses: true}))
	require.NoError(t, err)
	s.startSecurityObserver()
	s.security(SecurityEvent{Kind: SecurityChannelOpened}) // the observer blocks on it
	<-blocked
	for range 100 {
		s.security(SecurityEvent{Kind: SecurityResponseSent})
	}
	s.auditsLost("x", 1, true)
	require.Zero(t, s.SecurityFactsDropped())
	require.Equal(t, s.SecurityEventsDropped(), uint64(100-6))
	close(block)
	s.secq.Close()
	mu.Lock()
	defer mu.Unlock()
	require.Contains(t, got, SecurityAuditing)
}

// TestAuditReservationAuditing: nothing is reserved while the server does
// not audit.
func TestAuditReservationAuditing(t *testing.T) {
	var on atomic.Bool
	l := newInflightLimiter(&serverConfig{}, new(atomic.Int64), &on, func(string) {})
	w := &ua.WriteRequest{NodesToWrite: make([]*ua.WriteValue, 9)}
	require.Zero(t, l.reservation(w))
	on.Store(true)
	require.Equal(t, int64(10), l.reservation(w))
	require.Equal(t, int64(10), (&inflightRequests{lim: l}).reservation(w))
	var nr *inflightRequests
	require.Zero(t, nr.reservation(w))
	require.Zero(t, newInflightLimiter(&serverConfig{}, new(atomic.Int64), nil, func(string) {}).reservation(w))
}

// TestAuditingShutdownKeepsDegraded: audits lost at Close do not end the
// degraded state of a budget that is still exhausted.
func TestAuditingShutdownKeepsDegraded(t *testing.T) {
	s := newTestServer()
	s.auditsLost("OpenSecureChannel refused", 1, true)
	s.auditsLost(auditClassShutdown, 2, false)
	st := s.AuditingStatus()
	require.Equal(t, AuditingDegraded, st.State)
	require.Equal(t, map[string]uint64{"OpenSecureChannel refused": 1, auditClassShutdown: 2}, st.Lost)
	s.auditsLost(auditClassShutdown, 0, false) // nothing
	s.auditsRecovered()
	require.Equal(t, AuditingLost, s.AuditingStatus().State)
}

// TestJournalNativeAuditPanics: a native audit whose delivery panics left
// the journal: its capacity is released, and the requests that wait for it
// are woken when the dispatcher starts again.
func TestJournalNativeAuditPanics(t *testing.T) {
	s := newTestServer()
	j := s.modelJournal()
	j.waits = false
	var once sync.Once
	j.deliverFn = func(r *journalRecord) {
		once.Do(func() { panic("delivery") })
		j.deliver(r)
	}
	s.emitEvent(ua.NewNumericNodeID(0, id.Server), nativeAudit(s), false)
	j.waitIdle()
	require.Zero(t, s.auditPending.Load())
	require.Equal(t, uint64(1), j.statsSnapshot().Panicked)
}

// TestJournalExpiredWithoutAudits: events that Close cannot deliver in time
// and that are no audits lose no audit.
func TestJournalExpiredWithoutAudits(t *testing.T) {
	s := newTestServer()
	j := s.modelJournal()
	j.waits = false
	hold := holdDispatcher(j)
	s.ReportEvent(baseEvent())
	j.mu.Lock()
	j.closed, j.until = true, time.Now().Add(-time.Second)
	j.mu.Unlock()
	hold()
	j.waitIdle()
	require.Equal(t, AuditingComplete, s.AuditingStatus().State)
}
