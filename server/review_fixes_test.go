// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// TestSessionBroker_ShareTakesOnlyItsOwn: a source at its share does not
// close a session of another source, however long that waited.
func TestSessionBroker_ShareTakesOnlyItsOwn(t *testing.T) {
	sb := newSessionBroker(silentLogger())
	a := func(source string) sessionAdmission { return sessionAdmission{limit: 10, share: 1, source: source} }
	b, _, err := sb.newSessionOf(a("B"))
	require.NoError(t, err)
	own, _, err := sb.newSessionOf(a("A"))
	require.NoError(t, err)
	_, ok := sb.activate(own)
	require.True(t, ok)
	sb.mu.Lock()
	b.diag.created = b.diag.created.Add(-2 * pendingReclaimAge)
	sb.mu.Unlock()
	_, gone, err := sb.newSessionOf(a("A"))
	require.ErrorIs(t, err, errSessionSourceFull)
	require.Nil(t, gone)
	require.True(t, sb.has(b))
}

// TestRecorder_HistorianNoPlaceCounted: an audit event the Historian has no
// place for is counted as lost, another as not recorded.
func TestRecorder_HistorianNoPlaceCounted(t *testing.T) {
	r := &limitRecorder{}
	srv, err := New(InsecureNoSecurity(), WithMetrics(r))
	require.NoError(t, err)
	h := NewHistorian()
	n := ua.NewNumericNodeID(0, id.Server)
	h.EnableEvents(n, 2)
	require.True(t, h.recordEvent(n, historianEvent("a0", 1, classAudit)))
	require.True(t, h.recordEvent(n, historianEvent("a1", 2, classAudit)))
	require.True(t, h.recordEvent(ua.NewNumericNodeID(0, 1), historianEvent("x", 1, classAudit)), "a notifier without history")
	require.True(t, h.recordEvent(n, nil))

	rec := &eventRecorder{s: srv}
	rec.record(pendingEvent{p: h, notifier: n, he: historianEvent("s", 3, classSummary), class: classSummary})
	rec.record(pendingEvent{p: h, notifier: n, he: historianEvent("o", 0, classOrdinary), class: classOrdinary})
	require.Eventually(t, func() bool {
		return r.total(LimitSecurityEventLost) == 1 && r.total(LimitEventNotRecorded) == 1
	}, 5*time.Second, 5*time.Millisecond)
}

// TestCertReport_Source: the source of a request on a virtual channel is that
// of its address.
func TestCertReport_Source(t *testing.T) {
	require.Equal(t, auditSourceUnknown, (*certReport)(nil).source(nil))
	require.Equal(t, "192.0.2.9", (&certReport{remote: "192.0.2.9:1"}).source(nil))
	srv, err := New(InsecureNoSecurity())
	require.NoError(t, err)
	ctx, rep := srv.withCertReport(withRequestRemote(context.Background(), "198.51.100.4:4843"), &ua.CreateSessionRequest{})
	require.NotNil(t, ctx)
	require.Equal(t, "198.51.100.4", rep.source(nil))
}

// TestAuditSummaries_Closed: after Close no report of the summaries is
// scheduled, and Start lets them be reported again; without auditing a
// summary is counted, not emitted.
func TestAuditSummaries_Closed(t *testing.T) {
	srv, err := New(InsecureNoSecurity(), WithAuditing(true), WithUnauthenticatedAuditRate(1, 1))
	require.NoError(t, err)
	u := srv.unauthBudget()
	require.True(t, srv.unauthAudit(unauthOpenRefused, "192.0.2.1"))
	srv.closeAuditSummaries()
	ok, schedule := u.admit(unauthOpenRefused, "192.0.2.1")
	require.True(t, ok)
	require.False(t, schedule)

	// A report scheduled before Close came is stopped.
	stopped := false
	u.mu.Lock()
	u.closed = false
	u.mu.Unlock()
	u.after = func(time.Duration, func()) func() bool {
		u.mu.Lock()
		u.closed = true // Close comes now
		u.mu.Unlock()
		return func() bool { stopped = true; return true }
	}
	require.False(t, srv.unauthAudit(unauthOpenRefused, "192.0.2.1"))
	require.True(t, stopped)

	srv.reopenAuditSummaries()
	u.mu.Lock()
	require.False(t, u.closed)
	u.mu.Unlock()

	srv.auditing.Store(false)
	srv.emitAuditSummary(summaryKey{unauthOpenRefused, "192.0.2.1"}, auditSummary{count: 1, first: time.Now(), last: time.Now()})
}

// TestCreateSessionDone_RefusedBeyondBudget: a refused CreateSession on a
// None channel beyond the audit budget of its source is in a summary, not
// audited on its own.
func TestCreateSessionDone_RefusedBeyondBudget(t *testing.T) {
	s := newTestServer()
	_, audits := auditHistory(t, s)
	require.NoError(t, WithUnauthenticatedAuditRate(1, 1)(s.cfg))
	u := s.unauthBudget()
	u.after = func(time.Duration, func()) func() bool { return func() bool { return true } }
	const source = "192.0.2.9"
	require.True(t, s.unauthAudit(unauthSession, source)) // takes the budget
	before := s.limits.counts()[LimitAuditAggregated]
	req := &ua.CreateSessionRequest{RequestHeader: &ua.RequestHeader{RequestHandle: 1}, SessionName: "s"}
	resp := &ua.CreateSessionResponse{ResponseHeader: &ua.ResponseHeader{RequestHandle: 1}}
	s.createSessionDone(scNone(), req, resp, ua.StatusBadTooManySessions, certCheck{}, unauthUndecided, source)
	settle(s)
	require.Equal(t, before+1, s.limits.counts()[LimitAuditAggregated])
	require.Empty(t, audits(id.AuditCreateSessionEventType))
}

// TestAuditSummaries_Order: summaries that began at the same time are reported
// by kind, then by source. A report that its caller does not schedule stops
// nothing.
func TestAuditSummaries_Order(t *testing.T) {
	u := newUnauthAudits(1, 1)
	ok, _ := u.admit(unauthOpenRefused, "a")
	require.True(t, ok)
	ok, schedule := u.admit(unauthOpenRefused, "a")
	require.False(t, ok)
	require.True(t, schedule)
	require.False(t, u.stop())

	s := newTestServer()
	_, audits := auditHistory(t, s)
	require.NoError(t, WithUnauthenticatedAuditRate(1, 1)(s.cfg))
	b := s.unauthBudget()
	now := time.Unix(3000, 0).UTC()
	b.setClock(func() time.Time { return now })
	b.after = func(time.Duration, func()) func() bool { return func() bool { return true } }
	require.True(t, s.unauthAudit(unauthOpenRefused, "192.0.2.1"))
	for _, r := range []struct {
		kind   unauthKind
		source string
	}{{unauthSession, "192.0.2.2"}, {unauthOpenRefused, "192.0.2.2"}, {unauthOpenRefused, "192.0.2.1"}} {
		require.False(t, s.unauthAudit(r.kind, r.source))
	}
	s.reportAuditSummaries()
	settle(s)
	var got []string
	for _, ev := range audits(id.AuditSecurityEventType) {
		got = append(got, fmt.Sprint(ev.field("AggregatedKind"), " ", ev.field("AggregatedSource")))
	}
	require.Equal(t, []string{
		"OpenSecureChannel refused 192.0.2.1",
		"OpenSecureChannel refused 192.0.2.2",
		"Session on a None channel 192.0.2.2",
	}, got)
}
