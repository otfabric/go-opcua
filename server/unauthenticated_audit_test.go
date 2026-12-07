// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"net"
	"runtime"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// The source of a client: an IPv4 address, also mapped into IPv6, the /64
// prefix of an IPv6 address, and one source for every client without a
// usable address.
func TestAuditSource(t *testing.T) {
	for _, c := range []struct {
		addr net.Addr
		want string
	}{
		{&net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 4840}, "192.0.2.1"},
		{&net.TCPAddr{IP: net.ParseIP("::ffff:192.0.2.1"), Port: 1}, "192.0.2.1"},
		{&net.TCPAddr{IP: net.ParseIP("2001:db8:1:2:3:4:5:6"), Port: 1}, "2001:db8:1:2::/64"},
		{&net.TCPAddr{IP: net.ParseIP("2001:db8:1:2:ffff::1"), Port: 1, Zone: "en0"}, "2001:db8:1:2::/64"},
		{&net.TCPAddr{IP: net.ParseIP("2001:db8:1:3::1"), Port: 1}, "2001:db8:1:3::/64"},
		{&net.UDPAddr{IP: net.IPv4(192, 0, 2, 9), Port: 1}, "192.0.2.9"},
		{&net.TCPAddr{IP: net.IPv4zero}, auditSourceUnknown},
		{&net.TCPAddr{}, auditSourceUnknown},
		{(*net.TCPAddr)(nil), auditSourceUnknown},
		{(*net.UDPAddr)(nil), auditSourceUnknown},
		{nil, auditSourceUnknown},
		{&net.UnixAddr{Name: "/tmp/x", Net: "unix"}, auditSourceUnknown},
		{&net.IPAddr{IP: net.IPv4(192, 0, 2, 3)}, auditSourceUnknown},
		{otherAddr("192.0.2.4:4840"), "192.0.2.4"},
		{otherAddr("[2001:db8::1]:4840"), "2001:db8::/64"},
	} {
		require.Equal(t, c.want, auditSource(c.addr), "%v", c.addr)
	}
}

// otherAddr is a net.Addr of another type than those of the net package.
type otherAddr string

func (a otherAddr) Network() string { return "tcp" }
func (a otherAddr) String() string  { return string(a) }

// WithUnauthenticatedAuditRate can only lower the rate, and the share of a
// source is below it.
func TestWithUnauthenticatedAuditRate(t *testing.T) {
	for _, c := range []struct{ rate, share int }{
		{0, 0}, {-1, 1}, {0, 1}, {129, 16}, {8, 8}, {8, 9}, {8, 0}, {8, -1}, {1, 2}, {1, 0},
	} {
		require.Error(t, WithUnauthenticatedAuditRate(c.rate, c.share)(&serverConfig{}), "%d %d", c.rate, c.share)
	}
	for _, c := range []struct{ rate, share int }{{1, 1}, {2, 1}, {16, 2}, {128, 127}, {128, 16}} {
		cfg := &serverConfig{}
		require.NoError(t, WithUnauthenticatedAuditRate(c.rate, c.share)(cfg), "%d %d", c.rate, c.share)
		rate, share := cfg.unauthenticatedAuditLimits()
		require.Equal(t, c.rate, rate)
		require.Equal(t, c.share, share)
	}
	rate, share := (&serverConfig{}).unauthenticatedAuditLimits()
	require.Equal(t, 128, rate)
	require.Equal(t, 16, share, "max(1, rate/8)")
	_, err := New(WithUnauthenticatedAuditRate(0, 0))
	require.Error(t, err, "it cannot be turned off")
}

// The budget gives each source its share of the second and the server its
// rate; a new second starts afresh.
func TestUnauthAudits_Shares(t *testing.T) {
	now := time.Unix(1000, 0)
	u := newUnauthAudits(8, 2)
	u.setClock(func() time.Time { return now })
	admit := func(src string) bool {
		ok, _ := u.admit(unauthOpenRefused, src)
		return ok
	}
	v4, v6a, v6b, v6c := auditSource(&net.TCPAddr{IP: net.IPv4(192, 0, 2, 1)}),
		auditSource(&net.TCPAddr{IP: net.ParseIP("2001:db8::1")}), auditSource(&net.TCPAddr{IP: net.ParseIP("2001:db8::2")}),
		auditSource(&net.TCPAddr{IP: net.ParseIP("2001:db8:0:1::1")})
	require.True(t, admit(v4))
	require.True(t, admit(v4))
	require.False(t, admit(v4), "the share of an IPv4 address")
	require.True(t, admit(v6a))
	require.True(t, admit(v6b), "the same /64")
	require.False(t, admit(v6a), "the share of a /64")
	require.True(t, admit(v6c))
	require.True(t, admit(auditSourceUnknown))
	require.True(t, admit(auditSource(nil)))
	require.False(t, admit(auditSource(&net.UnixAddr{})), "the clients without an address share one source")
	require.True(t, admit(v6c))
	require.False(t, admit("198.51.100.1"), "the rate of the server")

	now = now.Add(time.Second)
	require.True(t, admit(v4), "a new second")
	now = now.Add(-time.Hour)
	require.True(t, admit(v4), "a clock that went back starts a new second")
}

// The default share is below the rate, also with a rate of 2; a rate of 1
// is a share of 1.
func TestUnauthAudits_DefaultShare(t *testing.T) {
	for rate, share := range map[int]int{1: 1, 2: 1, 3: 1, 8: 1, 9: 1, 16: 2, 128: 16} {
		cfg := &serverConfig{}
		require.NoError(t, WithUnauthenticatedAuditRate(rate, max(1, rate/8))(cfg))
		_, got := cfg.unauthenticatedAuditLimits()
		require.Equal(t, share, got, "rate %d", rate)
		if rate > 1 {
			require.Less(t, got, rate)
		}
	}
}

// What is not audited one by one is in summaries: one for each source of a
// kind, up to maxAuditSummarySources, and one for the others with how many
// they were. A summary is reported as an audit event.
func TestUnauthAudits_Summaries(t *testing.T) {
	s := newTestServer()
	_, audits := auditHistory(t, s)
	require.NoError(t, WithUnauthenticatedAuditRate(1, 1)(s.cfg))
	now := time.Unix(2000, 0).UTC()
	u := s.unauthBudget()
	u.setClock(func() time.Time { return now })
	var scheduled []func()
	u.after = func(d time.Duration, f func()) func() bool {
		require.Equal(t, auditSummaryWindow, d)
		scheduled = append(scheduled, f)
		return func() bool { return true }
	}
	addr := func(i int) net.Addr { return &net.TCPAddr{IP: net.IPv4(10, 0, 0, byte(i))} }
	require.True(t, s.unauthAudit(unauthOpenRefused, auditSource(addr(0))))
	for i := range maxAuditSummarySources + 3 {
		require.False(t, s.unauthAudit(unauthOpenRefused, auditSource(addr(i))))
		now = now.Add(time.Millisecond)
	}
	require.False(t, s.unauthAudit(unauthOpenRefused, auditSource(addr(maxAuditSummarySources+2))), "a source of the others again")
	require.False(t, s.unauthAudit(unauthSession, auditSource(addr(1))))
	require.Len(t, scheduled, 1, "one report of the summaries is due")
	require.EqualValues(t, maxAuditSummarySources+5, s.limits.counts()[LimitAuditAggregated])

	scheduled[0]()
	settle(s)
	evs := audits(id.AuditSecurityEventType)
	require.Len(t, evs, maxAuditSummarySources+2)
	var others *HistoricalEvent
	for _, ev := range evs {
		if ev.field("AggregatedSource") == auditSourceOthers {
			others = ev
		}
	}
	require.NotNil(t, others)
	require.Equal(t, uint64(4), others.field("AggregatedCount"))
	require.Equal(t, uint32(3), others.field("AggregatedSources"))
	require.Equal(t, "OpenSecureChannel refused", others.field("AggregatedKind"))
	require.Equal(t, auditSourceOpenChannel, others.field("SourceName"))
	require.Equal(t, now.Add(-3*time.Millisecond), others.field("WindowStart"))
	require.Equal(t, now, others.field("WindowEnd"))
	require.Equal(t, map[string]uint64{"OpenSecureChannel refused": maxAuditSummarySources + 4, "Session on a None channel": 1}, summaries(evs))

	// Nothing more is due; a later one is scheduled again.
	s.reportAuditSummaries()
	settle(s)
	require.Empty(t, audits(id.AuditSecurityEventType))
	require.False(t, s.unauthAudit(unauthOpenNone, auditSource(addr(5))))
	require.Len(t, scheduled, 2)

	// Close reports what is due.
	s.closeAuditSummaries()
	settle(s)
	require.Equal(t, map[string]uint64{"OpenSecureChannel None": 1}, summaries(audits(id.AuditSecurityEventType)))
	s.closeAuditSummaries()
	settle(s)
	require.Empty(t, audits(id.AuditSecurityEventType), "nothing due")
	(&Server{}).closeAuditSummaries()
}

// The default schedule of the summaries is a timer.
func TestUnauthAudits_Timer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		u := newUnauthAudits(1, 1)
		fired := make(chan struct{})
		stop := u.after(time.Second, func() { close(fired) })
		time.Sleep(time.Second)
		<-fired
		require.False(t, stop())
	})
}

// Without auditing and without a SessionObserver nothing is reported, and
// nothing takes a place.
func TestUnauthAudit_NothingReported(t *testing.T) {
	s := newTestServer()
	for range 100 {
		require.True(t, s.unauthAudit(unauthOpenRefused, auditSourceUnknown))
	}
	require.Nil(t, s.unauth)
}

// A refused CreateSession or ActivateSession on a channel without a writer is
// not counted against a channel.
func TestRefusedOnNoneChannel_NoWriter(t *testing.T) {
	(&Server{}).refusedOnNoneChannel(scNone()) // no channel broker
	s := newTestServer()
	s.refusedOnNoneChannel(scNone())
	s.cb = newChannelBroker(silentLogger(), "opc.tcp://x", nil)
	s.refusedOnNoneChannel(scNone())
	require.False(t, isNoneChannel(nil))
	require.True(t, isNoneChannel(uasc.NewCryptoChannel(&uasc.Config{})), "a policy not known yet")
}

// recordedServer is a server for the tests of the recorder.
func recordedServer() *Server {
	return &Server{cfg: &serverConfig{logger: silentLogger()}, limits: newLimitCounters(nil, nil)}
}

// orderSink records the EventIds it is given, and blocks on gate first if
// it is not nil.
type orderSink struct {
	mu   sync.Mutex
	ids  []string
	gate chan struct{}
}

func (o *orderSink) RecordEvent(_ *ua.NodeID, ev *HistoricalEvent) {
	if o.gate != nil {
		<-o.gate
	}
	o.mu.Lock()
	o.ids = append(o.ids, string(ev.EventID()))
	o.mu.Unlock()
}

func (o *orderSink) ReadEvents(*ua.NodeID, time.Time, time.Time, uint32, func(*HistoricalEvent) bool, []byte) ([]*HistoricalEvent, []byte, ua.StatusCode) {
	return nil, nil, ua.StatusOK
}

func (o *orderSink) recorded() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]string(nil), o.ids...)
}

// classNames names the classes in the tests.
var classNames = [numEventClasses]string{"ordinary", "audit", "unauthenticated", "summary"}

func pending(p EventHistoryProvider, id string, c eventClass) pendingEvent {
	return pendingEvent{p: p, notifier: ua.NewNumericNodeID(0, 2253), class: c,
		he: &HistoricalEvent{Fields: map[string]*ua.Variant{"EventId": ua.MustVariant([]byte(id))}}}
}

// The recorder takes what waits by class: summaries, audit events, other
// events, and the audit events of requests before authentication last. A full
// queue of a class drops and counts, the audit events apart.
func TestEventRecorder_ClassesAndCapacity(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := recordedServer()
		r := s.recorder()
		sink := &orderSink{gate: make(chan struct{})}
		r.add(pending(sink, "first", classOrdinary))
		synctest.Wait() // the first call waits for the gate
		for c := range numEventClasses {
			for range recorderCapacity[c] + 1 {
				r.add(pending(sink, classNames[c], c))
			}
		}
		require.Equal(t, recorderCapacity[0]+recorderCapacity[1]+recorderCapacity[2]+recorderCapacity[3], r.waiting())
		counts := s.limits.counts()
		require.EqualValues(t, 1, counts[LimitEventNotRecorded])
		require.EqualValues(t, 3, counts[LimitSecurityEventLost])
		close(sink.gate)
		require.True(t, r.wait(context.Background()))
		got := sink.recorded()
		require.Equal(t, "first", got[0])
		order := []string{}
		for _, id := range got[1:] {
			if len(order) == 0 || order[len(order)-1] != id {
				order = append(order, id)
			}
		}
		require.Equal(t, []string{"summary", "audit", "ordinary", "unauthenticated"}, order)
		require.Zero(t, r.waiting())
	})
}

// A call of the provider that does not return within the bound is
// abandoned and counted, and no other is made until it returns: never more
// than one abandoned call.
func TestEventRecorder_AbandonedCall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := recordedServer()
		r := s.recorder()
		sink := &orderSink{gate: make(chan struct{})}
		r.add(pending(sink, "a", classAudit))
		r.add(pending(sink, "b", classAudit))
		time.Sleep(eventHistoryCallBound)
		synctest.Wait()
		require.EqualValues(t, 1, s.limits.counts()[LimitEventHistoryAbandoned])
		// The recorder waits for the abandoned call; no second call starts.
		time.Sleep(10 * eventHistoryCallBound)
		synctest.Wait()
		require.EqualValues(t, 1, s.limits.counts()[LimitEventHistoryAbandoned])
		require.Empty(t, sink.recorded())
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		require.False(t, r.wait(ctx), "the recorder is busy")
		cancel()
		close(sink.gate)
		require.True(t, r.wait(context.Background()))
		require.Equal(t, []string{"a", "b"}, sink.recorded())
	})
}

// brokenProvider panics or ends its goroutine on every event.
type brokenProvider struct {
	orderSink
	goexit bool
}

func (f *brokenProvider) RecordEvent(*ua.NodeID, *HistoricalEvent) {
	if f.goexit {
		runtime.Goexit()
	}
	panic("provider")
}

// A provider that panics or ends its goroutine loses that event only, counted
// by its class.
func TestEventRecorder_ProviderFails(t *testing.T) {
	s := recordedServer()
	r := s.recorder()
	r.add(pending(&brokenProvider{}, "a", classOrdinary))
	r.add(pending(&brokenProvider{goexit: true}, "b", classAudit))
	require.True(t, r.wait(context.Background()))
	counts := s.limits.counts()
	require.EqualValues(t, 1, counts[LimitEventNotRecorded])
	require.EqualValues(t, 1, counts[LimitSecurityEventLost])
	require.EqualValues(t, 2, s.eventsNotRecorded.Load())
	s.closeEvents()
	(&Server{}).closeEvents()
}

// The class of an event.
func TestClassOf(t *testing.T) {
	require.Equal(t, classOrdinary, classOf(&BaseEvent{}, nil))
	require.Equal(t, classOrdinary, classOf(&BaseEvent{}, &HistoricalEvent{}))
	require.Equal(t, classAudit, classOf(&BaseEvent{audit: true}, nil))
	require.Equal(t, classAudit, classOf(&BaseEvent{}, &HistoricalEvent{Audit: true}))
	require.Equal(t, classUnauth, classOf(&BaseEvent{class: classUnauth}, nil))
	require.Equal(t, classSummary, classOf(&BaseEvent{class: classSummary}, nil))
}

// historianEvent is an event of class c at the second i.
func historianEvent(name string, i int, c eventClass) *HistoricalEvent {
	return &HistoricalEvent{class: c, Fields: map[string]*ua.Variant{
		"EventId": ua.MustVariant([]byte(name)), "Time": ua.MustVariant(time.Unix(int64(1000+i), 0).UTC()),
	}}
}

// The audit events of requests before authentication take at most a quarter
// of the event history of a notifier, their summaries an eighth; they make
// room among their own class only.
func TestHistorian_ClassQuota(t *testing.T) {
	h := NewHistorian()
	n := ua.NewNumericNodeID(0, id.Server)
	h.EnableEvents(n, 8) // unauth 2, summary 1
	names := func() []string {
		evs, _, _ := h.ReadEvents(n, time.Unix(0, 0), time.Unix(1e6, 0), 0, nil, nil)
		var out []string
		for _, ev := range evs {
			out = append(out, string(ev.EventID()))
		}
		return out
	}
	h.RecordEvent(n, historianEvent("a1", 1, classAudit))
	h.RecordEvent(n, historianEvent("u1", 2, classUnauth))
	h.RecordEvent(n, historianEvent("u2", 3, classUnauth))
	h.RecordEvent(n, historianEvent("u3", 4, classUnauth))
	h.RecordEvent(n, historianEvent("s1", 5, classSummary))
	h.RecordEvent(n, historianEvent("s2", 6, classSummary))
	require.Equal(t, []string{"a1", "u2", "u3", "s2"}, names())
	for i := range 4 {
		h.RecordEvent(n, historianEvent("o"+string(rune('0'+i)), 10+i, classOrdinary))
	}
	require.Len(t, names(), 8)
	h.RecordEvent(n, historianEvent("u4", 20, classUnauth))
	require.Equal(t, []string{"a1", "u3", "s2", "o0", "o1", "o2", "o3", "u4"}, names(), "a full history: only its own class makes room")
	h.RecordEvent(n, historianEvent("u0", 0, classUnauth))
	require.NotContains(t, names(), "u0", "older than those of its class")

	// Full of other events, an event of a quota class has no room.
	h.EnableEvents(n, 4)
	for i := range 4 {
		h.RecordEvent(n, historianEvent("a"+string(rune('0'+i)), i, classAudit))
	}
	h.RecordEvent(n, historianEvent("u", 9, classUnauth))
	require.Equal(t, []string{"a0", "a1", "a2", "a3"}, names())

	// Larger than the bytes of the history.
	h.SetMaxBytes(64)
	eh := h.events[n.String()]
	require.Equal(t, ua.StatusBadOutOfMemory, eh.makeRoomFor(&storedEvent{size: 1 << 20, class: classUnauth}, 64))
	require.Zero(t, classQuota(classAudit, 8))
	require.Equal(t, 1, classQuota(classUnauth, 1))
}

// unauthItemEvent emits the event name of class c (an audit event for any
// class but classOrdinary) to the Server object.
func unauthItemEvent(s *Server, name string, c eventClass) {
	s.emitEvent(ua.NewNumericNodeID(0, id.Server), &BaseEvent{
		EventID: []byte(name), EventType: ua.NewNumericNodeID(0, id.AuditEventType),
		Message: ua.NewLocalizedText(name), audit: c != classOrdinary, class: c,
	}, false)
}

// queuedNames returns the messages of the events queued for item.
func queuedNames(sub *Subscription, item *MonitoredItem) []string {
	sub.evMu.Lock()
	defer sub.evMu.Unlock()
	var out []string
	for _, e := range item.events {
		if !e.overflow {
			out = append(out, e.ef.EventFields[1].Value().(*ua.LocalizedText).Text)
		}
	}
	return out
}

// In the full event queue of a monitored item the audit events of requests
// before authentication make room for others and for each other, and never
// displace another event; an audit event that is lost is counted.
func TestEventQueue_UnauthClass(t *testing.T) {
	for _, oldest := range []bool{true, false} {
		t.Run(map[bool]string{true: "DiscardOldest", false: "DiscardNewest"}[oldest], func(t *testing.T) {
			s := newTestServer()
			sub, hdr := newItemTestSub(t, s, 1)
			item := newEventItem(t, s, hdr, 1, 2, oldest)
			sub.Session.setRoles(adminRoles())
			unauthItemEvent(s, "u1", classUnauth)
			unauthItemEvent(s, "a1", classAudit)
			unauthItemEvent(s, "a2", classAudit)
			require.Equal(t, []string{"a1", "a2"}, queuedNames(sub, item), "an audit event displaces one of a request before authentication")
			lost := s.limits.counts()[LimitSecurityEventLost]
			unauthItemEvent(s, "u2", classUnauth)
			require.Equal(t, []string{"a1", "a2"}, queuedNames(sub, item), "it does not displace another")
			require.Equal(t, lost+1, s.limits.counts()[LimitSecurityEventLost])
			unauthItemEvent(s, "o1", classOrdinary)
			if oldest {
				require.Equal(t, []string{"a2", "o1"}, queuedNames(sub, item))
				require.Equal(t, lost+2, s.limits.counts()[LimitSecurityEventLost], "a discarded audit event")
			} else {
				require.Equal(t, []string{"a1", "a2"}, queuedNames(sub, item))
				require.Equal(t, lost+1, s.limits.counts()[LimitSecurityEventLost], "not an audit event")
			}
		})
	}
	t.Run("DiscardOldestAmongUnauth", func(t *testing.T) {
		s := newTestServer()
		sub, hdr := newItemTestSub(t, s, 1)
		item := newEventItem(t, s, hdr, 1, 2, true)
		sub.Session.setRoles(adminRoles())
		unauthItemEvent(s, "u1", classUnauth)
		unauthItemEvent(s, "u2", classUnauth)
		unauthItemEvent(s, "u3", classUnauth)
		require.Equal(t, []string{"u2", "u3"}, queuedNames(sub, item))
	})
}

// The refusals reported to the SessionObserver after one that ended its
// goroutine are made by another.
func TestRejectionReports_Goexit(t *testing.T) {
	var q rejectionReports
	var mu sync.Mutex
	var got []ua.StatusCode
	q.add(Rejection{Status: ua.StatusBadInternalError}, func(Rejection) { runtime.Goexit() })
	for _, st := range []ua.StatusCode{ua.StatusBadUserAccessDenied, ua.StatusBadSecurityChecksFailed} {
		q.add(Rejection{Status: st}, func(r Rejection) {
			mu.Lock()
			got = append(got, r.Status)
			mu.Unlock()
		})
	}
	q.wait(context.Background())
	require.Equal(t, []ua.StatusCode{ua.StatusBadUserAccessDenied, ua.StatusBadSecurityChecksFailed}, got)
	q.wait(context.Background())
	ctx, cancel := context.WithCancel(context.Background())
	gate := make(chan struct{})
	q.add(Rejection{}, func(Rejection) { <-gate })
	cancel()
	q.wait(ctx)
	close(gate)
	q.wait(context.Background())
}
