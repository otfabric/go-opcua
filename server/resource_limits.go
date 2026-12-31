// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"sync"
	"sync/atomic"

	"github.com/otfabric/go-opcua/internal/callback"
)

// LimitKind names what the server did when one of its limits was reached:
// it refused something, or made room by dropping something older. The
// values are stable strings, suited as metric labels.
type LimitKind string

// The kinds of limits the server counts. Each is counted once per refused
// or dropped thing: a CreateMonitoredItems request of which 10 items are
// refused counts 10 LimitMonitoredItemRejected.
const (
	// LimitConnectionRefused: a new connection was refused because the
	// server has as many as WithMaxConnections allows and none can make
	// room (opc.tcp and opc.wss: Bad_TcpServerTooBusy).
	LimitConnectionRefused LimitKind = "connection_refused"
	// LimitConnectionEvicted: a connection without a session (opc.tcp,
	// opc.wss) or without a request (opc.https, opcua+uajson) was closed to
	// make room for a new one.
	LimitConnectionEvicted LimitKind = "connection_evicted"
	// LimitSessionRejected: CreateSession failed with Bad_TooManySessions.
	LimitSessionRejected LimitKind = "session_rejected"
	// LimitSessionSourceRefused: CreateSession failed with
	// Bad_TooManySessions because the clients of its source had as many
	// sessions as WithMaxSessionsPerSource allows and none of them could make
	// room. Not counted as LimitSessionRejected.
	LimitSessionSourceRefused LimitKind = "session_source_refused"
	// LimitConnectionSourceRefused: a new connection was refused because the
	// clients of its source had as many as WithMaxConnectionsPerSource allows
	// and none of them could make room (opc.tcp and opc.wss:
	// Bad_TcpServerTooBusy). Not counted as LimitConnectionRefused.
	LimitConnectionSourceRefused LimitKind = "connection_source_refused"
	// LimitSessionReclaimed: an activated session whose secure channel was
	// gone was closed to make room for a new one (WithMaxSessions).
	LimitSessionReclaimed LimitKind = "session_reclaimed"
	// LimitPendingSessionEvicted: a session that was not activated was
	// closed to make room for a new one (WithMaxSessions).
	LimitPendingSessionEvicted LimitKind = "pending_session_evicted"
	// LimitSubscriptionRejected: CreateSubscription failed, or a
	// TransferSubscriptions result was, Bad_TooManySubscriptions.
	LimitSubscriptionRejected LimitKind = "subscription_rejected"
	// LimitSubscriptionSourceRefused: CreateSubscription failed, or a
	// TransferSubscriptions result was, Bad_TooManySubscriptions because the
	// clients of its source had as many subscriptions as
	// WithMaxSubscriptionsPerSource allows, or would have had more monitored
	// items than WithMaxMonitoredItemsPerSource with the one to transfer. Not
	// counted as LimitSubscriptionRejected.
	LimitSubscriptionSourceRefused LimitKind = "subscription_source_refused"
	// LimitMonitoredItemSourceRefused: an item of CreateMonitoredItems got
	// Bad_TooManyMonitoredItems because the clients of its source had as many
	// as WithMaxMonitoredItemsPerSource allows. Not counted as
	// LimitMonitoredItemRejected.
	LimitMonitoredItemSourceRefused LimitKind = "monitored_item_source_refused"
	// LimitContinuationPointSourceRefused: an operation of Browse got
	// Bad_NoContinuationPoints, or a QueryFirst got Bad_OutOfMemory, because
	// its continuation point did not fit
	// WithMaxContinuationPointBytesPerSource. Not counted as
	// LimitContinuationPointRejected.
	LimitContinuationPointSourceRefused LimitKind = "continuation_point_source_refused"
	// LimitFileHandleSourceRefused: Open of a FileType object failed with
	// Bad_TooManyOperations: the clients of its source have
	// FileConfig.MaxHandlesPerSource handles of the file open. Not counted as
	// LimitFileHandleRejected.
	LimitFileHandleSourceRefused LimitKind = "file_handle_source_refused"
	// LimitAdmissionSourceRefused: a request was refused as for
	// LimitAdmissionRejected, or a subscription was not transferred, because
	// the subscriptions of its source had used up
	// WithMaxQueuedBytesPerSource. Not counted as LimitAdmissionRejected.
	LimitAdmissionSourceRefused LimitKind = "admission_source_refused"
	// LimitMonitoredItemRejected: an item of CreateMonitoredItems got
	// Bad_TooManyMonitoredItems.
	LimitMonitoredItemRejected LimitKind = "monitored_item_rejected"
	// LimitTriggeringLinkRejected: a SetTriggering request failed with
	// Bad_TooManyOperations because the subscription would have had more
	// triggering links than WithMaxTriggeringLinksPerSubscription allows.
	// Counted once per link the request would have added.
	LimitTriggeringLinkRejected LimitKind = "triggering_link_rejected"
	// LimitContinuationPointRejected: an operation of Browse or HistoryRead
	// got Bad_NoContinuationPoints, or a QueryFirst got Bad_OutOfMemory
	// because its continuation point did not fit
	// WithMaxContinuationPointBytesPerSession or WithMaxContinuationPointBytes.
	LimitContinuationPointRejected LimitKind = "continuation_point_rejected"
	// LimitContinuationPointEvicted: a continuation point of an earlier
	// Browse, QueryFirst or HistoryRead of the session was freed to make
	// room for a new one.
	LimitContinuationPointEvicted LimitKind = "continuation_point_evicted"
	// LimitPublishRequestEvicted: a queued Publish request was answered
	// with Bad_TooManyPublishRequests to make room for a new one.
	LimitPublishRequestEvicted LimitKind = "publish_request_evicted"
	// LimitQueueOverflow: a full queue of a monitored item dropped a
	// notification (the overflow of MonitoringQueueOverflowCount and
	// EventQueueOverflowCount), or the queue of the events an application
	// sends on a subscription's EventNotifyChannel dropped its oldest.
	LimitQueueOverflow LimitKind = "queue_overflow"
	// LimitQueueStarved: a data monitored item reported Bad_OutOfMemory
	// instead of a value: the queue budget (WithMaxQueuedPerSession) had no
	// room for it.
	LimitQueueStarved LimitKind = "queue_starved"
	// LimitRetransmissionDiscarded: the retransmission queue of a session
	// was full and dropped its oldest NotificationMessage before it was
	// acknowledged.
	LimitRetransmissionDiscarded LimitKind = "retransmission_discarded"
	// LimitRequestRefused: a request on opc.https or opcua+uajson was
	// refused before it was served: too many requests being read (HTTP
	// 503), a body above 2 MiB (HTTP 413), or too many requests of its
	// client waiting to be served (Bad_ResourceUnavailable).
	LimitRequestRefused LimitKind = "request_refused"
	// LimitFileHandleRejected: Open of a FileType object failed with
	// Bad_TooManyOperations: it has FileConfig.MaxHandles open.
	LimitFileHandleRejected LimitKind = "file_handle_rejected"
	// LimitAdmissionRejected: a request was refused because accepting it
	// would exceed a resource budget of the server: CreateSubscription, an
	// item of CreateMonitoredItems, or a SetTriggering request that adds
	// links (once per link), was Bad_OutOfMemory because the memory of the
	// subscriptions (WithMaxQueuedBytes) was used up.
	LimitAdmissionRejected LimitKind = "admission_rejected"
	// LimitRequestBackpressure: a request waited before it was served
	// because the requests in flight had reached WithMaxRequestsInFlight or
	// WithMaxRequestBytesInFlight; its connection was not read from
	// meanwhile. No request is refused for it.
	LimitRequestBackpressure LimitKind = "request_backpressure"
	// LimitHandshakeDelayed: an OpenSecureChannel, a TLS handshake, a
	// CreateSession or an ActivateSession waited for a token of
	// WithHandshakeRate before its asymmetric cryptography, and then went
	// ahead.
	LimitHandshakeDelayed LimitKind = "handshake_delayed"
	// LimitHandshakeRefused: one of them found no token of WithHandshakeRate
	// in time and was refused: OpenSecureChannel with Bad_TcpServerTooBusy,
	// the TLS handshake failed, CreateSession or ActivateSession with
	// Bad_ResourceUnavailable.
	LimitHandshakeRefused LimitKind = "handshake_refused"
	// LimitAuditAggregated: a request that a client made before it
	// authenticated was not audited and reported to the SessionObserver
	// (OnRejected) one by one, because its source or the server had used
	// the places of WithUnauthenticatedAuditRate of the second: a refused
	// OpenSecureChannel of any security policy (with the audit event of its
	// certificate), an OpenSecureChannel with the security policy None that
	// opened the channel (with the audit event of its end), a CreateSession on
	// a channel with None, or an ActivateSession refused there for a session
	// that was never activated. A summary audit event counts it: an
	// AuditSecurityEventType with the fields AggregatedKind, AggregatedSource,
	// AggregatedCount, AggregatedSources, WindowStart and WindowEnd, reported
	// up to 10 s later.
	LimitAuditAggregated LimitKind = "audit_aggregated"
	// LimitUnauthenticatedRefused: a channel with the security policy None
	// whose OpenSecureChannel was beyond WithUnauthenticatedAuditRate was
	// closed after its response; or a channel with None was closed because 4
	// of its CreateSession and ActivateSession requests were refused.
	LimitUnauthenticatedRefused LimitKind = "unauthenticated_refused"
	// LimitEventNotRecorded: an event that is not an audit event did not reach
	// the event history: 1024 such events waited for it already, the
	// Historian had no place for it, or the EventHistoryProvider panicked or
	// ended its goroutine (runtime.Goexit) recording it.
	LimitEventNotRecorded LimitKind = "event_not_recorded"
	// LimitSecurityEventLost: an audit event did not reach the event
	// history, or was discarded by the full event queue of a monitored item:
	// 1024 audit events (256 of requests before authentication, 64
	// summaries) waited for the event history already, the Historian had no
	// place for it in the part of its class, or the provider panicked or
	// ended its goroutine recording it. Counted apart from the
	// other events.
	LimitSecurityEventLost LimitKind = "security_event_lost"
	// LimitEventHistoryAbandoned: a call of the EventHistoryProvider of the
	// application did not return within 5 s. The server stops waiting for
	// it, and makes no other call until it returns; its event may still be
	// recorded.
	LimitEventHistoryAbandoned LimitKind = "event_history_abandoned"
	// LimitRejectionNotReported: a call of SessionObserver.OnRejected was not
	// made because 64 calls already waited for an OnRejected that did not
	// return.
	LimitRejectionNotReported LimitKind = "rejection_not_reported"
	// LimitSessionEventNotReported: a call of OnConnectionOpened,
	// OnConnectionClosed, OnSessionActivated or OnSessionClosed of the
	// SessionObserver was not made because 64 such calls already waited for
	// one that did not return.
	LimitSessionEventNotReported LimitKind = "session_event_not_reported"
)

// The transports OnLimit names for the connection limits.
const (
	transportTCP    = "opc.tcp"
	transportWSS    = "opc.wss"
	transportHTTPS  = "opc.https"
	transportUAJSON = "opcua+uajson"
)

// limitID is the index of a LimitKind in limitCounters.
type limitID uint8

const (
	limConnectionRefused limitID = iota
	limConnectionEvicted
	limSessionRejected
	limSessionReclaimed
	limPendingSessionEvicted
	limSubscriptionRejected
	limMonitoredItemRejected
	limContinuationPointRejected
	limContinuationPointEvicted
	limPublishRequestEvicted
	limQueueOverflow
	limQueueStarved
	limRetransmissionDiscarded
	limRequestRefused
	limFileHandleRejected
	limAdmissionRejected
	limRequestBackpressure
	limHandshakeDelayed
	limHandshakeRefused
	limAuditAggregated
	limUnauthenticatedRefused
	limEventNotRecorded
	limSecurityEventLost
	limEventHistoryAbandoned
	limRejectionNotReported
	limSessionSourceRefused
	limConnectionSourceRefused
	limTriggeringLinkRejected
	limSessionEventNotReported
	limSubscriptionSourceRefused
	limMonitoredItemSourceRefused
	limContinuationPointSourceRefused
	limFileHandleSourceRefused
	limAdmissionSourceRefused
	numLimits
)

var limitKinds = [numLimits]LimitKind{
	LimitConnectionRefused,
	LimitConnectionEvicted,
	LimitSessionRejected,
	LimitSessionReclaimed,
	LimitPendingSessionEvicted,
	LimitSubscriptionRejected,
	LimitMonitoredItemRejected,
	LimitContinuationPointRejected,
	LimitContinuationPointEvicted,
	LimitPublishRequestEvicted,
	LimitQueueOverflow,
	LimitQueueStarved,
	LimitRetransmissionDiscarded,
	LimitRequestRefused,
	LimitFileHandleRejected,
	LimitAdmissionRejected,
	LimitRequestBackpressure,
	LimitHandshakeDelayed,
	LimitHandshakeRefused,
	LimitAuditAggregated,
	LimitUnauthenticatedRefused,
	LimitEventNotRecorded,
	LimitSecurityEventLost,
	LimitEventHistoryAbandoned,
	LimitRejectionNotReported,
	LimitSessionSourceRefused,
	LimitConnectionSourceRefused,
	LimitTriggeringLinkRejected,
	LimitSessionEventNotReported,
	LimitSubscriptionSourceRefused,
	LimitMonitoredItemSourceRefused,
	LimitContinuationPointSourceRefused,
	LimitFileHandleSourceRefused,
	LimitAdmissionSourceRefused,
}

// ResourceMetrics is told every time a limit of the server is reached. The
// value given to [WithMetrics] receives the calls if it implements this
// interface as well as [ServerMetrics]; a ServerMetrics without OnLimit is
// used as before.
//
// OnLimit is called once per refused or dropped thing, after the fact: the
// server decides and counts under its locks, and tells OnLimit afterwards on
// a goroutine of its own, never on the goroutine that reached the limit and
// never with a lock of the server held. So when OnLimit runs the refusal is
// made, the count of [Server.ResourceUsage] (Rejected) includes it, and the
// response that carries a refused status may have been sent already; what
// OnLimit reads of the server is its state at that later moment. The calls
// come in the order the limits were reached, one at a time, and may come
// after [Server.Close] returned for limits reached before. OnLimit may call
// any method of the Server.
//
// transport is "opc.tcp", "opc.wss", "opc.https" or "opcua+uajson" for
// LimitConnectionRefused, LimitConnectionEvicted, LimitRequestRefused and
// LimitRequestBackpressure, and LimitHandshakeDelayed and
// LimitHandshakeRefused of OpenSecureChannel and TLS handshakes, and empty for
// the other kinds and for those of CreateSession and ActivateSession.
//
// OnLimit should return promptly: increment a counter. While it does not,
// the server goes on and up to 1024 reports wait for it; those beyond are not
// made and are counted by [Server.LimitReportsDropped] (Rejected counts them
// all the same). A panicking OnLimit is recovered and logged. One that ends
// its goroutine (runtime.Goexit) is logged, and the next reports are made on
// another goroutine.
type ResourceMetrics interface {
	OnLimit(kind LimitKind, transport string)
}

// limitCounters counts the limits a server reached and tells hook.
type limitCounters struct {
	n [numLimits]atomic.Uint64
	// reports tells the ResourceMetrics; nil without one.
	reports *limitReports
	// report tells the SecurityObserver; nil without one. It does not block.
	report func(kind LimitKind, transport string)
}

// newLimitCounters returns the counters of a server whose WithMetrics value
// is m and whose logger is l (nil: none).
func newLimitCounters(m ServerMetrics, l *callback.Logger) *limitCounters {
	c := &limitCounters{}
	if rm, ok := m.(ResourceMetrics); ok {
		if l == nil {
			l = silentLogger()
		}
		c.reports = &limitReports{hook: rm, logger: l}
	}
	return c
}

// hit counts n times that the limit id was reached. l may be nil. It takes
// no lock but leaf locks and calls no code of the application, so that it
// may be called with any lock of the server held: the ResourceMetrics is
// told later (limitReports).
func (l *limitCounters) hit(id limitID, transport string, n int) {
	if l == nil || n <= 0 {
		return
	}
	l.n[id].Add(uint64(n))
	if l.report != nil {
		for range n {
			l.report(limitKinds[id], transport)
		}
	}
	l.reports.add(id, transport, uint64(n))
}

// dropped returns the number of OnLimit calls that were not made.
func (l *limitCounters) dropped() uint64 {
	if l == nil || l.reports == nil {
		return 0
	}
	return l.reports.dropped.Load()
}

// limitReportCapacity is the number of reports that wait for OnLimit. A
// report holds the calls of one kind on one transport that were reached one
// after the other.
const limitReportCapacity = 1024

// limitReport is the calls of OnLimit that wait: n times kind id on
// transport.
type limitReport struct {
	id        limitID
	transport string
	n         uint64
}

// limitReports delivers the limits reached to a ResourceMetrics, after the
// fact: hit queues them, and a goroutine of their own calls OnLimit. There
// is at most one such goroutine; it is started when a report waits and none
// runs, and ends when none waits. So OnLimit never runs on a goroutine of the
// protocol (a connection, a request, the publishing of a subscription, the
// sampler) nor with a lock of the server held, and a server that reaches no
// limit has no goroutine for it.
type limitReports struct {
	hook   ResourceMetrics
	logger *callback.Logger
	// dropped counts the calls not made because the queue was full.
	dropped atomic.Uint64

	// mu guards the ring of the reports that wait, head and n, and running.
	// It is a leaf lock: nothing is called with it held.
	mu      sync.Mutex
	queue   [limitReportCapacity]limitReport
	head, n int
	// running: a goroutine delivers the reports.
	running bool
}

// add queues n calls of OnLimit for id on transport and starts the goroutine
// that makes them when none runs. It never blocks; calls that do not fit are
// counted as dropped. A nil limitReports does nothing.
func (r *limitReports) add(id limitID, transport string, n uint64) {
	if r == nil {
		return
	}
	r.mu.Lock()
	if r.n > 0 {
		// The same limit again: one report more of the last.
		if last := &r.queue[(r.head+r.n-1)%limitReportCapacity]; last.id == id && last.transport == transport {
			last.n += n
			r.mu.Unlock()
			return
		}
	}
	if r.n == limitReportCapacity {
		r.mu.Unlock()
		r.dropped.Add(n)
		return
	}
	r.queue[(r.head+r.n)%limitReportCapacity] = limitReport{id: id, transport: transport, n: n}
	r.n++
	start := !r.running
	r.running = true
	r.mu.Unlock()
	if start {
		go r.run()
	}
}

// next takes the next call to make, or reports false and that no goroutine
// runs when there is none.
func (r *limitReports) next() (limitReport, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.n == 0 {
		r.running = false
		return limitReport{}, false
	}
	q := &r.queue[r.head]
	call := limitReport{id: q.id, transport: q.transport, n: 1}
	if q.n--; q.n == 0 {
		*q = limitReport{}
		r.head = (r.head + 1) % limitReportCapacity
		r.n--
	}
	return call, true
}

// run makes the calls that wait. An OnLimit that ends the goroutine
// (runtime.Goexit) is logged, and another goroutine makes the calls after
// it: running stays set, so no other is started meanwhile.
func (r *limitReports) run() {
	var call limitReport
	returned := false
	defer func() {
		if !returned {
			r.logger.Error("ResourceMetrics.OnLimit ended its goroutine (runtime.Goexit); the next reports are made by another one",
				"kind", string(limitKinds[call.id]))
			go r.run()
		}
	}()
	for {
		var ok bool
		if call, ok = r.next(); !ok {
			returned = true
			return
		}
		r.call(call)
	}
}

// call calls the hook. A panic is logged and changes nothing.
func (r *limitReports) call(c limitReport) {
	defer func() {
		if p := recover(); p != nil {
			logPanic(r.logger, "calling OnLimit", p, "kind", string(limitKinds[c.id]))
		}
	}()
	r.hook.OnLimit(limitKinds[c.id], c.transport)
}

// counts returns a copy of the counters, every kind included.
func (l *limitCounters) counts() map[LimitKind]uint64 {
	m := make(map[LimitKind]uint64, numLimits)
	for id, kind := range limitKinds {
		var v uint64
		if l != nil {
			v = l.n[id].Load()
		}
		m[kind] = v
	}
	return m
}

// limitHit counts n times that the limit id was reached. s may be nil. It may
// be called with any lock of the server held.
func (s *Server) limitHit(id limitID, transport string, n int) {
	if s != nil {
		s.limits.hit(id, transport, n)
	}
}

// LimitReportsDropped is the number of [ResourceMetrics.OnLimit] calls that
// were not made because 1024 reports already waited for an OnLimit that did
// not return. ResourceUsage().Rejected counts those limits all the same.
func (s *Server) LimitReportsDropped() uint64 { return s.limits.dropped() }

// transportKey is the context key of the transport of a connection.
type transportKey struct{}

// withTransport returns ctx for a connection of transport.
func withTransport(ctx context.Context, transport string) context.Context {
	return context.WithValue(ctx, transportKey{}, transport)
}

// transportOf returns the transport of the connection ctx is of, opc.tcp
// unless withTransport said otherwise.
func transportOf(ctx context.Context) string {
	if t, ok := ctx.Value(transportKey{}).(string); ok {
		return t
	}
	return transportTCP
}

// ResourceUsage is what the server holds of the resources its limits bound,
// at one moment, and how often each limit was reached since the server was
// created. The counts are taken one after the other while the server runs,
// so they need not add up exactly.
type ResourceUsage struct {
	// SecureChannels are those of opc.tcp, opc.wss and reverse connections,
	// which WithMaxConnections bounds together.
	SecureChannels int
	// HTTPSConnections and UAJSONConnections are the connections of
	// opc.https and of opcua+uajson, each bounded by WithMaxConnections.
	HTTPSConnections  int
	UAJSONConnections int

	// Sessions are those the server keeps (WithMaxSessions), the
	// UnactivatedSessions of them created and not activated yet.
	Sessions            int
	UnactivatedSessions int
	// QueuedPublishRequests are the Publish requests that wait in the
	// queues of the sessions for a notification.
	QueuedPublishRequests int

	// RequestsInFlight are the requests of all transports received and not
	// answered yet (WithMaxRequestsInFlight), RequestBytesInFlight about the
	// memory they hold (WithMaxRequestBytesInFlight).
	RequestsInFlight     int
	RequestBytesInFlight int64
	// AuditsInFlight is the audit records the requests in flight reserved
	// and those generated that wait for the event queues
	// (WithMaxAuditsInFlight).
	AuditsInFlight int64
	// Auditing is the auditing state ([Server.AuditingStatus]).
	Auditing AuditingState

	// LogRecordsDropped is the log records the lane of the logger
	// (SetLogger) had no room for; LogHandlerFailures the calls of its
	// handler that panicked, ended their goroutine or returned an error.
	// The server never waits for the handler: it runs on a goroutine of its
	// own, and its failures are counted, never logged.
	LogRecordsDropped  uint64
	LogHandlerFailures uint64

	// Subscriptions are all subscriptions (WithMaxSubscriptions), the
	// OrphanedSubscriptions of them those whose session has ended: they
	// live until their lifetime expires or a client transfers them.
	Subscriptions         int
	OrphanedSubscriptions int
	// MonitoredItems are those of all subscriptions (WithMaxMonitoredItems).
	MonitoredItems int
	// QueuedBytes is about how many bytes the subscriptions hold together,
	// those whose session ended included: queues, items and the messages
	// kept for Republish. QueuedBytesLimit is WithMaxQueuedBytes.
	QueuedBytes      int64
	QueuedBytesLimit int64

	// The continuation points the sessions hold together.
	BrowseContinuationPoints  int
	QueryContinuationPoints   int
	HistoryContinuationPoints int
	// ContinuationPointBytes is about how many bytes the Browse and Query
	// continuation points hold together (WithMaxContinuationPointBytes).
	ContinuationPointBytes int64

	// Rejected counts, by kind, how often a limit was reached since the
	// server was created. It has every LimitKind, and is a copy.
	Rejected map[LimitKind]uint64
}

// ResourceUsage returns what the server holds of the resources its limits
// bound, and how often each limit was reached. It is safe for concurrent
// use, also from [ResourceMetrics.OnLimit].
func (s *Server) ResourceUsage() ResourceUsage {
	u := ResourceUsage{Rejected: s.limits.counts()}
	if s.cb != nil {
		u.SecureChannels = s.cb.channelCount()
	}
	s.mu.Lock()
	hs, wj := s.hs, s.wj
	s.mu.Unlock()
	if hs != nil {
		u.HTTPSConnections = hs.conns.count()
	}
	if wj != nil {
		u.UAJSONConnections = wj.count()
	}
	u.RequestsInFlight, u.RequestBytesInFlight, u.AuditsInFlight = s.inflight.usage()
	u.Auditing = s.AuditingStatus().State
	ls := s.cfg.logger.Stats()
	u.LogRecordsDropped, u.LogHandlerFailures = ls.Dropped, ls.Panics+ls.Exits+ls.Failures

	sessions := s.sb.all()
	live := make(map[*session]bool, len(sessions))
	u.Sessions = len(sessions)
	for _, sess := range sessions {
		live[sess] = true
		if !sess.activated.Load() {
			u.UnactivatedSessions++
		}
		u.QueuedPublishRequests += len(sess.PublishRequests)
	}

	if ss := s.SubscriptionService; ss != nil {
		u.Subscriptions, u.OrphanedSubscriptions = ss.owners.count(live)
	}
	if s.diag != nil {
		u.MonitoredItems = s.diag.itemCount()
	}
	u.QueuedBytes, u.QueuedBytesLimit = s.queuedBytes()

	if s.view != nil {
		u.BrowseContinuationPoints = s.view.store().len()
	}
	if s.query != nil {
		u.QueryContinuationPoints = s.query.store().len()
	}
	if r := s.historyCPsNow.Load(); r != nil {
		u.HistoryContinuationPoints = r.cps.len()
	}
	u.ContinuationPointBytes = s.cpMemory.usedBytes()
	return u
}

// subOwners are the subscriptions of a SubscriptionService and their
// sessions, for ResourceUsage. mu is a leaf lock.
type subOwners struct {
	mu   sync.Mutex
	subs map[*Subscription]*session
}

// set records that sess owns sub.
func (o *subOwners) set(sub *Subscription, sess *session) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.subs == nil {
		o.subs = make(map[*Subscription]*session)
	}
	o.subs[sub] = sess
}

// move records that sub, if it is known, belongs to sess now.
func (o *subOwners) move(sub *Subscription, sess *session) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if _, ok := o.subs[sub]; ok {
		o.subs[sub] = sess
	}
}

// remove forgets sub.
func (o *subOwners) remove(sub *Subscription) {
	o.mu.Lock()
	defer o.mu.Unlock()
	delete(o.subs, sub)
}

// count returns the number of subscriptions, and of those whose session is
// not in live.
func (o *subOwners) count(live map[*session]bool) (all, orphaned int) {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, sess := range o.subs {
		if !live[sess] {
			orphaned++
		}
	}
	return len(o.subs), orphaned
}
