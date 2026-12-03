// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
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
	// LimitSessionReclaimed: an activated session whose secure channel was
	// gone was closed to make room for a new one (WithMaxSessions).
	LimitSessionReclaimed LimitKind = "session_reclaimed"
	// LimitPendingSessionEvicted: a session that was not activated was
	// closed to make room for a new one (WithMaxSessions).
	LimitPendingSessionEvicted LimitKind = "pending_session_evicted"
	// LimitSubscriptionRejected: CreateSubscription failed, or a
	// TransferSubscriptions result was, Bad_TooManySubscriptions.
	LimitSubscriptionRejected LimitKind = "subscription_rejected"
	// LimitMonitoredItemRejected: an item of CreateMonitoredItems got
	// Bad_TooManyMonitoredItems.
	LimitMonitoredItemRejected LimitKind = "monitored_item_rejected"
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
	// would exceed a resource budget of the server: CreateSubscription, or
	// an item of CreateMonitoredItems, was Bad_OutOfMemory because the
	// memory of the subscriptions (WithMaxQueuedBytes) was used up.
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
}

// ResourceMetrics is told every time a limit of the server is reached. The
// value given to [WithMetrics] receives the calls if it implements this
// interface as well as [ServerMetrics]; a ServerMetrics without OnLimit is
// used as before.
//
// OnLimit is called synchronously on the goroutine that reached the limit,
// once per refused or dropped thing, and must not block: increment a
// counter. transport is "opc.tcp", "opc.wss", "opc.https" or
// "opcua+uajson" for LimitConnectionRefused, LimitConnectionEvicted,
// LimitRequestRefused and LimitRequestBackpressure, and LimitHandshakeDelayed
// and LimitHandshakeRefused of OpenSecureChannel and TLS handshakes, and empty
// for the other kinds and for those of CreateSession and ActivateSession. For
// the queue kinds it is called with locks of the subscription held: it may
// call [Server.ResourceUsage], which takes none of them, but no other method
// of the Server. A panicking OnLimit is recovered and logged. OnLimit must
// return: one that ends its goroutine (runtime.Goexit) is logged, and for the
// queue kinds the locks of the subscription it was called with stay held.
type ResourceMetrics interface {
	OnLimit(kind LimitKind, transport string)
}

// limitCounters counts the limits a server reached and tells hook.
type limitCounters struct {
	n      [numLimits]atomic.Uint64
	hook   ResourceMetrics
	logger *slog.Logger
	// report tells the SecurityObserver; nil without one. It does not block.
	report func(kind LimitKind, transport string)
}

// newLimitCounters returns the counters of a server whose WithMetrics value
// is m.
func newLimitCounters(m ServerMetrics, l *slog.Logger) *limitCounters {
	rm, _ := m.(ResourceMetrics)
	return &limitCounters{hook: rm, logger: l}
}

// hit counts n times that the limit id was reached. l may be nil.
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
	if l.hook == nil {
		return
	}
	for range n {
		l.call(id, transport)
	}
}

// call calls the hook. A panic is logged and changes nothing; one that ends
// the goroutine (runtime.Goexit) is logged, and the caller's deferred calls
// release what it held.
func (l *limitCounters) call(id limitID, transport string) {
	returned := false
	defer func() {
		if r := recover(); r != nil {
			logPanic(l.logger, "calling OnLimit", r, "kind", string(limitKinds[id]))
		} else if !returned && l.logger != nil {
			l.logger.Error("ResourceMetrics.OnLimit ended its goroutine (runtime.Goexit)", "kind", string(limitKinds[id]))
		}
	}()
	l.hook.OnLimit(limitKinds[id], transport)
	returned = true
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

// limitHit counts n times that the limit id was reached. s may be nil.
func (s *Server) limitHit(id limitID, transport string, n int) {
	if s != nil {
		s.limits.hit(id, transport, n)
	}
}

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
	u.RequestsInFlight, u.RequestBytesInFlight = s.inflight.usage()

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
// sessions, for ResourceUsage. mu is a leaf lock: ResourceUsage takes it
// from OnLimit, which can be called with the locks of a subscription held.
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
