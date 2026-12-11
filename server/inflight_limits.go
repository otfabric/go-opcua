// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"sync"
	"sync/atomic"

	"github.com/otfabric/go-opcua/ua"
)

// defaultMaxRequestBytesInFlight is the default of WithMaxRequestBytesInFlight:
// 1 GiB of decoded requests.
const defaultMaxRequestBytesInFlight int64 = 1 << 30

// WithMaxRequestsInFlight sets how many requests the server has in flight at a
// time, over all connections and transports together (opc.tcp, opc.wss,
// opc.https and opcua+uajson): received, and not answered yet by the services
// or the application. Each takes a goroutine and its decoded request until it
// is answered; Publish requests that wait for a notification do not count.
//
// It is enforced by back pressure, never by refusing or dropping a request: a
// request beyond the limit waits until another one is answered, and its
// connection is not read from meanwhile, as at WithMaxPendingResponses. Each
// wait counts as [LimitRequestBackpressure]. On opc.https and opcua+uajson a
// request waits after it has been read, within the bounds of its session or
// network address (see WithMaxPendingResponses).
//
// One connection cannot take the limit from the others: a connection, or on
// opc.https and opcua+uajson a session or the network address of requests
// without one, that has fewer requests in flight than its fair share (the
// limit divided by those that have requests in flight or waiting, at least
// one) is admitted beyond the limit, up to twice the limit, and the first
// request of each is always admitted. The requests in flight may thus exceed
// the limit, by at most the limit again plus one request per connection.
//
// The default is WithMaxConnections × WithMaxPendingResponses (256000 with
// their defaults): the most the connections of opc.tcp and opc.wss could have
// in flight without this limit. Zero or a negative value selects the default.
func WithMaxRequestsInFlight(n int) Option {
	return func(s *serverConfig) error {
		s.maxRequestsInFlight = n
		return nil
	}
}

// WithMaxRequestBytesInFlight sets about how many bytes of memory the requests
// in flight (WithMaxRequestsInFlight) may hold together, over all connections
// and transports. A request is counted with its length and what the decoder
// counted for its arrays and structured values (a UA Binary message of n bytes
// takes at most 16 n bytes and 16 MiB more, see docs/encodings.md); a JSON
// request with the length of its document.
//
// It is enforced by back pressure, with the fair share and the bound of
// WithMaxRequestsInFlight: the requests in flight hold at most twice the
// limit, plus one request per connection. A request has been decoded when it
// is admitted, so a connection also holds the one request that waits.
//
// The default is 1 GiB. Zero or a negative value selects the default.
func WithMaxRequestBytesInFlight(n int64) Option {
	return func(s *serverConfig) error {
		s.maxRequestBytesInFlight = n
		return nil
	}
}

// defaultMaxAuditsInFlight is the default of WithMaxAuditsInFlight.
const defaultMaxAuditsInFlight int64 = 1 << 16

// WithMaxAuditsInFlight sets how many audit records (Part 4 §6.5) the
// requests in flight may reserve, together with the audit records the server
// generated and has not handed to the event queues yet. While auditing is on
// ([WithAuditing]), a request of a service the server audits reserves, before
// its handler starts, the records it can generate: one for each operation
// (two for each method of a Call), one for the request, and the certificate
// audits of the session services. The audits the server generates are not
// dropped for the bound of the undelivered events; those that Close cannot
// deliver in time are counted ([Server.AuditingStatus]).
//
// It is enforced by back pressure, with the fair share and the bound of
// WithMaxRequestsInFlight ([LimitRequestBackpressure]): a request waits, it
// is not refused. As there, the first request of a connection is always
// admitted, so the records may exceed the limit by one request per
// connection. A request counts its reservation and the records it generated
// until it is answered, so the count is an upper bound. The audits that no
// request makes (the end of a channel or a session, actions of the server on
// a Condition, the requests that fail before admission) never wait: they are
// bounded by the limits of channels, sessions and conditions and by
// WithUnauthenticatedAuditRate, and they count against the limit.
//
// The default is 65536. Zero or a negative value selects the default.
func WithMaxAuditsInFlight(n int64) Option {
	return func(s *serverConfig) error {
		s.maxAuditsInFlight = n
		return nil
	}
}

// auditsInFlightLimit is the limit of WithMaxAuditsInFlight.
func (s *serverConfig) auditsInFlightLimit() int64 {
	if s.maxAuditsInFlight > 0 {
		return s.maxAuditsInFlight
	}
	return defaultMaxAuditsInFlight
}

// requestsInFlightLimit is the limit of WithMaxRequestsInFlight.
func (s *serverConfig) requestsInFlightLimit() int {
	if s.maxRequestsInFlight > 0 {
		return s.maxRequestsInFlight
	}
	return s.connectionLimit() * limitOrDefault(s.maxPendingResponses, defaultMaxPendingResponses)
}

// requestBytesInFlightLimit is the limit of WithMaxRequestBytesInFlight.
func (s *serverConfig) requestBytesInFlightLimit() int64 {
	if s.maxRequestBytesInFlight > 0 {
		return s.maxRequestBytesInFlight
	}
	return defaultMaxRequestBytesInFlight
}

// inflightLimiter bounds the requests the server has in flight, by count and
// by bytes, with a fair share for each holder: an opc.tcp or opc.wss channel,
// or a session or address of a virtual channel.
type inflightLimiter struct {
	maxRequests int
	maxBytes    int64
	maxAudits   int64
	// pending counts the audit records generated and not yet handed to the
	// event queues (model_journal.go); they count against maxAudits.
	pending *atomic.Int64
	// auditing is whether the server audits: without, nothing is reserved.
	auditing *atomic.Bool
	// backpressure counts a request that waits (LimitRequestBackpressure).
	backpressure func(transport string)

	mu sync.Mutex
	// requests and bytes are those in flight; active is the number of holders
	// with a request in flight or waiting, waiters the requests that wait.
	requests int
	bytes    int64
	audits   int64 // reserved by the requests in flight
	active   int
	waiters  int
	// wake is closed, and replaced, when a request ends while others wait.
	wake chan struct{}
}

// inflightHolder is what a holder has in flight; guarded by inflightLimiter.mu.
type inflightHolder struct {
	requests int
	bytes    int64
	audits   int64
	waiting  int
}

func (h *inflightHolder) idle() bool { return h.requests == 0 && h.waiting == 0 }

func newInflightLimiter(cfg *serverConfig, pending *atomic.Int64, auditing *atomic.Bool, backpressure func(transport string)) *inflightLimiter {
	return &inflightLimiter{
		maxRequests:  cfg.requestsInFlightLimit(),
		maxBytes:     cfg.requestBytesInFlightLimit(),
		maxAudits:    cfg.auditsInFlightLimit(),
		pending:      pending,
		auditing:     auditing,
		backpressure: backpressure,
		wake:         make(chan struct{}),
	}
}

// admissibleLocked reports whether h may have one more request of size bytes
// and audits audit records in flight. The caller holds l.mu and counts h as
// active.
func (l *inflightLimiter) admissibleLocked(h *inflightHolder, size, audits int64) bool {
	if h.requests == 0 {
		return true
	}
	fairRequests := max(1, l.maxRequests/l.active)
	fairBytes := l.maxBytes / int64(l.active)
	fairAudits := l.maxAudits / int64(l.active)
	overRequests := l.requests + 1 - l.maxRequests
	overBytes := l.bytes + size - l.maxBytes
	overAudits := l.audits + l.pending.Load() + audits - l.maxAudits
	return (overRequests <= 0 || h.requests < fairRequests && overRequests <= l.maxRequests) &&
		(overBytes <= 0 || h.bytes < fairBytes && overBytes <= l.maxBytes) &&
		(audits == 0 || overAudits <= 0 || h.audits < fairAudits && overAudits <= l.maxAudits)
}

// admit takes a place for a request of h of size bytes that reserves audits
// audit records, waiting while there is none. transport names the connection for LimitRequestBackpressure. It
// reports false if ctx or done ended first. A nil limiter admits everything.
func (l *inflightLimiter) admit(ctx context.Context, done <-chan struct{}, h *inflightHolder, size, audits int64, transport string) bool {
	if l == nil {
		return true
	}
	l.mu.Lock()
	if h.idle() {
		l.active++
	}
	waited := false
	for !l.admissibleLocked(h, size, audits) {
		if !waited {
			waited = true
			h.waiting++
			l.waiters++
			// Not with l.mu held, which ResourceUsage takes.
			l.mu.Unlock()
			l.backpressure(transport)
			l.mu.Lock()
			continue
		}
		wake := l.wake
		l.mu.Unlock()
		select {
		case <-wake:
		case <-ctx.Done():
			l.abandon(h)
			return false
		case <-done:
			l.abandon(h)
			return false
		}
		l.mu.Lock()
	}
	if waited {
		h.waiting--
		l.waiters--
	}
	h.requests++
	h.bytes += size
	h.audits += audits
	l.requests++
	l.bytes += size
	l.audits += audits
	l.mu.Unlock()
	return true
}

// abandon ends the wait of a request of h that is not admitted.
func (l *inflightLimiter) abandon(h *inflightHolder) {
	l.mu.Lock()
	defer l.mu.Unlock()
	h.waiting--
	l.waiters--
	if h.idle() {
		l.active--
	}
	// The fair share of the others has grown.
	l.wakeLocked()
}

// release ends a request of h of size bytes and audits audit records that
// admit admitted. The audit records the request generated count as pending
// until they are handed to the event queues.
func (l *inflightLimiter) release(h *inflightHolder, size, audits int64) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	h.requests--
	h.bytes -= size
	h.audits -= audits
	l.requests--
	l.bytes -= size
	l.audits -= audits
	if h.idle() {
		l.active--
	}
	l.wakeLocked()
}

// reservation returns the audit records req reserves: none while the server
// does not audit.
func (l *inflightLimiter) reservation(req ua.Request) int64 {
	if l == nil || l.auditing == nil || !l.auditing.Load() {
		return 0
	}
	return auditReservation(req)
}

// reservation is inflightLimiter.reservation.
func (r *inflightRequests) reservation(req ua.Request) int64 {
	if r == nil {
		return 0
	}
	return r.lim.reservation(req)
}

// wakeAudits wakes the requests that wait: audit records left the journal.
func (l *inflightLimiter) wakeAudits() {
	if l == nil {
		return
	}
	l.mu.Lock()
	l.wakeLocked()
	l.mu.Unlock()
}

// wakeLocked wakes the requests that wait. The caller holds l.mu.
func (l *inflightLimiter) wakeLocked() {
	if l.waiters > 0 {
		close(l.wake)
		l.wake = make(chan struct{})
	}
}

// usage returns the requests in flight, their bytes, and the audit records
// they reserved and that are pending.
func (l *inflightLimiter) usage() (int, int64, int64) {
	if l == nil {
		return 0, 0, 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.requests, l.bytes, l.audits + l.pending.Load()
}

// inflightRequests are the requests of one channel that a limiter admitted, by
// request id: a client may give two requests the same id.
type inflightRequests struct {
	lim    *inflightLimiter
	holder inflightHolder

	mu  sync.Mutex
	ids map[uint32]inflightEntry
}

type inflightEntry struct {
	requests int
	bytes    int64
	audits   int64
}

// admit admits request reqID of size bytes and audits audit records; see
// inflightLimiter.admit.
func (r *inflightRequests) admit(ctx context.Context, done <-chan struct{}, reqID uint32, size, audits int64, transport string) bool {
	if r == nil {
		return true
	}
	if !r.lim.admit(ctx, done, &r.holder, size, audits, transport) {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ids == nil {
		r.ids = make(map[uint32]inflightEntry)
	}
	e := r.ids[reqID]
	e.requests++
	e.bytes += size
	e.audits += audits
	r.ids[reqID] = e
	return true
}

// release ends request reqID, if it was admitted. Of requests with the same id
// each ends with an equal part of their bytes.
func (r *inflightRequests) release(reqID uint32) {
	if r == nil {
		return
	}
	r.mu.Lock()
	e, ok := r.ids[reqID]
	if !ok {
		r.mu.Unlock()
		return
	}
	size, audits := e.bytes/int64(e.requests), e.audits/int64(e.requests)
	e.requests--
	if e.requests == 0 {
		size, audits = e.bytes, e.audits
		delete(r.ids, reqID)
	} else {
		e.bytes -= size
		e.audits -= audits
		r.ids[reqID] = e
	}
	r.mu.Unlock()
	r.lim.release(&r.holder, size, audits)
}
