// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"slices"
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
// wait counts as [LimitRequestBackpressure]. A request waits before it is
// decoded; on opc.https and opcua+uajson it waits after it has been read and
// decoded, within the bounds of its session or network address (see
// WithMaxPendingResponses).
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
// request with the length of its document and 256 bytes for each of its values.
//
// It is enforced by back pressure, with the fair share of
// WithMaxRequestsInFlight. A request is admitted before it is decoded, with the
// memory that takes at most: 256 bytes for each byte of the message, but no
// more than the 16 for each byte and 16 MiB above; it counts with what it
// takes from then on. The bytes of the requests of opc.https and opcua+uajson
// count for the network address they come from. A request that cannot be
// admitted there before the time for reading it is over (10 s on opc.https) is
// answered with the HTTP status 503 and a Retry-After header.
//
// The first request of a connection or address does not wait if it takes no
// more than 1 MiB (4096 bytes of a message); a larger one waits like the
// others, unless no other larger one is in flight. The requests in flight hold
// at most twice the limit, plus 1 MiB for each connection, or one larger
// request.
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
// is not refused. A request of a connection that has none in flight that
// reserves records is always admitted, so the records may exceed the limit by
// one request per connection. A request counts its reservation and the records it generated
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
	// with a request in flight or waiting, loaded those of them that count
	// bytes, waiters the requests that wait, and large the requests in flight
	// of more than smallRequestBytes.
	requests int
	bytes    int64
	audits   int64 // reserved by the requests in flight
	active   int
	loaded   int
	waiters  int
	large    int
	// wake is closed, and replaced, when a request ends while others wait.
	wake chan struct{}

	// addresses are what the network addresses of the virtual channels hold
	// of the bytes (reserve).
	addresses map[string]*inflightHolder
}

// smallRequestBytes is what the first request of a holder may take without
// waiting for others.
const smallRequestBytes = 1 << 20

// inflightHolder is what a holder has in flight; guarded by inflightLimiter.mu.
type inflightHolder struct {
	requests int
	loads    int // the requests whose bytes count
	bytes    int64
	audits   int64
	// waiting are the requests that wait for a place, waitingLoads those that
	// wait for bytes.
	waiting, waitingLoads int
	users                 int // the loads of an address (reserve)
}

func (h *inflightHolder) idle() bool     { return h.requests == 0 && h.waiting == 0 }
func (h *inflightHolder) unloaded() bool { return h.loads == 0 && h.waitingLoads == 0 }

// inflightClaim is what a request takes of a limiter: a place among the
// requests, if requests is 1, a place among those that count bytes, if loads
// is 1, and bytes and audit records.
type inflightClaim struct {
	requests, loads int
	bytes, audits   int64
	large           int // 1 for a request of more than smallRequestBytes
}

func requestClaim(size, audits int64) inflightClaim {
	c := inflightClaim{requests: 1, loads: 1, bytes: size, audits: audits}
	if size > smallRequestBytes {
		c.large = 1
	}
	return c
}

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

// admissibleLocked reports whether h may have c in flight as well. The caller
// holds l.mu and counts h as active, and as loaded if c counts bytes.
func (l *inflightLimiter) admissibleLocked(h *inflightHolder, c inflightClaim) bool {
	return l.placeLocked(h, c) && l.roomLocked(h, c) && l.auditsLocked(h, c.audits)
}

// placeLocked: among the requests. The first of a holder always has one.
func (l *inflightLimiter) placeLocked(h *inflightHolder, c inflightClaim) bool {
	if c.requests == 0 || h.requests == 0 {
		return true
	}
	over := l.requests + 1 - l.maxRequests
	return over <= 0 || h.requests < max(1, l.maxRequests/l.active) && over <= l.maxRequests
}

// roomLocked: for the bytes. The first request of a holder always has it if it
// is small, and one that is large if there is no other large one: those that
// wait are never more than the memory the others give back.
func (l *inflightLimiter) roomLocked(h *inflightHolder, c inflightClaim) bool {
	if c.loads == 0 || h.loads == 0 && (c.large == 0 || l.large == 0) {
		return true
	}
	over := l.bytes + c.bytes - l.maxBytes
	return over <= 0 || h.bytes < l.maxBytes/int64(l.loaded) && over <= l.maxBytes
}

// auditsLocked: for the audit records. A holder that has none reserved always
// has it.
func (l *inflightLimiter) auditsLocked(h *inflightHolder, audits int64) bool {
	if audits == 0 || h.audits == 0 {
		return true
	}
	over := l.audits + l.pending.Load() + audits - l.maxAudits
	return over <= 0 || h.audits < l.maxAudits/int64(l.active) && over <= l.maxAudits
}

// countLocked adds c, or takes it with a sign of -1, to what h has in flight;
// waiting says that it waits instead.
func (l *inflightLimiter) countLocked(h *inflightHolder, c inflightClaim, sign int, waiting bool) {
	idle, unloaded := h.idle(), h.unloaded()
	if waiting {
		h.waiting += sign * c.requests
		h.waitingLoads += sign * c.loads
		l.waiters += sign
	} else {
		n := int64(sign)
		h.requests += sign * c.requests
		h.loads += sign * c.loads
		h.bytes += n * c.bytes
		h.audits += n * c.audits
		l.requests += sign * c.requests
		l.bytes += n * c.bytes
		l.audits += n * c.audits
		l.large += sign * c.large
	}
	l.active += btoi(idle) - btoi(h.idle())
	l.loaded += btoi(unloaded) - btoi(h.unloaded())
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// take takes c for h, waiting while there is no room for it. transport names
// the connection for LimitRequestBackpressure. It reports false if ctx or done
// ended first.
func (l *inflightLimiter) take(ctx context.Context, done <-chan struct{}, h *inflightHolder, c inflightClaim, transport string) bool {
	l.mu.Lock()
	// It counts as waiting until it is admitted, for the fair shares.
	l.countLocked(h, c, 1, true)
	waited := false
	for !l.admissibleLocked(h, c) {
		if !waited {
			waited = true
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
			l.abandon(h, c)
			return false
		case <-done:
			l.abandon(h, c)
			return false
		}
		l.mu.Lock()
	}
	l.countLocked(h, c, 1, false)
	l.countLocked(h, c, -1, true)
	l.mu.Unlock()
	return true
}

// admit takes a place for a request of h of size bytes that reserves audits
// audit records; see take. A nil limiter admits everything.
func (l *inflightLimiter) admit(ctx context.Context, done <-chan struct{}, h *inflightHolder, size, audits int64, transport string) bool {
	return l == nil || l.take(ctx, done, h, requestClaim(size, audits), transport)
}

// abandon ends the wait of a request of h that is not admitted.
func (l *inflightLimiter) abandon(h *inflightHolder, c inflightClaim) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.countLocked(h, c, -1, true)
	// The fair share of the others has grown.
	l.wakeLocked()
}

// release ends a request of h of size bytes and audits audit records that
// admit admitted. The audit records the request generated count as pending
// until they are handed to the event queues.
func (l *inflightLimiter) release(h *inflightHolder, size, audits int64) {
	if l != nil {
		l.end(h, requestClaim(size, audits))
	}
}

// end gives back c, which take took.
func (l *inflightLimiter) end(h *inflightHolder, c inflightClaim) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.countLocked(h, c, -1, false)
	l.wakeLocked()
}

// change replaces the bytes of a request that h has in flight, without a wait.
func (l *inflightLimiter) change(h *inflightHolder, from, to inflightClaim) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.countLocked(h, inflightClaim{bytes: to.bytes - from.bytes, large: to.large - from.large}, 1, false)
	if to.bytes < from.bytes {
		l.wakeLocked()
	}
}

// addressLoad is the memory of a request of a virtual channel, from before it
// is decoded until it is answered. It counts for the network address of its
// client: the session is not known before.
type addressLoad struct {
	lim     *inflightLimiter
	address string
	holder  *inflightHolder
	claim   inflightClaim
}

// reserve takes size bytes for a request from address before it is decoded, or
// returns nil if ctx or done ended first. Without an address the request counts for
// itself.
func (l *inflightLimiter) reserve(ctx context.Context, done <-chan struct{}, address string, size int64, transport string) *addressLoad {
	a := &addressLoad{lim: l, address: address, claim: requestClaim(size, 0)}
	a.claim.requests = 0 // it takes its place once its session is known
	if l == nil {
		return a
	}
	l.mu.Lock()
	h := l.addresses[address]
	if h == nil {
		h = &inflightHolder{}
	}
	if h.users == 0 && address != "" {
		if l.addresses == nil {
			l.addresses = make(map[string]*inflightHolder)
		}
		l.addresses[address] = h
	}
	h.users++
	l.mu.Unlock()
	a.holder = h
	if !l.take(ctx, done, h, a.claim, transport) {
		l.leave(a)
		return nil
	}
	return a
}

// resize corrects the bytes once the request is decoded. A nil load has none.
func (a *addressLoad) resize(size int64) {
	if a == nil || a.lim == nil {
		return
	}
	to := requestClaim(size, 0)
	to.requests = 0
	a.lim.change(a.holder, a.claim, to)
	a.claim = to
}

// release gives the bytes back.
func (a *addressLoad) release() {
	if a == nil || a.lim == nil {
		return
	}
	a.lim.end(a.holder, a.claim)
	a.lim.leave(a)
}

// leave drops the holder of an address without a request.
func (l *inflightLimiter) leave(a *addressLoad) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if a.holder.users--; a.holder.users == 0 && a.address != "" {
		delete(l.addresses, a.address)
	}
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
// request id: a client may give several requests the same id.
type inflightRequests struct {
	lim    *inflightLimiter
	holder inflightHolder

	mu  sync.Mutex
	ids map[uint32][]inflightClaim
}

// limiter returns the limiter of r, nil for a nil r.
func (r *inflightRequests) limiter() *inflightLimiter {
	if r == nil {
		return nil
	}
	return r.lim
}

// admit admits a request that takes at most size bytes and is not decoded yet;
// see inflightLimiter.admit. It is in flight with the claim that admit returns,
// which decoded or drop ends; no request id refers to it before decoded.
func (r *inflightRequests) admit(ctx context.Context, done <-chan struct{}, size int64, transport string) (inflightClaim, bool) {
	c := requestClaim(size, 0)
	if r == nil {
		return c, true
	}
	return c, r.lim.take(ctx, done, &r.holder, c, transport)
}

// drop ends a request that admit admitted and that is not decoded.
func (r *inflightRequests) drop(c inflightClaim) {
	if r != nil {
		r.lim.end(&r.holder, c)
	}
}

// decoded makes a request that admit admitted with c, and that has size bytes,
// the request reqID, which release ends. It takes audits audit records for it,
// waiting for those as admit does. If ctx or done ended first it ends the
// request and reports false.
func (r *inflightRequests) decoded(ctx context.Context, done <-chan struct{}, reqID uint32, c inflightClaim, size, audits int64, transport string) bool {
	if r == nil {
		return true
	}
	if is := requestClaim(size, 0); is != c {
		r.lim.change(&r.holder, c, is)
		c = is
	}
	if audits > 0 {
		if !r.lim.take(ctx, done, &r.holder, inflightClaim{audits: audits}, transport) {
			r.drop(c)
			return false
		}
		c.audits = audits
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ids == nil {
		r.ids = make(map[uint32][]inflightClaim)
	}
	r.ids[reqID] = append(r.ids[reqID], c)
	return true
}

// release ends request reqID, if there is one. Of requests with the same id it
// is not known which one ended: the least bytes and the least audit records of
// them are given back, so that what is in flight is never counted too low.
func (r *inflightRequests) release(reqID uint32) {
	if r == nil {
		return
	}
	r.mu.Lock()
	cs := r.ids[reqID]
	if len(cs) == 0 {
		r.mu.Unlock()
		return
	}
	least, audits := 0, 0
	for i, c := range cs {
		if c.bytes < cs[least].bytes {
			least = i
		}
		if c.audits < cs[audits].audits {
			audits = i
		}
	}
	cs[least].audits, cs[audits].audits = cs[audits].audits, cs[least].audits
	c := cs[least]
	if len(cs) == 1 {
		delete(r.ids, reqID)
	} else {
		r.ids[reqID] = slices.Delete(cs, least, least+1)
	}
	r.mu.Unlock()
	r.lim.end(&r.holder, c)
}
