// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"sync"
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
	// backpressure counts a request that waits (LimitRequestBackpressure).
	backpressure func(transport string)

	mu sync.Mutex
	// requests and bytes are those in flight; active is the number of holders
	// with a request in flight or waiting, waiters the requests that wait.
	requests int
	bytes    int64
	active   int
	waiters  int
	// wake is closed, and replaced, when a request ends while others wait.
	wake chan struct{}
}

// inflightHolder is what a holder has in flight; guarded by inflightLimiter.mu.
type inflightHolder struct {
	requests int
	bytes    int64
	waiting  int
}

func (h *inflightHolder) idle() bool { return h.requests == 0 && h.waiting == 0 }

func newInflightLimiter(cfg *serverConfig, backpressure func(transport string)) *inflightLimiter {
	return &inflightLimiter{
		maxRequests:  cfg.requestsInFlightLimit(),
		maxBytes:     cfg.requestBytesInFlightLimit(),
		backpressure: backpressure,
		wake:         make(chan struct{}),
	}
}

// admissibleLocked reports whether h may have one more request of size bytes in
// flight. The caller holds l.mu and counts h as active.
func (l *inflightLimiter) admissibleLocked(h *inflightHolder, size int64) bool {
	if h.requests == 0 {
		return true
	}
	fairRequests := max(1, l.maxRequests/l.active)
	fairBytes := l.maxBytes / int64(l.active)
	overRequests := l.requests + 1 - l.maxRequests
	overBytes := l.bytes + size - l.maxBytes
	return (overRequests <= 0 || h.requests < fairRequests && overRequests <= l.maxRequests) &&
		(overBytes <= 0 || h.bytes < fairBytes && overBytes <= l.maxBytes)
}

// admit takes a place for a request of h of size bytes, waiting while there is
// none. transport names the connection for LimitRequestBackpressure. It
// reports false if ctx or done ended first. A nil limiter admits everything.
func (l *inflightLimiter) admit(ctx context.Context, done <-chan struct{}, h *inflightHolder, size int64, transport string) bool {
	if l == nil {
		return true
	}
	l.mu.Lock()
	if h.idle() {
		l.active++
	}
	waited := false
	for !l.admissibleLocked(h, size) {
		if !waited {
			waited = true
			h.waiting++
			l.waiters++
			// OnLimit may call ResourceUsage, which takes l.mu.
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
	l.requests++
	l.bytes += size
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

// release ends a request of h of size bytes that admit admitted.
func (l *inflightLimiter) release(h *inflightHolder, size int64) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	h.requests--
	h.bytes -= size
	l.requests--
	l.bytes -= size
	if h.idle() {
		l.active--
	}
	l.wakeLocked()
}

// wakeLocked wakes the requests that wait. The caller holds l.mu.
func (l *inflightLimiter) wakeLocked() {
	if l.waiters > 0 {
		close(l.wake)
		l.wake = make(chan struct{})
	}
}

// usage returns the requests in flight and their bytes.
func (l *inflightLimiter) usage() (int, int64) {
	if l == nil {
		return 0, 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.requests, l.bytes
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
}

// admit admits request reqID of size bytes; see inflightLimiter.admit.
func (r *inflightRequests) admit(ctx context.Context, done <-chan struct{}, reqID uint32, size int64, transport string) bool {
	if r == nil {
		return true
	}
	if !r.lim.admit(ctx, done, &r.holder, size, transport) {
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
	size := e.bytes / int64(e.requests)
	e.requests--
	if e.requests == 0 {
		size = e.bytes
		delete(r.ids, reqID)
	} else {
		e.bytes -= size
		r.ids[reqID] = e
	}
	r.mu.Unlock()
	r.lim.release(&r.holder, size)
}
