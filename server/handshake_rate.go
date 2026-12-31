// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"math"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// The defaults of WithHandshakeRate, from the measurements in
// docs/security.md ("Asymmetric cryptography before authentication"): an
// OpenSecureChannel with an RSA-2048 policy costs the server about 8 ms of
// CPU on an Apple M1, one with ECC_nistP256 about 0.8 ms.
const (
	// defaultHandshakeRate is the sustained rate: 200 RSA-2048
	// OpenSecureChannel requests a second are about 1.7 CPUs.
	defaultHandshakeRate = 200

	// handshakeBurstPerConnection and handshakeBurstPerSession make the
	// default burst: room for every connection the server keeps to open a
	// channel and for every session to be created and activated, twice
	// over, so that all clients of a restarted server reconnect at once
	// without waiting.
	handshakeBurstPerConnection = 2
	handshakeBurstPerSession    = 4

	// handshakeReserveDivisor sets aside 1/8 of the burst for renewals and
	// for ActivateSession: new connections cannot take those tokens.
	handshakeReserveDivisor = 8

	// handshakeWait is how long a new connection waits for a token: the
	// time a connection has to open its secure channel (the open deadline
	// of uacp) and to complete the TLS handshake.
	handshakeWait = 10 * time.Second
)

// WithHandshakeRate bounds the asymmetric cryptography the server does for
// clients that have not authenticated yet: the decryption and signatures of
// OpenSecureChannel requests that issue or renew a token, the signatures of
// CreateSession and ActivateSession, and the TLS handshakes of opc.https and
// opc.wss. Each of these takes a token from a bucket that perSecond tokens a
// second fill up to burst; one OpenSecureChannel takes a token per chunk.
// Operations with security policy None take none.
//
// What finds no token waits for one; nothing that was accepted is withdrawn:
//
//   - A new connection waits up to 10 s, the time it has to open its secure
//     channel. Then OpenSecureChannel is refused with Bad_TcpServerTooBusy
//     (OPC 10000-6 §7.1.5: "A Server can control the how frequently a
//     Client reconnects by waiting to return this error"), a TLS handshake
//     fails, and CreateSession fails with Bad_ResourceUnavailable (OPC
//     10000-4 §7.38.2), waiting at most its TimeoutHint.
//   - The renewal of an open secure channel and ActivateSession go first:
//     they may use the last eighth of the burst, which new connections
//     cannot, and wait before them. A renewal is never refused: after 10 s
//     it goes ahead. ActivateSession fails with Bad_ResourceUnavailable
//     after up to 10 s (or its TimeoutHint); the session stays.
//   - While new connections wait too, they get every second token, so that
//     no number of ActivateSession requests keeps them out.
//   - Those that wait get their tokens in turn by source, among the new
//     connections and among the others: an IPv4 address or an IPv6 /64 with
//     many that wait gets no more of them than one with a single one.
//
// With WithParallelSessions(false) a CreateSession or ActivateSession that
// finds no token fails at once, so that it does not hold up the requests of
// every other session.
//
// The bucket is shared by all listeners of the server. Waits and refusals are
// counted as LimitHandshakeDelayed and LimitHandshakeRefused.
//
// The default rate is 200 a second. The default burst is two per connection
// of WithMaxConnections plus four per session of WithMaxSessions (2400 with
// their defaults), enough for every client of a restarted server to
// reconnect at once. Zero or a negative value selects the default; an
// infinite or NaN perSecond is an error.
func WithHandshakeRate(perSecond float64, burst int) Option {
	return func(s *serverConfig) error {
		if math.IsNaN(perSecond) || math.IsInf(perSecond, 0) {
			return fmt.Errorf("server: WithHandshakeRate: %v handshakes a second", perSecond)
		}
		s.handshakeRate, s.handshakeBurst = perSecond, burst
		return nil
	}
}

// handshakeLimits returns the rate and the burst of WithHandshakeRate.
func (s *serverConfig) handshakeLimits() (rate, burst float64) {
	rate = s.handshakeRate
	if rate <= 0 {
		rate = defaultHandshakeRate
	}
	b := s.handshakeBurst
	if b <= 0 {
		b = handshakeBurstPerConnection*s.connectionLimit() + handshakeBurstPerSession*s.sessionLimit()
	}
	return rate, float64(b)
}

// admission is the outcome of handshakeLimiter.acquire.
type admission uint8

const (
	admitted admission = iota // a token was there
	delayed                   // a token came while waiting
	refused                   // no token came in time
)

// handshakeLimiter is the token bucket of WithHandshakeRate. Waiters are
// served by a timer when the bucket has refilled enough for the first of
// them: priority waiters, then the others, each in turn by source. While both
// wait they alternate.
type handshakeLimiter struct {
	rate, burst, reserve float64
	clock                Clock

	mu     sync.Mutex
	tokens float64
	last   time.Time
	// prio are the priority waiters, others the others. owed is set when a
	// priority operation took a token while others waited: the next one that
	// a priority operation asks for is theirs.
	prio, others hsTurns
	owed         bool
	stop         timerStop
}

// hsTurns are waiters that take turns by source: queues has them by source,
// ring the sources with waiters in the order they are served.
type hsTurns struct {
	queues map[string][]*hsWaiter
	ring   []string
}

func (t *hsTurns) empty() bool { return len(t.ring) == 0 }

func (t *hsTurns) add(w *hsWaiter) {
	if t.queues == nil {
		t.queues = make(map[string][]*hsWaiter)
	}
	if len(t.queues[w.addr]) == 0 {
		t.ring = append(t.ring, w.addr)
	}
	t.queues[w.addr] = append(t.queues[w.addr], w)
}

// next takes out the waiter whose turn it is. There is one.
func (t *hsTurns) next() *hsWaiter {
	addr := t.ring[0]
	q := t.queues[addr]
	t.ring = t.ring[1:]
	if len(q) == 1 {
		delete(t.queues, addr)
	} else {
		t.queues[addr] = q[1:]
		t.ring = append(t.ring, addr)
	}
	return q[0]
}

// remove takes out a waiter that gave up.
func (t *hsTurns) remove(w *hsWaiter) {
	q := slices.DeleteFunc(t.queues[w.addr], func(o *hsWaiter) bool { return o == w })
	if len(q) > 0 {
		t.queues[w.addr] = q
		return
	}
	delete(t.queues, w.addr)
	t.ring = slices.DeleteFunc(t.ring, func(a string) bool { return a == w.addr })
}

// hsWaiter is an operation of the source addr that waits for a token.
type hsWaiter struct {
	addr    string
	ready   chan struct{}
	granted bool
}

func newHandshakeLimiter(cfg *serverConfig, clock Clock) *handshakeLimiter {
	rate, burst := cfg.handshakeLimits()
	return &handshakeLimiter{
		rate: rate, burst: burst, reserve: math.Floor(burst / handshakeReserveDivisor),
		clock: clock, tokens: burst, last: clock.Now(),
	}
}

// acquire takes a token, waiting at most wait or until ctx ends. prio
// operations go first, every second time while others wait; both take turns by
// addr, the source.
func (l *handshakeLimiter) acquire(ctx context.Context, prio bool, addr string, wait time.Duration) admission {
	l.mu.Lock()
	l.refill(l.clock.Now())
	// The timer was for the one that is served now.
	paid := prio && l.payOwed()
	admit := l.idle(prio) && l.tokens >= l.need(prio)
	if admit {
		l.tokens--
		l.owed = prio && !l.others.empty()
	}
	if admit || wait <= 0 {
		if paid {
			l.serveUnlock()
		} else {
			l.mu.Unlock()
		}
		if admit {
			return admitted
		}
		return refused
	}
	w := &hsWaiter{addr: addr, ready: make(chan struct{})}
	turns := &l.others
	if prio {
		turns = &l.prio
	}
	turns.add(w)
	l.serveUnlock()

	expired := make(chan struct{})
	stop := l.clock.AfterFunc(wait, func() { close(expired) })
	defer stop()
	select {
	case <-w.ready:
		return delayed
	case <-expired:
	case <-ctx.Done():
	}
	l.mu.Lock()
	if w.granted {
		l.mu.Unlock()
		return delayed
	}
	turns.remove(w)
	l.serveUnlock()
	return refused
}

// take takes a token whether there is one or not: a renewal that waited in
// vain. The bucket goes into debt, which the operations after it pay.
func (l *handshakeLimiter) take() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.refill(l.clock.Now())
	l.tokens--
}

// idle reports whether no waiter comes before an operation of the class.
func (l *handshakeLimiter) idle(prio bool) bool {
	if prio {
		return l.prio.empty() && (!l.owed || l.others.empty())
	}
	return l.prio.empty() && l.others.empty()
}

// need is how many tokens the bucket must hold for an operation of the class
// to take one, less a rounding allowance: the timer that waits for them is
// a whole number of nanoseconds.
func (l *handshakeLimiter) need(prio bool) float64 {
	const rounding = 1e-9
	if prio {
		return 1 - rounding
	}
	return 1 + l.reserve - rounding
}

func (l *handshakeLimiter) refill(now time.Time) {
	if d := now.Sub(l.last); d > 0 {
		l.tokens = math.Min(l.burst, l.tokens+l.rate*d.Seconds())
		l.last = now
	}
}

// serveUnlock is serve, then unlocks l.mu and stops the timer serve replaced:
// the clock is not called back with the lock.
func (l *handshakeLimiter) serveUnlock() {
	old := l.serve()
	l.mu.Unlock()
	if old != nil {
		old()
	}
}

// serve hands the tokens there are to the waiters and arms the timer for the
// next one. It returns the stop of the timer it replaced, which the caller
// calls once it released l.mu. l.mu is held.
func (l *handshakeLimiter) serve() (old timerStop) {
	l.refill(l.clock.Now())
	for !l.prio.empty() {
		l.payOwed()
		if l.tokens < l.need(true) {
			break
		}
		l.grant(l.prio.next())
		l.owed = !l.others.empty()
	}
	for l.prio.empty() && !l.others.empty() && l.tokens >= l.need(false) {
		l.grant(l.others.next())
		l.owed = false
	}
	old, l.stop = l.stop, nil
	if l.prio.empty() && l.others.empty() {
		return old
	}
	need := l.need(!l.prio.empty())
	d := time.Duration(math.Ceil((need - l.tokens) / l.rate * float64(time.Second)))
	l.stop = l.clock.AfterFunc(max(d, time.Microsecond), l.tick)
	return old
}

func (l *handshakeLimiter) tick() {
	l.mu.Lock()
	l.serveUnlock()
}

func (l *handshakeLimiter) grant(w *hsWaiter) {
	l.tokens--
	w.granted = true
	close(w.ready)
}

// payOwed gives the others the token that is theirs before the next priority
// operation, also out of the reserve, and reports whether it did. l.mu is
// held.
func (l *handshakeLimiter) payOwed() bool {
	if !l.owed || l.others.empty() || l.tokens < l.need(true) {
		return false
	}
	l.grant(l.others.next())
	l.owed = false
	return true
}

// admitHandshake takes a token for a new connection's handshake or a
// renewal, and counts the outcome. It reports whether the operation may go
// ahead; a renewal always may.
func (s *Server) admitHandshake(ctx context.Context, renewal bool, remote net.Addr, transport string, wait time.Duration) bool {
	l := s.handshakes
	if l == nil {
		return true
	}
	switch l.acquire(ctx, renewal, auditSource(remote), wait) {
	case admitted:
		return true
	case delayed:
		s.limitHit(limHandshakeDelayed, transport, 1)
		return true
	case refused:
	}
	if renewal {
		l.take()
		s.limitHit(limHandshakeDelayed, transport, 1)
		return true
	}
	s.cfg.logger.Warn("handshake refused: no token of WithHandshakeRate in time", "remote_addr", remote, "transport", transport)
	s.limitHit(limHandshakeRefused, transport, 1)
	return false
}

// admitSessionCrypto takes a token for the asymmetric work of CreateSession
// (prio false) or ActivateSession (prio true) on sc, which is not nil. It
// returns Bad_ResourceUnavailable if none came in time.
func (s *Server) admitSessionCrypto(ctx context.Context, sc *uasc.SecureChannel, hdr *ua.RequestHeader, prio bool) ua.StatusCode {
	l := s.handshakes
	if l == nil {
		return ua.StatusOK
	}
	wait := handshakeWait
	if hdr != nil && hdr.TimeoutHint > 0 {
		wait = min(wait, time.Duration(hdr.TimeoutHint)*time.Millisecond)
	}
	if s.cfg.serialRequests {
		wait = 0
	}
	switch l.acquire(ctx, prio, requestSource(ctx, sc), wait) {
	case admitted:
		return ua.StatusOK
	case delayed:
		s.limitHit(limHandshakeDelayed, "", 1)
		return ua.StatusOK
	case refused:
	}
	s.cfg.logger.Warn("session request refused: no token of WithHandshakeRate in time", "remote_addr", sc.RemoteAddr(), "activate", prio)
	s.limitHit(limHandshakeRefused, "", 1)
	return ua.StatusBadResourceUnavailable
}

// errHandshakeRate fails a TLS handshake that found no token of
// WithHandshakeRate in time.
var errHandshakeRate = errors.New("server: too many handshakes, try again later")

// paceTLS returns a copy of cfg whose handshakes take a token of
// WithHandshakeRate once the ClientHello has arrived, before the server's
// key exchange and signature. A handshake waits up to 10 s, the handshake
// timeout of the listeners.
func (s *Server) paceTLS(cfg *tls.Config, transport string) *tls.Config {
	cfg = cfg.Clone()
	next := cfg.GetConfigForClient
	cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if !s.admitHandshake(hello.Context(), false, hello.Conn.RemoteAddr(), transport, handshakeWait) {
			return nil, errHandshakeRate
		}
		if next != nil {
			return next(hello)
		}
		return nil, nil
	}
	return cfg
}
