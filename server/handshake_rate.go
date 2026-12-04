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
// Operations with security policy None take none, except an OpenSecureChannel
// request that is refused, whatever its RequestType: it takes one, as a new
// connection does, before the refusal is audited and reported to the
// RejectionObserver, and one that finds none in time is counted as
// LimitHandshakeRefused instead. At most 64 refused OpenSecureChannel requests
// of any policy are audited and reported at a time; a refusal beyond them is
// counted as LimitHandshakeRefused instead.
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
//   - New connections that wait get their tokens in turn by remote address
//     (IP address, port ignored): an address with many waiting connections
//     gets no more of them than an address with one.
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
// them: priority waiters in order, then the others in turn by address.
type handshakeLimiter struct {
	rate, burst, reserve float64
	clock                Clock

	mu     sync.Mutex
	tokens float64
	last   time.Time
	// prio are the priority waiters in order; queues the others by address,
	// ring the addresses with waiters in the order they are served.
	prio   []*hsWaiter
	queues map[string][]*hsWaiter
	ring   []string
	stop   timerStop
}

// hsWaiter is an operation that waits for a token.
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
		queues: make(map[string][]*hsWaiter),
	}
}

// acquire takes a token, waiting at most wait or until ctx ends. prio
// operations go first; the others take turns by addr.
func (l *handshakeLimiter) acquire(ctx context.Context, prio bool, addr string, wait time.Duration) admission {
	l.mu.Lock()
	l.refill(l.clock.Now())
	if l.idle(prio) && l.tokens >= l.need(prio) {
		l.tokens--
		l.mu.Unlock()
		return admitted
	}
	if wait <= 0 {
		l.mu.Unlock()
		return refused
	}
	w := &hsWaiter{addr: addr, ready: make(chan struct{})}
	if prio {
		l.prio = append(l.prio, w)
	} else {
		if len(l.queues[addr]) == 0 {
			l.ring = append(l.ring, addr)
		}
		l.queues[addr] = append(l.queues[addr], w)
	}
	l.serve()
	l.mu.Unlock()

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
	defer l.mu.Unlock()
	if w.granted {
		return delayed
	}
	l.remove(w, prio)
	l.serve()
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
	return len(l.prio) == 0 && (prio || len(l.ring) == 0)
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

// serve hands the tokens there are to the waiters and arms the timer for the
// next one. l.mu is held.
func (l *handshakeLimiter) serve() {
	l.refill(l.clock.Now())
	for len(l.prio) > 0 && l.tokens >= l.need(true) {
		w := l.prio[0]
		l.prio = l.prio[1:]
		l.grant(w)
	}
	for len(l.prio) == 0 && len(l.ring) > 0 && l.tokens >= l.need(false) {
		addr := l.ring[0]
		q := l.queues[addr]
		w := q[0]
		l.ring = l.ring[1:]
		if len(q) == 1 {
			delete(l.queues, addr)
		} else {
			l.queues[addr] = q[1:]
			l.ring = append(l.ring, addr)
		}
		l.grant(w)
	}
	if l.stop != nil {
		l.stop()
		l.stop = nil
	}
	if len(l.prio) == 0 && len(l.ring) == 0 {
		return
	}
	need := l.need(len(l.prio) > 0)
	d := time.Duration(math.Ceil((need - l.tokens) / l.rate * float64(time.Second)))
	l.stop = l.clock.AfterFunc(max(d, time.Microsecond), l.tick)
}

func (l *handshakeLimiter) tick() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.serve()
}

func (l *handshakeLimiter) grant(w *hsWaiter) {
	l.tokens--
	w.granted = true
	close(w.ready)
}

// remove takes a waiter that gave up out of the queues. l.mu is held.
func (l *handshakeLimiter) remove(w *hsWaiter, prio bool) {
	if prio {
		l.prio = slices.DeleteFunc(l.prio, func(o *hsWaiter) bool { return o == w })
		return
	}
	q := slices.DeleteFunc(l.queues[w.addr], func(o *hsWaiter) bool { return o == w })
	if len(q) > 0 {
		l.queues[w.addr] = q
		return
	}
	delete(l.queues, w.addr)
	l.ring = slices.DeleteFunc(l.ring, func(a string) bool { return a == w.addr })
}

// hostOfAddr is the IP address of a remote address, the key by which waiting
// connections take turns; "" when there is none.
func hostOfAddr(a net.Addr) string {
	if a == nil {
		return ""
	}
	if host, _, err := net.SplitHostPort(a.String()); err == nil {
		return host
	}
	return a.String()
}

// admitHandshake takes a token for a new connection's handshake or a
// renewal, and counts the outcome. It reports whether the operation may go
// ahead; a renewal always may.
func (s *Server) admitHandshake(ctx context.Context, renewal bool, remote net.Addr, transport string, wait time.Duration) bool {
	l := s.handshakes
	if l == nil {
		return true
	}
	switch l.acquire(ctx, renewal, hostOfAddr(remote), wait) {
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

// paceRefusedOpen takes a token for a refused OpenSecureChannel request with
// the security policy None, as admitHandshake does for a new connection, and
// reports whether one came in time. A refusal that finds none is counted as
// LimitHandshakeRefused, and logged at Debug only: under a flood of them a
// line each would be the flood.
func (s *Server) paceRefusedOpen(ctx context.Context, remote net.Addr, transport string) bool {
	l := s.handshakes
	if l == nil {
		return true
	}
	switch l.acquire(ctx, false, hostOfAddr(remote), handshakeWait) {
	case admitted:
		return true
	case delayed:
		s.limitHit(limHandshakeDelayed, transport, 1)
		return true
	case refused:
	}
	s.cfg.logger.Debug("refused OpenSecureChannel not audited: no token of WithHandshakeRate in time", "remote_addr", remote, "transport", transport)
	s.limitHit(limHandshakeRefused, transport, 1)
	return false
}

// admitSessionCrypto takes a token for the asymmetric work of CreateSession
// (prio false) or ActivateSession (prio true) on sc, which is not nil. The
// requests of opc.https and opcua+uajson, whose channel has no remote
// address, take turns as one address. It returns
// Bad_ResourceUnavailable if none came in time.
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
	switch l.acquire(ctx, prio, hostOfAddr(sc.RemoteAddr()), wait) {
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
