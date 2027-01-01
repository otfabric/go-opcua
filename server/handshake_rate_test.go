// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"math"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/fakeclock"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// armedClock is a fakeclock that tells the test about every timer armed on
// it, so that a test knows when a waiter has queued.
type armedClock struct {
	*fakeclock.Clock
	armed chan time.Duration
}

func newArmedClock() *armedClock {
	return &armedClock{Clock: fakeclock.New(time.Unix(1_700_000_000, 0)), armed: make(chan time.Duration, 1024)}
}

func (c *armedClock) AfterFunc(d time.Duration, f func()) func() bool {
	stop := c.Clock.AfterFunc(d, f)
	c.armed <- d
	return stop
}

// waitArmed returns once a timer of d has been armed: a waiter with that
// wait has queued.
func (c *armedClock) waitArmed(t *testing.T, d time.Duration) {
	t.Helper()
	for got := range c.armed {
		if got == d {
			return
		}
	}
}

// testLimiter returns a limiter of rate and burst on a new clock.
func testLimiter(rate float64, burst int) (*handshakeLimiter, *armedClock) {
	clk := newArmedClock()
	cfg := &serverConfig{handshakeRate: rate, handshakeBurst: burst}
	return newHandshakeLimiter(cfg, clk), clk
}

// acquireAsync runs acquire on a goroutine of its own and returns its
// outcome, once the waiter has queued.
func acquireAsync(t *testing.T, l *handshakeLimiter, clk *armedClock, ctx context.Context, prio bool, addr string, wait time.Duration) <-chan admission {
	t.Helper()
	out := make(chan admission, 1)
	go func() { out <- l.acquire(ctx, prio, addr, wait) }()
	clk.waitArmed(t, wait)
	return out
}

// TestHandshakeRate_Defaults: an absent, zero or negative WithHandshakeRate
// selects the defaults; the default burst follows the connection and session
// limits; an infinite or NaN rate is an error.
func TestHandshakeRate_Defaults(t *testing.T) {
	for _, c := range []struct {
		name      string
		opts      []Option
		rate      float64
		burst     float64
		wantError bool
	}{
		{name: "absent", rate: 200, burst: 2400},
		{name: "zero", opts: []Option{WithHandshakeRate(0, 0)}, rate: 200, burst: 2400},
		{name: "negative", opts: []Option{WithHandshakeRate(-1, -1)}, rate: 200, burst: 2400},
		{name: "set", opts: []Option{WithHandshakeRate(50.5, 7)}, rate: 50.5, burst: 7},
		{name: "limits", opts: []Option{WithMaxConnections(10), WithMaxSessions(5)}, rate: 200, burst: 40},
		{name: "infinite", opts: []Option{WithHandshakeRate(math.Inf(1), 1)}, wantError: true},
		{name: "nan", opts: []Option{WithHandshakeRate(math.NaN(), 1)}, wantError: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			cfg := &serverConfig{}
			var err error
			for _, o := range c.opts {
				if err = o(cfg); err != nil {
					break
				}
			}
			if c.wantError {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			rate, burst := cfg.handshakeLimits()
			require.Equal(t, c.rate, rate)
			require.Equal(t, c.burst, burst)
		})
	}

	srv, err := New(WithHandshakeRate(math.Inf(1), 1))
	require.Error(t, err)
	require.Nil(t, srv)
}

// TestHandshakeLimiter_Bucket: the bucket starts full; new operations leave
// the reserve (an eighth of the burst) to priority ones; tokens come back at
// the rate, up to the burst.
func TestHandshakeLimiter_Bucket(t *testing.T) {
	l, clk := testLimiter(10, 16) // reserve 2
	ctx := context.Background()
	for i := range 14 {
		require.Equal(t, admitted, l.acquire(ctx, false, "a", 0), "new %d", i)
	}
	require.Equal(t, refused, l.acquire(ctx, false, "a", 0), "the reserve is not for new connections")
	require.Equal(t, admitted, l.acquire(ctx, true, "a", 0))
	require.Equal(t, admitted, l.acquire(ctx, true, "a", 0))
	require.Equal(t, refused, l.acquire(ctx, true, "a", 0), "empty")

	clk.Advance(100 * time.Millisecond)
	require.Equal(t, admitted, l.acquire(ctx, true, "a", 0), "one token a tenth of a second")

	clk.Advance(time.Hour)
	for range 14 {
		require.Equal(t, admitted, l.acquire(ctx, false, "a", 0))
	}
	require.Equal(t, refused, l.acquire(ctx, false, "a", 0), "refilled to the burst, no more")

	// A renewal that waited in vain goes ahead and leaves a debt.
	l.take()
	l.take()
	l.take()
	clk.Advance(100 * time.Millisecond)
	require.Equal(t, refused, l.acquire(ctx, true, "a", 0), "the debt is paid first")
	clk.Advance(100 * time.Millisecond)
	require.Equal(t, admitted, l.acquire(ctx, true, "a", 0))
}

// TestHandshakeLimiter_Wait: an operation waits for its token and gets it as
// soon as the bucket has refilled; one whose wait runs out, or whose context
// ends, is refused and leaves the queue.
func TestHandshakeLimiter_Wait(t *testing.T) {
	l, clk := testLimiter(10, 8) // reserve 1
	ctx := context.Background()
	for range 7 {
		require.Equal(t, admitted, l.acquire(ctx, false, "a", 0))
	}

	got := acquireAsync(t, l, clk, ctx, false, "a", time.Second)
	clk.Advance(99 * time.Millisecond)
	require.Empty(t, got)
	clk.Advance(time.Millisecond)
	require.Equal(t, delayed, <-got)

	got = acquireAsync(t, l, clk, ctx, false, "a", 50*time.Millisecond)
	clk.Advance(50 * time.Millisecond)
	require.Equal(t, refused, <-got)
	requireIdle(t, l)

	require.Equal(t, admitted, l.acquire(ctx, true, "a", 0), "the reserve")
	cctx, cancel := context.WithCancel(ctx)
	got = acquireAsync(t, l, clk, cctx, true, "a", time.Second)
	cancel()
	require.Equal(t, refused, <-got)
	requireIdle(t, l)

	// The bucket did not lose what the ones that gave up did not take.
	clk.Advance(200 * time.Millisecond)
	require.Equal(t, admitted, l.acquire(ctx, false, "a", 0))
}

// requireIdle checks that no waiter is queued and no timer armed for one.
func requireIdle(t *testing.T, l *handshakeLimiter) {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, turns := range []*hsTurns{&l.prio, &l.others} {
		require.Empty(t, turns.queues)
		require.Empty(t, turns.ring)
	}
	require.Nil(t, l.stop)
}

// TestHandshakeLimiter_Priority: a renewal or ActivateSession that queues
// after new connections gets the next token, and the reserve, before them.
func TestHandshakeLimiter_Priority(t *testing.T) {
	l, clk := testLimiter(10, 8) // reserve 1
	ctx := context.Background()
	for range 7 {
		require.Equal(t, admitted, l.acquire(ctx, false, "a", 0))
	}
	require.Equal(t, admitted, l.acquire(ctx, true, "a", 0)) // empty now

	newOne := acquireAsync(t, l, clk, ctx, false, "a", time.Second)
	prio := acquireAsync(t, l, clk, ctx, true, "b", 2*time.Second)

	clk.Advance(100 * time.Millisecond)
	require.Equal(t, delayed, <-prio)
	require.Empty(t, newOne)
	// The new connection needs the reserve back plus its own token.
	clk.Advance(100 * time.Millisecond)
	require.Empty(t, newOne)
	clk.Advance(100 * time.Millisecond)
	require.Equal(t, delayed, <-newOne)
	requireIdle(t, l)
}

// TestHandshakeLimiter_AddressShare: waiting new connections get the tokens
// in turn by address, whatever the order they queued in.
func TestHandshakeLimiter_AddressShare(t *testing.T) {
	l, clk := testLimiter(10, 8) // reserve 1
	ctx := context.Background()
	for range 7 {
		require.Equal(t, admitted, l.acquire(ctx, false, "a", 0))
	}
	a1 := acquireAsync(t, l, clk, ctx, false, "a", 11*time.Second)
	a2 := acquireAsync(t, l, clk, ctx, false, "a", 12*time.Second)
	a3 := acquireAsync(t, l, clk, ctx, false, "a", 13*time.Second)
	b1 := acquireAsync(t, l, clk, ctx, false, "b", 14*time.Second)

	clk.Advance(100 * time.Millisecond)
	require.Equal(t, delayed, <-a1)
	clk.Advance(100 * time.Millisecond)
	require.Equal(t, delayed, <-b1, "b is served before the rest of a")
	require.Empty(t, a2)
	clk.Advance(100 * time.Millisecond)
	require.Equal(t, delayed, <-a2)
	require.Empty(t, a3)

	clk.Advance(100 * time.Millisecond)
	require.Equal(t, delayed, <-a3)
	requireIdle(t, l)

	// One that gives up in the middle of a queue leaves the others queued.
	w, other := &hsWaiter{addr: "a"}, &hsWaiter{addr: "a"}
	turns := &hsTurns{}
	turns.add(w)
	turns.add(other)
	turns.remove(w)
	require.Equal(t, []*hsWaiter{other}, turns.queues["a"])
	require.Equal(t, []string{"a"}, turns.ring)
}

// TestHandshakeLimiter_PriorityTurns: priority operations take turns by source
// too, and while new connections wait these get every second token: one source
// that asks for nothing but priority operations keeps nobody out.
func TestHandshakeLimiter_PriorityTurns(t *testing.T) {
	l, clk := testLimiter(10, 8) // reserve 1
	ctx, cancel := context.WithCancel(context.Background())
	for range 8 {
		require.Equal(t, admitted, l.acquire(ctx, true, "flood", 0))
	}
	flood := make([]<-chan admission, 0, 20)
	for i := range 20 {
		flood = append(flood, acquireAsync(t, l, clk, ctx, true, "flood", time.Duration(100+i)*time.Second))
	}
	activate := acquireAsync(t, l, clk, ctx, true, "b", 10*time.Second)
	first := acquireAsync(t, l, clk, ctx, false, "b", 20*time.Second)
	second := acquireAsync(t, l, clk, ctx, false, "c", 30*time.Second)
	tick := func() { clk.Advance(100 * time.Millisecond) }
	tick()
	require.Equal(t, delayed, <-flood[0])
	tick()
	require.Equal(t, delayed, <-first, "a new connection has the next token")
	tick()
	require.Equal(t, delayed, <-activate, "before the rest of the source with many")
	tick()
	require.Equal(t, delayed, <-second)
	// Without new connections every token is for the priority operations.
	for i := range 3 {
		tick()
		require.Equal(t, delayed, <-flood[i+1])
	}
	cancel()
	for _, w := range flood[4:] {
		require.Equal(t, refused, <-w)
	}
	requireIdle(t, l)
}

// TestHandshakeLimiter_PriorityOneByOne: the same when the priority operations
// come one after the other and never wait: none passes by the new connection
// twice.
func TestHandshakeLimiter_PriorityOneByOne(t *testing.T) {
	l, clk := testLimiter(10, 16) // reserve 2
	ctx := context.Background()
	for range 14 {
		require.Equal(t, admitted, l.acquire(ctx, false, "a", 0))
	}
	waits := acquireAsync(t, l, clk, ctx, false, "a", time.Second)
	require.Equal(t, admitted, l.acquire(ctx, true, "flood", 0))
	require.Empty(t, waits, "the reserve is not for new connections alone")
	require.Equal(t, refused, l.acquire(ctx, true, "flood", 0), "the other token of the reserve is owed")
	require.Equal(t, delayed, <-waits)
	requireIdle(t, l)
}

// TestHandshakeRate_Admission: the server counts the handshakes that waited
// and those it refused; a renewal is never refused; a session request is
// refused with Bad_ResourceUnavailable, at once without parallel sessions,
// and waits at most its TimeoutHint.
func TestHandshakeRate_Admission(t *testing.T) {
	srv := newTestServer()
	r := recordLimits(srv)
	clk := newArmedClock()
	srv.cfg.handshakeRate, srv.cfg.handshakeBurst = 10, 1 // no reserve
	srv.handshakes = newHandshakeLimiter(srv.cfg, clk)
	ctx := context.Background()
	remote := &net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 1}

	require.True(t, srv.admitHandshake(ctx, false, remote, transportTCP, time.Second))
	require.False(t, srv.admitHandshake(ctx, false, remote, transportTCP, 0))
	requireLimit(t, srv, r, LimitHandshakeRefused, transportTCP, 1)

	// Waited in vain: a renewal goes ahead anyway, in debt.
	for range 20 {
		srv.handshakes.take()
	}
	got := make(chan bool, 1)
	go func() { got <- srv.admitHandshake(ctx, true, remote, transportWSS, time.Second) }()
	clk.waitArmed(t, time.Second)
	clk.Advance(time.Second)
	require.True(t, <-got)
	requireLimit(t, srv, r, LimitHandshakeDelayed, transportWSS, 1)

	// A token came in time.
	clk.Advance(1100 * time.Millisecond) // the debt is paid
	go func() { got <- srv.admitHandshake(ctx, false, remote, transportTCP, time.Second) }()
	clk.waitArmed(t, time.Second)
	clk.Advance(100 * time.Millisecond)
	require.True(t, <-got)
	requireLimit(t, srv, r, LimitHandshakeDelayed, transportTCP, 1)

	sc := uasc.NewCryptoChannel(&uasc.Config{SecurityPolicyURI: ua.SecurityPolicyURIBasic256Sha256})
	hdr := &ua.RequestHeader{TimeoutHint: 500}
	status := make(chan ua.StatusCode, 1)
	go func() { status <- srv.admitSessionCrypto(ctx, sc, hdr, false) }()
	clk.waitArmed(t, 500*time.Millisecond)
	clk.Advance(100 * time.Millisecond)
	require.Equal(t, ua.StatusOK, <-status)
	requireLimit(t, srv, r, LimitHandshakeDelayed, "", 1)

	for range 200 {
		srv.handshakes.take()
	}
	go func() { status <- srv.admitSessionCrypto(ctx, sc, nil, true) }()
	clk.waitArmed(t, handshakeWait)
	clk.Advance(handshakeWait)
	require.Equal(t, ua.StatusBadResourceUnavailable, <-status)
	requireLimit(t, srv, r, LimitHandshakeRefused, "", 1)

	clk.Advance(time.Hour)
	require.Equal(t, ua.StatusOK, srv.admitSessionCrypto(ctx, sc, hdr, true))
	srv.cfg.serialRequests = true
	require.Equal(t, ua.StatusBadResourceUnavailable, srv.admitSessionCrypto(ctx, sc, hdr, false), "no wait without parallel sessions")
	requireLimit(t, srv, r, LimitHandshakeRefused, "", 2)

	// A server without the bucket (built by hand) admits everything.
	srv.handshakes = nil
	require.True(t, srv.admitHandshake(ctx, false, remote, transportTCP, 0))
	require.Equal(t, ua.StatusOK, srv.admitSessionCrypto(ctx, sc, hdr, false))
}

// TestHandshakeLimiter_GrantedWhileGivingUp: a waiter whose wait ends as its
// token is granted keeps the token, whichever it sees first.
func TestHandshakeLimiter_GrantedWhileGivingUp(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	// Each outcome of the select is likely; 64 runs see both.
	for range 64 {
		l, _ := testLimiter(10, 8)
		l.mu.Lock()
		// A priority waiter keeps the next one from taking a token at
		// once; serving it serves the next one too.
		l.prio.add(&hsWaiter{ready: make(chan struct{})})
		l.mu.Unlock()
		require.Equal(t, delayed, l.acquire(ctx, false, "a", time.Second))
		requireIdle(t, l)
		require.InDelta(t, 6, l.tokens, 1e-9)
	}
}

// TestHandshakeRate_UserTokenGiven: ActivateSession with a user identity
// token other than an anonymous one takes a token also on a channel without
// security.
func TestHandshakeRate_UserTokenGiven(t *testing.T) {
	require.False(t, userTokenGiven(&ua.ActivateSessionRequest{}))
	require.False(t, userTokenGiven(&ua.ActivateSessionRequest{UserIdentityToken: ua.NewExtensionObject(&ua.AnonymousIdentityToken{})}))
	require.True(t, userTokenGiven(&ua.ActivateSessionRequest{UserIdentityToken: ua.NewExtensionObject(&ua.UserNameIdentityToken{UserName: "u"})}))
}
