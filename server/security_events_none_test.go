// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
)

// The tests of this file pin what a server without a SecurityObserver spends
// on security observation: nothing. Where the code that would observe runs
// on every connection, SecureChannel, session or response, only a check of
// the caller (s.secq != nil, or a hook left nil) keeps it from building
// events that nobody receives.

// cycleServer starts a server for one connect-to-close cycle, with opts.
func cycleServer(tb testing.TB, opts ...Option) (*Server, string) {
	tb.Helper()
	s, err := New(append([]Option{EndPoint("localhost", 0), InsecureNoSecurity(),
		EnableAuthMode(ua.UserTokenTypeAnonymous)}, opts...)...)
	require.NoError(tb, err)
	require.NoError(tb, s.Start(context.Background()))
	cleanup.Register(tb, func() { _ = s.Close() })
	return s, s.Endpoints()[0].EndpointURL
}

// runCycle connects to url, which opens the SecureChannel and creates and
// activates a session, reads, and closes again.
func runCycle(tb testing.TB, url string) {
	tb.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c, err := opcua.NewClient(url, opcua.InsecureNoSecurity(), opcua.AutoReconnect(false))
	require.NoError(tb, err)
	require.NoError(tb, c.Connect(ctx))
	dv, err := c.ReadValue(ctx, ua.NewNumericNodeID(0, id.ServerServerStatusState))
	require.NoError(tb, err)
	require.Equal(tb, ua.StatusOK, dv.Status)
	require.NoError(tb, c.Close(ctx))
}

// observationAllocs returns how many allocations f makes in the code of the
// security observation of the server (security_events.go), of the client
// (client_security.go) or of their queue (internal/secobs): those with such
// a function on their stack. Every allocation is recorded while f runs
// (runtime.MemProfileRate 1), so the count is exact.
func observationAllocs(t *testing.T, f func()) int64 {
	t.Helper()
	old := runtime.MemProfileRate
	runtime.MemProfileRate = 1
	defer func() { runtime.MemProfileRate = old }()
	before := observationProfile(t)
	f()
	after := observationProfile(t)
	var n int64
	for stack, count := range after {
		n += count - before[stack]
	}
	return n
}

// observationProfile returns the allocations made so far in the code of the
// security observation, by stack.
func observationProfile(t *testing.T) map[[32]uintptr]int64 {
	t.Helper()
	// The profile is that of the last completed garbage collection.
	runtime.GC()
	runtime.GC()
	var records []runtime.MemProfileRecord
	for {
		n, ok := runtime.MemProfile(records, true)
		if ok {
			records = records[:n]
			break
		}
		records = make([]runtime.MemProfileRecord, n+64)
	}
	out := make(map[[32]uintptr]int64)
	for _, r := range records {
		frames := runtime.CallersFrames(r.Stack())
		for {
			fr, more := frames.Next()
			if strings.HasSuffix(fr.File, "/server/security_events.go") ||
				strings.HasSuffix(fr.File, "/client_security.go") ||
				strings.Contains(fr.File, "/internal/secobs/") {
				out[r.Stack0] += r.AllocObjects
				break
			}
			if !more {
				break
			}
		}
	}
	return out
}

// TestSecurityEventsNoneCycle: over a whole cycle, connect, open the
// SecureChannel, create and activate a session, read and close, a server
// without an observer reports nothing and allocates nothing in the code of
// the security observation: the cycle costs what it costs without that code.
// The same cycle on a server with an observer reports every step, and its
// allocations in that code are counted, which shows that the count sees
// them.
func TestSecurityEventsNoneCycle(t *testing.T) {
	none, noneURL := cycleServer(t)
	runCycle(t, noneURL) // first use: lazily built state of the server and the client
	require.Zero(t, observationAllocs(t, func() { runCycle(t, noneURL) }),
		"a server without an observer allocated in the code of the security observation")
	require.Nil(t, none.secq)
	require.Zero(t, none.SecurityEventsDropped())

	rec := &secEvents{}
	_, observedURL := cycleServer(t, WithSecurityObserver(rec, SecurityObserverOptions{Decisions: true, Responses: true}))
	runCycle(t, observedURL)
	for _, kind := range []SecurityEventKind{
		SecurityConnectionAccepted, SecurityChannelOpened, SecuritySessionCreated, SecuritySessionActivated,
		SecurityDecision, SecurityResponsePrepared, SecurityResponseSent,
		SecuritySessionClosed, SecurityChannelClosed, SecurityConnectionClosed,
	} {
		rec.wait(t, func(e SecurityEvent) bool { return e.Kind == kind })
	}
	require.NotZero(t, observationAllocs(t, func() {
		runCycle(t, observedURL)
		// until the observer has the events of this cycle
		require.Eventually(t, func() bool {
			rec.mu.Lock()
			defer rec.mu.Unlock()
			closed := 0
			for _, e := range rec.events {
				if e.Kind == SecurityConnectionClosed {
					closed++
				}
			}
			return closed == 2
		}, 10*time.Second, 5*time.Millisecond)
	}), "the count does not see the allocations of the security observation")
}

// TestSecurityEventsNoneHooks: a server without an observer leaves the hooks
// of its SecureChannels and of their writers nil, for opc.tcp and for the
// virtual channels of opc.https, so that opening, renewing and closing a
// channel and sending a response call no code of the observation.
func TestSecurityEventsNoneHooks(t *testing.T) {
	s, url := cycleServer(t)
	require.Nil(t, s.cb.channelSecurity)
	require.Nil(t, s.cb.channelEndedSecurity)
	require.Nil(t, s.cb.responseSent)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c, err := opcua.NewClient(url, opcua.InsecureNoSecurity(), opcua.AutoReconnect(false))
	require.NoError(t, err)
	require.NoError(t, c.Connect(ctx))
	cleanup.Register(t, func() { _ = c.Close(context.Background()) })
	s.cb.mu.Lock()
	n := len(s.cb.writers)
	for _, w := range s.cb.writers {
		require.Nil(t, w.sent)
	}
	s.cb.mu.Unlock()
	require.Equal(t, 1, n)

	hs, _, _, _ := startUAJSONServer(t, InsecureNoSecurity())
	require.NotEmpty(t, hs.hs.vc.channels)
	for _, vc := range hs.hs.vc.channels {
		require.Nil(t, vc.w.sent)
	}
}

// Allocations of the code that ends CreateSession and ActivateSession in
// TestSecurityEventsNoneAllocs at v1.50.0, which had no security observation,
// for an accepted and a refused request.
const (
	createSessionDoneAllocsV150        = 0
	createSessionDoneRefusedAllocsV150 = 1
	activateSessionDoneAllocsV150      = 3
	activateSessionRefusedAllocsV150   = 4
)

// TestSecurityEventsNoneAllocs: without an observer, the code that ends
// CreateSession and ActivateSession, accepted or refused, allocates no more
// than at v1.50.0, and the writers of opc.tcp and opc.https allocate nothing
// after a response was written.
func TestSecurityEventsNoneAllocs(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector allocates")
	}
	s, err := New(EndPoint("localhost", 0))
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = s.Close() })
	sc := scNone()
	sess := s.sb.NewSession()
	createReq := &ua.CreateSessionRequest{RequestHeader: &ua.RequestHeader{RequestHandle: 1}, SessionName: "s"}
	createResp := &ua.CreateSessionResponse{
		ResponseHeader:      &ua.ResponseHeader{RequestHandle: 1},
		SessionID:           sess.ID,
		AuthenticationToken: sess.AuthTokenID,
	}
	activateReq := &ua.ActivateSessionRequest{
		RequestHeader:     &ua.RequestHeader{RequestHandle: 2, AuthenticationToken: sess.AuthTokenID},
		UserIdentityToken: ua.NewExtensionObject(&ua.AnonymousIdentityToken{PolicyID: "anonymous"}),
	}
	report := &certReport{}
	for _, tc := range []struct {
		st               ua.StatusCode
		create, activate float64
	}{
		{ua.StatusOK, createSessionDoneAllocsV150, activateSessionDoneAllocsV150},
		{ua.StatusBadIdentityTokenRejected, createSessionDoneRefusedAllocsV150, activateSessionRefusedAllocsV150},
	} {
		require.LessOrEqual(t, testing.AllocsPerRun(100, func() {
			s.createSessionDone(sc, createReq, createResp, tc.st, certCheck{}, unauthUndecided, auditSourceUnknown)
		}), tc.create, "CreateSession, %v", tc.st)
		require.LessOrEqual(t, testing.AllocsPerRun(100, func() {
			s.activateSessionDone(sc, activateReq, tc.st, report)
		}), tc.activate, "ActivateSession, %v", tc.st)
	}

	// The writer of an opc.tcp channel gets the hook of the broker, as
	// RegisterConn gives it.
	o := outbound{reqID: 3, resp: &ua.ReadResponse{ResponseHeader: &ua.ResponseHeader{RequestHandle: 3}}}
	w := &channelWriter{sc: sc, sent: s.cb.responseSent}
	var failed error = ua.StatusBadEncodingLimitsExceeded
	require.Zero(t, testing.AllocsPerRun(100, func() {
		w.reportSent(o, nil)
		w.reportSent(o, failed)
	}), "response sent, opc.tcp")

	hs, _, _, _ := startUAJSONServer(t, InsecureNoSecurity())
	for policy, vc := range hs.hs.vc.channels {
		require.Zero(t, testing.AllocsPerRun(100, func() { vc.w.reportSent(o, nil) }), "response sent, opc.https %s", policy)
	}
}

// BenchmarkSecurityObserverCycle measures one connect-to-close cycle (see
// TestSecurityEventsNoneCycle) on a server without an observer and on one
// with an observer that receives every event, decisions and responses
// included.
func BenchmarkSecurityObserverCycle(b *testing.B) {
	for _, bc := range []struct {
		name string
		opts []Option
	}{
		{"none", nil},
		{"observer", []Option{WithSecurityObserver(SecurityObserverFunc(func(SecurityEvent) {}),
			SecurityObserverOptions{Decisions: true, Responses: true})}},
	} {
		b.Run(bc.name, func(b *testing.B) {
			_, url := cycleServer(b, bc.opts...)
			runCycle(b, url)
			b.ReportAllocs()
			for b.Loop() {
				runCycle(b, url)
			}
		})
	}
}
