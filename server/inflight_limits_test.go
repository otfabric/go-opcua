// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
)

// TestInflightLimits_Defaults: an option that is absent, zero or negative
// selects the default; the count follows WithMaxConnections and
// WithMaxPendingResponses.
func TestInflightLimits_Defaults(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		opts     []Option
		requests int
		bytes    int64
	}{
		{"absent", nil, defaultMaxConnections * defaultMaxPendingResponses, defaultMaxRequestBytesInFlight},
		{"zero", []Option{WithMaxRequestsInFlight(0), WithMaxRequestBytesInFlight(0)}, 256000, 1 << 30},
		{"negative", []Option{WithMaxRequestsInFlight(-1), WithMaxRequestBytesInFlight(-1)}, 256000, 1 << 30},
		{"scaled", []Option{WithMaxConnections(10), WithMaxPendingResponses(3)}, 30, 1 << 30},
		{"set", []Option{WithMaxRequestsInFlight(5), WithMaxRequestBytesInFlight(7)}, 5, 7},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &serverConfig{}
			for _, o := range tc.opts {
				require.NoError(t, o(cfg))
			}
			require.Equal(t, tc.requests, cfg.requestsInFlightLimit())
			require.Equal(t, tc.bytes, cfg.requestBytesInFlightLimit())

			srv, err := New(tc.opts...)
			require.NoError(t, err)
			require.Equal(t, tc.requests, srv.inflight.maxRequests)
			require.Equal(t, tc.bytes, srv.inflight.maxBytes)
		})
	}
}

// TestInflightLimits_Counted: a server counts each wait of its limiter as
// LimitRequestBackpressure, whichever way it was made.
func TestInflightLimits_Counted(t *testing.T) {
	made, err := New()
	require.NoError(t, err)
	bare, err := newServerNoNS()
	require.NoError(t, err)
	for _, srv := range []*Server{made, bare} {
		srv.inflight.backpressure(transportHTTPS)
		require.Equal(t, uint64(1), srv.ResourceUsage().Rejected[LimitRequestBackpressure])
	}
}

// testInflightLimiter returns a limiter of requests and bytes, and the channel each
// LimitRequestBackpressure is told on.
func testInflightLimiter(requests int, bytes int64) (*inflightLimiter, chan string) {
	waited := make(chan string, 16)
	l := newInflightLimiter(&serverConfig{maxRequestsInFlight: requests, maxRequestBytesInFlight: bytes}, new(atomic.Int64), nil, func(transport string) { waited <- transport })
	return l, waited
}

// admitAsync admits a request of h in the background.
func admitAsync(ctx context.Context, l *inflightLimiter, done <-chan struct{}, h *inflightHolder, size int64) <-chan bool {
	got := make(chan bool, 1)
	go func() { got <- l.admit(ctx, done, h, size, 0, transportTCP) }()
	return got
}

func requireUsage(t *testing.T, l *inflightLimiter, requests int, bytes int64) {
	t.Helper()
	n, b, _ := l.usage()
	require.Equal(t, requests, n, "requests in flight")
	require.Equal(t, bytes, b, "bytes in flight")
}

func requirePending(t *testing.T, got <-chan bool) {
	t.Helper()
	select {
	case ok := <-got:
		t.Fatalf("admitted (%v) although it has to wait", ok)
	default:
	}
}

// TestInflightLimiter_FairShare: a holder below its fair share is admitted
// beyond the limit, one at or above it waits until one of its own ends.
func TestInflightLimiter_FairShare(t *testing.T) {
	l, waited := testInflightLimiter(4, 1<<40)
	ctx := context.Background()
	var a, b inflightHolder
	for range 4 {
		require.True(t, l.admit(ctx, nil, &a, 1, 0, transportTCP))
	}
	requireUsage(t, l, 4, 4)

	// The first request of b, and a second one: the fair share is 2.
	require.True(t, l.admit(ctx, nil, &b, 1, 0, transportTCP))
	require.True(t, l.admit(ctx, nil, &b, 1, 0, transportTCP))
	requireUsage(t, l, 6, 6)
	require.Equal(t, 2, l.active)

	third := admitAsync(ctx, l, nil, &b, 1)
	require.Equal(t, transportTCP, <-waited)
	requirePending(t, third)
	// One of a ends: b still has its share.
	l.release(&a, 1, 0)
	requirePending(t, third)
	// One of b ends: b is below its share again.
	l.release(&b, 1, 0)
	require.True(t, <-third)
	requireUsage(t, l, 5, 5)

	for range 3 {
		l.release(&a, 1, 0)
	}
	l.release(&b, 1, 0)
	l.release(&b, 1, 0)
	requireUsage(t, l, 0, 0)
	require.Zero(t, l.active)
	require.Zero(t, l.waiters)
}

// TestInflightLimiter_WaitsForRoom: a holder alone at the limit waits until
// one of its requests ends.
func TestInflightLimiter_WaitsForRoom(t *testing.T) {
	l, waited := testInflightLimiter(2, 1<<40)
	ctx := context.Background()
	var a inflightHolder
	require.True(t, l.admit(ctx, nil, &a, 10, 0, transportTCP))
	require.True(t, l.admit(ctx, nil, &a, 10, 0, transportTCP))
	next := admitAsync(ctx, l, nil, &a, 10)
	require.Equal(t, transportTCP, <-waited)
	requirePending(t, next)
	l.release(&a, 10, 0)
	require.True(t, <-next)
	requireUsage(t, l, 2, 20)
}

// TestInflightLimiter_Bytes: the bytes are bounded like the count; beyond the
// limit a holder below its share is admitted up to twice the limit, and the
// first request of a holder always.
func TestInflightLimiter_Bytes(t *testing.T) {
	l, waited := testInflightLimiter(1000, 100)
	ctx := context.Background()
	var a, b, c inflightHolder
	require.True(t, l.admit(ctx, nil, &a, 100, 0, transportTCP))
	require.True(t, l.admit(ctx, nil, &b, 10, 0, transportTCP), "the first request of b")
	require.True(t, l.admit(ctx, nil, &b, 50, 0, transportTCP), "below the share of b (50), within twice the limit")
	require.True(t, l.admit(ctx, nil, &c, 10, 0, transportTCP), "the first request of c")
	requireUsage(t, l, 4, 170)

	// c is below its share (33), but 210 would be more than twice the limit.
	next := admitAsync(ctx, l, nil, &c, 40)
	require.Equal(t, transportTCP, <-waited)
	requirePending(t, next)
	l.release(&a, 100, 0)
	require.True(t, <-next)
	requireUsage(t, l, 4, 110)
}

// TestInflightLimiter_Abandon: a request that stops waiting is not admitted,
// and its holder no longer counts for the fair share of the others.
func TestInflightLimiter_Abandon(t *testing.T) {
	l, waited := testInflightLimiter(1, 1<<40)
	var a inflightHolder
	require.True(t, l.admit(context.Background(), nil, &a, 1, 0, transportTCP))

	ctx, cancel := context.WithCancel(context.Background())
	got := admitAsync(ctx, l, nil, &a, 1)
	<-waited
	cancel()
	require.False(t, <-got)

	done := make(chan struct{})
	got = admitAsync(context.Background(), l, done, &a, 1)
	<-waited
	close(done)
	require.False(t, <-got)

	// A holder that only waited is gone with its wait.
	var b inflightHolder
	claim := requestClaim(1, 0)
	l.mu.Lock()
	l.countLocked(&b, claim, 1, true)
	require.Equal(t, 2, l.active)
	require.Equal(t, 2, l.loaded)
	l.mu.Unlock()
	l.abandon(&b, claim)
	require.Equal(t, 1, l.active)
	require.Equal(t, 1, l.loaded)
	require.Zero(t, l.waiters)
	requireUsage(t, l, 1, 1)
}

// TestInflightLimiter_Nil: without a limiter everything is admitted.
func TestInflightLimiter_Nil(t *testing.T) {
	var l *inflightLimiter
	var h inflightHolder
	require.True(t, l.admit(context.Background(), nil, &h, 1, 0, transportTCP))
	l.release(&h, 1, 0)
	n, b, _ := l.usage()
	require.Zero(t, n)
	require.Zero(t, b)

	var r *inflightRequests
	requireRequest(t, r, 1, 1, 0)
	r.release(1)
}

// requireRequest has r admit request reqID of size bytes, decoded.
func requireRequest(t *testing.T, r *inflightRequests, reqID uint32, size, audits int64) {
	t.Helper()
	c, ok := r.admit(context.Background(), nil, size, transportTCP)
	require.True(t, ok)
	require.True(t, r.decoded(context.Background(), nil, reqID, c, size, audits, transportTCP))
}

// TestInflightRequests_SameID: requests of a channel are released by their
// id; of requests with the same id the one with the least bytes first, and
// never one that is still decoded.
func TestInflightRequests_SameID(t *testing.T) {
	l, waited := testInflightLimiter(3, 1<<40)
	r := &inflightRequests{lim: l}
	ctx := context.Background()
	requireRequest(t, r, 7, 21, 0)
	requireRequest(t, r, 7, 10, 0)
	requireRequest(t, r, 8, 5, 0)
	requireUsage(t, l, 3, 36)

	// Waiting for room, given up.
	ended, cancel := context.WithCancel(ctx)
	got := make(chan bool, 1)
	go func() {
		_, ok := r.admit(ended, nil, 1, transportTCP)
		got <- ok
	}()
	<-waited
	cancel()
	require.False(t, <-got)

	r.release(9) // never admitted
	requireUsage(t, l, 3, 36)
	r.release(7)
	requireUsage(t, l, 2, 26)
	// Another one with this id is being decoded.
	c, ok := r.admit(ctx, nil, 1000, transportTCP)
	require.True(t, ok)
	r.release(7)
	requireUsage(t, l, 2, 1005)
	r.release(7) // answered already
	requireUsage(t, l, 2, 1005)
	require.True(t, r.decoded(ctx, nil, 7, c, 4, 0, transportTCP))
	requireUsage(t, l, 2, 9)
	r.release(7)
	r.release(8)
	requireUsage(t, l, 0, 0)
	require.Empty(t, r.ids)
}

// TestChannelBroker_InflightBackpressure: a channel over its share stops being
// read until a place is free; the requests it read and never handed on end
// with the channel.
func TestChannelBroker_InflightBackpressure(t *testing.T) {
	l, waited := testInflightLimiter(2, 1<<40)
	var other inflightHolder
	require.True(t, l.admit(context.Background(), nil, &other, 1, 0, transportTCP))
	require.True(t, l.admit(context.Background(), nil, &other, 1, 0, transportTCP))
	p := newBrokerPair(t, func(p *brokerPair) {
		p.w.inflight = &inflightRequests{lim: l}
		p.w.transport = transportWSS
	})

	// The first request of the channel is admitted, the second waits: two
	// holders share 2.
	_ = p.call(cwReadRequest())
	require.Eventually(t, func() bool { n, _, _ := l.usage(); return n == 3 }, 30*time.Second, time.Millisecond)
	_ = p.call(cwReadRequest())
	require.Equal(t, transportWSS, <-waited)
	// With one of the other holder's left the share is still 1; without
	// any the channel has the limit to itself.
	l.release(&other, 1, 0)
	l.release(&other, 1, 0)
	require.Eventually(t, func() bool { n, _, _ := l.usage(); return n == 2 }, 30*time.Second, time.Millisecond,
		"the second request was admitted when the other holder ended its requests")
	_ = p.call(cwReadRequest())
	require.Equal(t, transportWSS, <-waited)

	// Nothing handles the requests: one is in the hands of forward, one in
	// the queue, one waits. They all end with the channel.
	p.cancel()
	<-p.received
	requireUsage(t, l, 0, 0)
	require.Zero(t, l.waiters)
	require.Zero(t, l.active)
}

// TestChannelBroker_InflightWriterClosed: a request forward holds when the
// writer is closed ends as well.
func TestChannelBroker_InflightWriterClosed(t *testing.T) {
	l, _ := testInflightLimiter(10, 1<<40)
	p := newBrokerPair(t, func(p *brokerPair) { p.w.inflight = &inflightRequests{lim: l} })
	_ = p.call(cwReadRequest())
	require.Eventually(t, func() bool { n, _, _ := l.usage(); return n == 1 }, 30*time.Second, time.Millisecond)
	p.w.close()
	<-p.received
	requireUsage(t, l, 0, 0)
}

// TestChannelBroker_InflightFault: the fault answering a request that could
// not be decoded takes a place too, and may wait for it.
func TestChannelBroker_InflightFault(t *testing.T) {
	t.Parallel()
	l, waited := testInflightLimiter(1, 1<<40)
	var other inflightHolder
	require.True(t, l.admit(context.Background(), nil, &other, 1, 0, transportTCP))
	p := newBrokerPair(t, func(p *brokerPair) {
		p.w.inflight = &inflightRequests{lim: l}
		p.w.transport = transportTCP
	})
	_ = p.call(cwReadRequest())
	require.Eventually(t, func() bool { n, _, _ := l.usage(); return n == 2 }, 30*time.Second, time.Millisecond)

	// More null Variants than the decoder takes for the length of the
	// message (docs/encodings.md): answered with a fault.
	args := make([]*ua.Variant, 1<<20)
	for i := range args {
		args[i] = &ua.Variant{}
	}
	tooLarge := &ua.CallRequest{RequestHeader: &ua.RequestHeader{Timestamp: time.Now()}, MethodsToCall: []*ua.CallMethodRequest{{
		ObjectID: ua.NewNumericNodeID(0, id.Server), MethodID: ua.NewNumericNodeID(0, id.Server), InputArguments: args,
	}}}
	_ = p.call(tooLarge)
	require.Equal(t, transportTCP, <-waited)
	p.cancel()
	<-p.received
	requireUsage(t, l, 1, 1)
}

// TestVirtualChannel_Inflight: a request of a client of opc.https or
// opcua+uajson waits for a place among the requests of the server; one that
// gives up returns the slots it took.
func TestVirtualChannel_Inflight(t *testing.T) {
	l, waited := testInflightLimiter(1, 1<<40)
	var other inflightHolder
	require.True(t, l.admit(context.Background(), nil, &other, 1, 0, transportHTTPS))
	c := newVirtualChannel(nil, nil, 0, 4)
	c.lim = l
	a := requestClient{name: "192.0.2.1"}

	first, err := c.acquire(context.Background(), a, 7, 0, transportHTTPS)
	require.NoError(t, err, "the first request of a client")
	requireUsage(t, l, 2, 8)

	ctx, cancel := context.WithCancel(context.Background())
	type result struct {
		id  uint32
		err error
	}
	got := make(chan result, 1)
	go func() {
		id, err := c.acquire(ctx, a, 5, 0, transportUAJSON)
		got <- result{id, err}
	}()
	require.Equal(t, transportUAJSON, <-waited)
	cancel()
	r := <-got
	require.ErrorIs(t, r.err, errRequestEnded)
	require.Equal(t, 1, len(c.sessions.slots)+len(c.others.slots), "the slot of the request given up is free")
	require.Equal(t, 1, c.shares[a].users)

	go func() {
		id, err := c.acquire(context.Background(), a, 5, 0, transportUAJSON)
		got <- result{id, err}
	}()
	<-waited
	// The client's request ends: the next one is its first again.
	c.releaseShare(first)
	r = <-got
	require.NoError(t, r.err)
	requireUsage(t, l, 2, 6)

	c.releaseShare(r.id)
	l.release(&other, 1, 0)
	requireUsage(t, l, 0, 0)
	require.Empty(t, c.shares)
}

// TestInflight_BlockingWriterDoesNotStarveOthers: a client whose Writes a
// ValueWriter holds is held back at the limit of the server, and counted;
// another client is still served.
func TestInflight_BlockingWriterDoesNotStarveOthers(t *testing.T) {
	rec := &limitRecorder{}
	srv, err := New(EndPoint("localhost", 0), InsecureNoSecurity(), EnableAuthMode(ua.UserTokenTypeAnonymous),
		WithMaxRequestsInFlight(2), WithMetrics(rec))
	require.NoError(t, err)
	limited := make(chan struct{}, 1)
	rec.during = func() {
		select {
		case limited <- struct{}{}:
		default:
		}
	}
	ns := NewNodeNameSpace(srv, "urn:test:inflight")
	n := NewVariableNode(ua.NewStringNodeID(ns.ID(), "slow"), "slow", int32(1))
	rw := uint8(ua.AccessLevelTypeCurrentRead | ua.AccessLevelTypeCurrentWrite)
	require.NoError(t, n.SetAttribute(ua.AttributeIDAccessLevel, DataValueFromValue(rw)))
	require.NoError(t, n.SetAttribute(ua.AttributeIDUserAccessLevel, DataValueFromValue(rw)))
	ns.AddNode(n)
	release := make(chan struct{})
	n.SetValueWriter(func(ctx context.Context, _ *ValueWrite) ua.StatusCode {
		select {
		case <-release:
		case <-ctx.Done():
		}
		return ua.StatusOK
	})
	require.NoError(t, srv.Start(context.Background()))
	cleanup.Register(t, func() { _ = srv.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	connect := func() *opcua.Client {
		c, err := opcua.NewClient(srv.Endpoints()[0].EndpointURL, opcua.InsecureNoSecurity(),
			opcua.AutoReconnect(false), opcua.RequestTimeout(time.Minute))
		require.NoError(t, err)
		require.NoError(t, c.Connect(ctx))
		cleanup.Register(t, func() { _ = c.Close(context.Background()) })
		return c
	}
	slow, other := connect(), connect()

	written := make(chan ua.StatusCode, 3)
	for i := range 3 {
		go func() {
			st, err := slow.WriteValue(ctx, n.ID(), &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(int32(i))})
			if err != nil {
				st = ua.StatusBadUnexpectedError
			}
			written <- st
		}()
	}
	// Two Writes are in flight, the third waits for a place.
	select {
	case <-limited:
	case <-ctx.Done():
		t.Fatal("the third Write was not held back")
	}
	requireLimit(t, srv, rec, LimitRequestBackpressure, transportTCP, 1)
	u := srv.ResourceUsage()
	require.Equal(t, 2, u.RequestsInFlight)
	require.Positive(t, u.RequestBytesInFlight)

	// The other client is served: its first request is always admitted.
	_, err = other.Node(ua.NewNumericNodeID(0, id.ServerServerStatusState)).Value(ctx)
	require.NoError(t, err)

	close(release)
	for range 3 {
		require.Equal(t, ua.StatusOK, <-written)
	}
	require.Eventually(t, func() bool { return srv.ResourceUsage().RequestsInFlight == 0 }, 30*time.Second, time.Millisecond)
	require.Zero(t, srv.ResourceUsage().RequestBytesInFlight)
}
