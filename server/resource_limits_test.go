// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// limitRecorder is a ServerMetrics that records the calls of OnLimit.
type limitRecorder struct {
	mu   sync.Mutex
	hits map[LimitKind]map[string]int
	// during is called by OnLimit, if set.
	during func()
}

func (*limitRecorder) OnRequest(string)                     {}
func (*limitRecorder) OnResponse(string, time.Duration)     {}
func (*limitRecorder) OnError(string, time.Duration, error) {}

func (r *limitRecorder) OnLimit(kind LimitKind, transport string) {
	r.mu.Lock()
	if r.hits == nil {
		r.hits = map[LimitKind]map[string]int{}
	}
	if r.hits[kind] == nil {
		r.hits[kind] = map[string]int{}
	}
	r.hits[kind][transport]++
	during := r.during
	r.mu.Unlock()
	if during != nil {
		during()
	}
}

// count returns how often OnLimit was called with kind and transport.
func (r *limitRecorder) count(kind LimitKind, transport string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.hits[kind][transport]
}

// total returns how often OnLimit was called with kind.
func (r *limitRecorder) total(kind LimitKind) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, c := range r.hits[kind] {
		n += c
	}
	return n
}

// recordLimits has srv count its limits with a new recorder, which it
// returns. Call it before srv is started.
func recordLimits(srv *Server) *limitRecorder {
	r := &limitRecorder{}
	srv.limits = newLimitCounters(r, silentLogger())
	return r
}

// settleLimits waits until OnLimit was told the limits srv reached so far:
// it is told on a goroutine of its own (limitReports).
func settleLimits(t testing.TB, srv *Server) {
	t.Helper()
	settleReports(t, srv.limits.reports)
}

// settleReports waits until r made the calls that wait: no goroutine of it
// runs. A nil r has none.
func settleReports(t testing.TB, r *limitReports) {
	t.Helper()
	if r == nil {
		return
	}
	require.Eventually(t, func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		return !r.running
	}, time.Minute, time.Millisecond, "OnLimit calls that wait")
}

// requireLimit checks that kind was reached n times on transport, as OnLimit
// was told and as ResourceUsage counts it.
func requireLimit(t *testing.T, srv *Server, r *limitRecorder, kind LimitKind, transport string, n int) {
	t.Helper()
	settleLimits(t, srv)
	require.Equal(t, n, r.count(kind, transport), "OnLimit of %s on %q", kind, transport)
	require.Equal(t, uint64(r.total(kind)), srv.ResourceUsage().Rejected[kind], "counter of %s", kind)
}

// TestLimitCounters: every kind is counted and reported once per thing, a
// panicking OnLimit is recovered, and nil counters count nothing.
func TestLimitCounters(t *testing.T) {
	r := &limitRecorder{}
	l := newLimitCounters(r, silentLogger())
	for id := range numLimits {
		l.hit(id, "x", int(id)+1)
	}
	l.hit(limQueueOverflow, "", 0)
	settleReports(t, l.reports)
	counts := l.counts()
	require.Len(t, counts, int(numLimits))
	for id, kind := range limitKinds {
		require.Equal(t, uint64(id+1), counts[kind], kind)
		require.Equal(t, id+1, r.count(kind, "x"), kind)
	}

	r.during = func() { panic("boom") }
	l.hit(limQueueStarved, "", 2)
	require.Equal(t, uint64(int(limQueueStarved)+3), l.counts()[LimitQueueStarved], "counted although OnLimit panicked")
	settleReports(t, l.reports)
	require.Equal(t, 2, r.count(LimitQueueStarved, ""), "both calls made although the first panicked")

	var none *limitCounters
	none.hit(limQueueStarved, "", 1)
	require.Zero(t, none.counts()[LimitQueueStarved])
	(*Server)(nil).limitHit(limQueueStarved, "", 1)

	require.Equal(t, transportTCP, transportOf(context.Background()))
	require.Equal(t, transportWSS, transportOf(withTransport(context.Background(), transportWSS)))
}

// TestServerMetrics_WithoutOnLimit: a ServerMetrics that does not implement
// ResourceMetrics is used as before, and the limits are counted all the same.
func TestServerMetrics_WithoutOnLimit(t *testing.T) {
	m := &captureServerMetrics{}
	srv, newSession := limitServer(t, WithMaxSessions(1), WithMetrics(m))
	require.Nil(t, srv.limits.reports)
	require.Zero(t, srv.LimitReportsDropped())
	_, err := newSession()
	require.NoError(t, err)
	_, err = newSession()
	require.ErrorIs(t, err, ua.StatusBadTooManySessions)
	require.Equal(t, uint64(1), srv.ResourceUsage().Rejected[LimitSessionRejected])
}

// TestResourceUsage: the gauges of a running server.
func TestResourceUsage(t *testing.T) {
	r := &limitRecorder{}
	s, url, c, _ := startUAJSONServer(t, InsecureNoSecurity(), WithMetrics(r))

	u := s.ResourceUsage()
	require.Zero(t, u.Sessions)
	require.Len(t, u.Rejected, int(numLimits))

	sessions := &SessionService{srv: s}
	create := func() *ua.RequestHeader {
		resp, err := sessions.CreateSession(context.Background(), scNone(), &ua.CreateSessionRequest{
			RequestHeader: reqHeader(), EndpointURL: "opc.tcp://localhost:4840",
			RequestedSessionTimeout: 60000, ClientNonce: make([]byte, 32),
		}, 1)
		require.NoError(t, err)
		h := reqHeader()
		h.AuthenticationToken = resp.(*ua.CreateSessionResponse).AuthenticationToken
		return h
	}
	active, idle, gone := create(), create(), create()
	for _, h := range []*ua.RequestHeader{active, gone} {
		s.sb.peek(h.AuthenticationToken).activated.Store(true)
	}
	sub, err := createSubscription(s, active)
	require.NoError(t, err)
	_, err = createSubscription(s, gone)
	require.NoError(t, err)
	require.NoError(t, s.sb.Close(gone.AuthenticationToken))
	node := ua.NewNumericNodeID(0, id.ServerServerStatusCurrentTime)
	require.Equal(t, []ua.StatusCode{ua.StatusOK, ua.StatusOK}, createItemsN(t, s, active, sub, node, 2))
	s.queuePublishRequest(s.sb.peek(active.AuthenticationToken), testPubReq(1))
	_, _ = browseCP(t, s.view, active)
	s.historyCPs.bind(active.AuthenticationToken.String(), []byte("cp"))

	u = s.ResourceUsage()
	require.Equal(t, 2, u.Sessions)
	require.Equal(t, 1, u.UnactivatedSessions)
	require.Equal(t, 1, u.QueuedPublishRequests)
	require.Equal(t, 2, u.Subscriptions)
	require.Equal(t, 1, u.OrphanedSubscriptions)
	require.Equal(t, 2, u.MonitoredItems)
	require.Equal(t, 1, u.BrowseContinuationPoints)
	require.Zero(t, u.QueryContinuationPoints)
	require.Equal(t, 1, u.HistoryContinuationPoints)
	_ = idle

	// A secure channel and an HTTPS connection.
	_, _, err = openChannel(t, "opc.tcp://"+s.l.Addr().String())
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, postBody(t, c, url, encodeRequest(t, &ua.GetEndpointsRequest{RequestHeader: &ua.RequestHeader{Timestamp: time.Now()}})))
	require.Eventually(t, func() bool {
		u := s.ResourceUsage()
		return u.SecureChannels == 1 && u.HTTPSConnections == 1
	}, 10*time.Second, 5*time.Millisecond)
	require.Zero(t, s.ResourceUsage().UAJSONConnections)

	// The rest of the subscriptions goes with its session.
	_, err = s.SubscriptionService.DeleteSubscriptions(context.Background(), scNone(), &ua.DeleteSubscriptionsRequest{
		RequestHeader: active, SubscriptionIDs: []uint32{sub},
	}, 2)
	require.NoError(t, err)
	require.Equal(t, 1, s.ResourceUsage().Subscriptions)

	// Before Start the server has none of the services.
	fresh, err := New(InsecureNoSecurity())
	require.NoError(t, err)
	require.Zero(t, fresh.ResourceUsage().Subscriptions)
}

// encodeRequest encodes req as a UA Binary service message.
func encodeRequest(t *testing.T, req ua.Request) []byte {
	t.Helper()
	b, err := uasc.EncodeServiceMessage(req)
	require.NoError(t, err)
	return b
}

// TestResourceUsage_Concurrent reads ResourceUsage while sessions,
// subscriptions and limits come and go (go test -race), also from OnLimit.
func TestResourceUsage_Concurrent(t *testing.T) {
	r := &limitRecorder{}
	srv, newSession := limitServer(t, WithMaxSessions(4), WithMaxSubscriptionsPerSession(1), WithMetrics(r))
	r.during = func() { _ = srv.ResourceUsage() }
	stop := make(chan struct{})
	var readers sync.WaitGroup
	for range 4 {
		readers.Add(1)
		go func() {
			defer readers.Done()
			for {
				select {
				case <-stop:
					return
				default:
					u := srv.ResourceUsage()
					assert.LessOrEqual(t, u.Sessions, 4)
				}
			}
		}()
	}
	var writers sync.WaitGroup
	for range 4 {
		writers.Add(1)
		go func() {
			defer writers.Done()
			for range 20 {
				h, err := newSession()
				if err != nil {
					assert.ErrorIs(t, err, ua.StatusBadTooManySessions)
					continue
				}
				_, err = createSubscription(srv, h)
				assert.NoError(t, err)
				_, err = createSubscription(srv, h)
				assert.ErrorIs(t, err, ua.StatusBadTooManySubscriptions)
				assert.NoError(t, srv.sb.Close(h.AuthenticationToken))
			}
		}()
	}
	writers.Wait()
	close(stop)
	readers.Wait()
	u := srv.ResourceUsage()
	require.Equal(t, uint64(80), u.Rejected[LimitSubscriptionRejected]+u.Rejected[LimitSessionRejected])
	require.Equal(t, int(u.Rejected[LimitSubscriptionRejected]), u.OrphanedSubscriptions)
}

// TestOnLimit_ResourceUsage: OnLimit may call ResourceUsage where the limits
// of the queues are reached, with the locks of a subscription held.
func TestOnLimit_ResourceUsage(t *testing.T) {
	srv := newTestServer()
	r := recordLimits(srv)
	usages := 0
	r.during = func() {
		_ = srv.ResourceUsage()
		usages++
	}
	_, sub, _ := newTestSubscription(srv)
	item := &MonitoredItem{Sub: sub, queueSize: 2, discardOldest: true, evQueueSize: 2, evDiscardOldest: true}
	srv.MonitoredItemService.Mu.Lock()
	for i := range 3 {
		item.enqueue(&ua.MonitoredItemNotification{Value: DataValueFromValue(int32(i))})
	}
	srv.MonitoredItemService.Mu.Unlock()
	for range 3 {
		sub.queueEvent(item, &ua.EventFieldList{}, false, &BaseEvent{})
	}
	// The events an application sends on EventNotifyChannel.
	for range maxEventQueueSize + 1 {
		sub.queueLooseEvent(&ua.EventFieldList{})
	}
	for i := range sub.Session.retransmission.size() + 1 {
		sendSeqs(sub, uint32(i+1))
	}
	requireLimit(t, srv, r, LimitQueueOverflow, "", 3)
	requireLimit(t, srv, r, LimitRetransmissionDiscarded, "", 1)
	require.Equal(t, 4, usages)
}
