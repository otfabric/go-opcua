// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
	"github.com/stretchr/testify/require"
)

// openFromSources opens total handles with open, for administrators of as
// many sources as their share takes, and returns their sessions.
func openFromSources(t *testing.T, s *Server, total int, open func(context.Context) ua.StatusCode) []*session {
	t.Helper()
	share := fileHandlesPerSource(0, total)
	require.Less(t, share, total)
	var sessions []*session
	for n := 0; n < total; n += share {
		ctx, sess := adminCtx(s)
		sess.source, sessions = fmt.Sprint("source ", n), append(sessions, sess)
		for range share {
			require.Equal(t, ua.StatusOK, open(ctx))
		}
		if n == 0 {
			require.Equal(t, ua.StatusBadTooManyOperations, open(ctx), "the share of the source")
			require.EqualValues(t, 1, s.ResourceUsage().Rejected[LimitFileHandleSourceRefused])
		}
	}
	return sessions
}

// TestWorkShare: a quarter of the total, or what one session may have up to
// half of it; a small total has no share.
func TestWorkShare(t *testing.T) {
	for _, c := range []struct{ total, perSession, want int64 }{
		{1, 64, 1}, {7, 64, 7}, {8, 64, 4}, {9, 64, 5}, {8, 1, 2}, {10, 64, 5},
		{100, 30, 30}, {100, 64, 50}, {1024, 64, 256}, {100000, 20000, 25000}, {1 << 40, 0, 1 << 38},
	} {
		require.Equal(t, c.want, workShare(c.total, c.perSession), "%+v", c)
	}
	var c serverConfig
	require.Equal(t, 256, c.subscriptionsPerSourceLimit())
	require.Equal(t, 25000, c.monitoredItemsPerSourceLimit())
	require.Equal(t, int64(32<<20), c.continuationPointBytesPerSource())
	require.Equal(t, int64(768<<20), c.queuedBytesPerSource())
	require.Equal(t, 8, fileHandlesPerSource(0, defaultFileMaxHandles))
	require.Equal(t, 3, fileHandlesPerSource(-1, 3))
	require.Equal(t, 5, fileHandlesPerSource(5, 32))
	require.Equal(t, 32, fileHandlesPerSource(100, 32))
}

// TestWorkShareOptions: a share is at least 1, and one of the total or more
// lifts it.
func TestWorkShareOptions(t *testing.T) {
	for _, n := range []int{0, -1} {
		for name, o := range map[string]Option{
			"subscriptions": WithMaxSubscriptionsPerSource(n), "items": WithMaxMonitoredItemsPerSource(n),
			"continuation points": WithMaxContinuationPointBytesPerSource(n), "queues": WithMaxQueuedBytesPerSource(int64(n)),
		} {
			require.Error(t, o(&serverConfig{}), "%s %d", name, n)
		}
	}
	set := func(n int) *serverConfig {
		c := &serverConfig{}
		for _, o := range []Option{WithMaxSubscriptions(100), WithMaxMonitoredItems(100), WithMaxContinuationPointBytes(100), WithMaxQueuedBytes(100),
			WithMaxSubscriptionsPerSource(n), WithMaxMonitoredItemsPerSource(n), WithMaxContinuationPointBytesPerSource(n), WithMaxQueuedBytesPerSource(int64(n))} {
			require.NoError(t, o(c))
		}
		return c
	}
	for n, want := range map[int]int{1: 1, 99: 99, 100: 100, 1000: 100} {
		c := set(n)
		require.Equal(t, want, c.subscriptionsPerSourceLimit())
		require.Equal(t, want, c.monitoredItemsPerSourceLimit())
		require.Equal(t, int64(want), c.continuationPointBytesPerSource())
		require.Equal(t, int64(want), c.queuedBytesPerSource())
	}
	require.Equal(t, int64(99), newServerQueuePool(set(99)).sourceLimit)
	require.Zero(t, newServerQueuePool(set(100)).sourceLimit, "lifted")
}

// TestSourceShare_Subscriptions: the clients of one source keep their share
// of the subscriptions, those of sessions that ended included, and a client
// of another source can still subscribe.
func TestSourceShare_Subscriptions(t *testing.T) {
	r := &limitRecorder{}
	srv, v4, v6 := twoSources(t, WithMaxSubscriptions(16), WithMaxSubscriptionsPerSession(4), WithMetrics(r))
	session := func(endpoint string) (*uasc.SecureChannel, *ua.NodeID) {
		_, sc, err := openChannel(t, endpoint)
		require.NoError(t, err)
		tok, err := createSession(sc, endpoint)
		require.NoError(t, err)
		require.NoError(t, activateSession(sc, tok))
		return sc, tok
	}
	subscribe := func(sc *uasc.SecureChannel, tok *ua.NodeID) error {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		return sc.SendRequest(ctx, &ua.CreateSubscriptionRequest{
			RequestHeader: &ua.RequestHeader{Timestamp: time.Now()}, RequestedPublishingInterval: 1000, RequestedLifetimeCount: 3000, RequestedMaxKeepAliveCount: 10,
		}, tok, func(ua.Response) error { return nil })
	}

	// Session after session of one source, each closed without its
	// subscriptions.
	held, refused := 0, 0
	for range 4 {
		sc, tok := session(v4)
		for range 4 {
			if err := subscribe(sc, tok); err != nil {
				require.ErrorIs(t, err, ua.StatusBadTooManySubscriptions)
				refused++
				continue
			}
			held++
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		require.NoError(t, sc.SendRequest(ctx, &ua.CloseSessionRequest{RequestHeader: &ua.RequestHeader{Timestamp: time.Now()}}, tok, func(ua.Response) error { return nil }))
		cancel()
	}
	require.Equal(t, 4, held, "the share of a source of 16 subscriptions")
	requireLimit(t, srv, r, LimitSubscriptionSourceRefused, "", refused)
	require.Zero(t, r.total(LimitSubscriptionRejected))
	require.Equal(t, 4, srv.ResourceUsage().OrphanedSubscriptions)

	sc, tok := session(v6)
	require.NoError(t, subscribe(sc, tok), "a client of another source")
}

// shareSessions returns a server with opts and a function that creates an
// activated session of the user alice from a source.
func shareSessions(t *testing.T, opts ...Option) (*Server, *limitRecorder, func(source string) (*session, *ua.RequestHeader)) {
	t.Helper()
	r := &limitRecorder{}
	srv, err := New(append([]Option{InsecureNoSecurity(), WithMetrics(r)}, opts...)...)
	require.NoError(t, err)
	cleanup.Register(t, func() { srv.SubscriptionService.deleteAll(); _ = srv.Close() })
	srv.initHandlers()
	return srv, r, func(source string) (*session, *ua.RequestHeader) {
		sess, hdr := activatedSession(t, srv)
		sess.source = source
		asAlice(sess)
		return sess, hdr
	}
}

func transferTo(t *testing.T, srv *Server, hdr *ua.RequestHeader, ids ...uint32) []ua.StatusCode {
	t.Helper()
	resp, err := srv.SubscriptionService.TransferSubscriptions(context.Background(), scNone(), &ua.TransferSubscriptionsRequest{RequestHeader: hdr, SubscriptionIDs: ids}, 1)
	require.NoError(t, err)
	var st []ua.StatusCode
	for _, r := range resp.(*ua.TransferSubscriptionsResponse).Results {
		st = append(st, r.StatusCode)
	}
	return st
}

// TestSourceShare_SubscriptionPlaces: a subscription gives its place back when
// it is deleted, when its lifetime expires and when the server closes, and a
// transfer to a session of another source moves its place.
func TestSourceShare_SubscriptionPlaces(t *testing.T) {
	srv, r, newSession := shareSessions(t, WithMaxSubscriptions(100), WithMaxSubscriptionsPerSource(2))
	_, a := newSession("A")
	_, a2 := newSession("A")
	_, b := newSession("B")
	full := func(h *ua.RequestHeader) {
		t.Helper()
		_, err := createSubscription(srv, h)
		require.ErrorIs(t, err, ua.StatusBadTooManySubscriptions)
	}
	s1, err := createSubscription(srv, a)
	require.NoError(t, err)
	s2, err := createSubscription(srv, a2)
	require.NoError(t, err)
	full(a)

	// Within the source a transfer takes no place; to another it does.
	require.Equal(t, []ua.StatusCode{ua.StatusOK}, transferTo(t, srv, a, s2))
	full(a)
	require.Equal(t, []ua.StatusCode{ua.StatusOK}, transferTo(t, srv, b, s1))
	s3, err := createSubscription(srv, a)
	require.NoError(t, err, "the place moved with the subscription")
	_, err = createSubscription(srv, b)
	require.NoError(t, err)
	full(b)
	require.Equal(t, []ua.StatusCode{ua.StatusBadTooManySubscriptions}, transferTo(t, srv, b, s2), "the other source has no place")
	requireLimit(t, srv, r, LimitSubscriptionSourceRefused, "", 4)

	// Deleted.
	srv.SubscriptionService.DeleteSubscription(s3)
	s4, err := createSubscription(srv, a)
	require.NoError(t, err)
	full(a)
	// Expired: run ends and deletes it.
	srv.SubscriptionService.Mu.Lock()
	sub := srv.SubscriptionService.Subs[s4]
	srv.SubscriptionService.Mu.Unlock()
	sub.Update(&ua.ModifySubscriptionRequest{RequestedPublishingInterval: 1, RequestedLifetimeCount: 1, RequestedMaxKeepAliveCount: 1})
	sub.ModifyChannel <- nil
	require.Eventually(t, func() bool {
		_, err := createSubscription(srv, a)
		return err == nil
	}, 30*time.Second, 5*time.Millisecond)

	// Closed.
	srv.SubscriptionService.deleteAll()
	srv.SubscriptionService.reopen()
	require.Empty(t, srv.qpool.sources)
	for range 2 {
		_, err = createSubscription(srv, a)
		require.NoError(t, err)
	}
	full(a)
}

// TestSourceShare_MonitoredItems: the items of all subscriptions of a source
// count, those of a session that ended too; the items beyond the share are
// refused, another source has its own, and a subscription whose items do not
// fit is not transferred.
func TestSourceShare_MonitoredItems(t *testing.T) {
	srv, r, newSession := shareSessions(t, WithMaxMonitoredItems(100), WithMaxMonitoredItemsPerSource(3))
	node := ua.NewNumericNodeID(0, id.ServerServerStatusState)
	sa, a := newSession("A")
	_, a2 := newSession("A")
	_, b := newSession("B")
	s1, err := createSubscription(srv, a)
	require.NoError(t, err)
	s2, err := createSubscription(srv, a2)
	require.NoError(t, err)
	s3, err := createSubscription(srv, b)
	require.NoError(t, err)

	ok, full := ua.StatusOK, ua.StatusBadTooManyMonitoredItems
	require.Equal(t, []ua.StatusCode{ok, ok}, createItemsN(t, srv, a, s1, node, 2))
	require.NoError(t, srv.sb.Close(sa.AuthTokenID))
	require.Equal(t, []ua.StatusCode{ok, full, full}, createItemsN(t, srv, a2, s2, node, 3))
	requireLimit(t, srv, r, LimitMonitoredItemSourceRefused, "", 2)
	require.Zero(t, r.total(LimitMonitoredItemRejected))
	require.Equal(t, []ua.StatusCode{ok, ok}, createItemsN(t, srv, b, s3, node, 2))

	require.Equal(t, []ua.StatusCode{ua.StatusBadTooManySubscriptions, ok}, transferTo(t, srv, b, s1, s2), "2 + 2 items, then 2 + 1")
	requireLimit(t, srv, r, LimitSubscriptionSourceRefused, "", 1)
	require.Equal(t, []ua.StatusCode{full}, createItemsN(t, srv, b, s3, node, 1))

	srv.SubscriptionService.DeleteSubscription(s1)
	s4, err := createSubscription(srv, a2)
	require.NoError(t, err)
	require.Equal(t, []ua.StatusCode{ok, ok, ok, full}, createItemsN(t, srv, a2, s4, node, 4))
}

// TestSourceShare_QueuedBytes: the memory of the subscriptions of a source has
// a share: used up, its requests are refused and its messages are smaller,
// those of another source are not; a transfer moves what is held, and
// everything is given back.
func TestSourceShare_QueuedBytes(t *testing.T) {
	srv, r, newSession := shareSessions(t, WithMaxQueuedBytes(1<<30), WithMaxSubscriptions(16), WithMaxQueuedBytesPerSource(1<<20))
	node := ua.NewNumericNodeID(0, id.ServerServerStatusState)
	_, a := newSession("A")
	_, b := newSession("B")
	create := func(h *ua.RequestHeader) (uint32, *Subscription) {
		sid, err := createSubscription(srv, h)
		require.NoError(t, err)
		srv.SubscriptionService.Mu.Lock()
		defer srv.SubscriptionService.Mu.Unlock()
		return sid, srv.SubscriptionService.Subs[sid]
	}
	s1, sub := create(a)
	s2, other := create(b)
	full := srv.qpool.floor + 1<<20
	require.True(t, sub.poolFits(full))
	require.False(t, sub.poolFits(full+1), "its floor and the share")
	require.True(t, sub.poolFits(-1))
	sub.poolCharge(full)
	defer sub.poolCharge(-full)
	require.True(t, sub.poolUsedUp())
	require.False(t, other.poolUsedUp())
	require.False(t, srv.qpool.usedUp())
	require.Equal(t, pressureMessageBytes, sub.messageLimits(sub.Session, scNone()).total)
	require.Greater(t, other.messageLimits(other.Session, scNone()).total, pressureMessageBytes)

	_, err := createSubscription(srv, a)
	require.ErrorIs(t, err, ua.StatusBadOutOfMemory)
	require.Equal(t, []ua.StatusCode{ua.StatusBadOutOfMemory, ua.StatusBadOutOfMemory}, createItemsN(t, srv, a, s1, node, 2))
	require.Equal(t, []ua.StatusCode{ua.StatusOK}, createItemsN(t, srv, b, s2, node, 1))
	require.Equal(t, []ua.StatusCode{ua.StatusBadOutOfMemory}, transferTo(t, srv, a, s2))
	requireLimit(t, srv, r, LimitAdmissionSourceRefused, "", 4)
	require.Zero(t, r.total(LimitAdmissionRejected))

	require.Equal(t, []ua.StatusCode{ua.StatusOK}, transferTo(t, srv, b, s1))
	require.True(t, srv.qpool.sourceUsedUp("B"))
	require.False(t, srv.qpool.sourceUsedUp("A"))
	_, err = createSubscription(srv, a)
	require.NoError(t, err)

	sub.poolCharge(-full)
	require.False(t, srv.qpool.sourceUsedUp("B"))
	require.Zero(t, srv.qpool.sources["B"].shared.Load())
	sub.poolCharge(full)
	srv.SubscriptionService.deleteAll()
	require.Empty(t, srv.qpool.sources)
	require.False(t, (*queuePool)(nil).sourceUsedUp("B"))
	NewSubscription().poolJoin(nil) // without a server
}

// TestSourceShare_Triggering: a SetTriggering that adds links is refused as
// well while the source has used up its memory.
func TestSourceShare_Triggering(t *testing.T) {
	tt, _ := newTriggeringTest(t, 2, 0)
	sub := tt.sub
	tt.srv.qpool = newQueuePool(1<<30, 16)
	tt.srv.qpool.sourceLimit = 1000
	sub.poolJoin(sub.Session)
	sub.poolCharge(tt.srv.qpool.floor + 1000)
	requireTriggeringRefused(t, tt.set(tt.items[0], tt.items[1:], nil), ua.StatusBadOutOfMemory)
	require.EqualValues(t, 1, tt.srv.ResourceUsage().Rejected[LimitAdmissionSourceRefused])
}

// TestSourceShare_ContinuationPoints: the bytes of the points of the sessions
// of a source are bounded together, and given back.
func TestSourceShare_ContinuationPoints(t *testing.T) {
	mem := &cpMemory{}
	c := newCPStore[int]()
	begin := func(owner, source string) *cpRequest[int] {
		return c.begin(owner, 10).bounded(mem, 100, 200).ofSource(source, 120)
	}
	q := begin("a", "A")
	_, ok := q.store(1, 100)
	require.True(t, ok)
	_, ok = q.store(2, 10)
	require.False(t, ok)
	require.Equal(t, limContinuationPointRejected, q.refusal(), "the session")
	q = begin("b", "A")
	tok, ok := q.store(3, 20)
	require.True(t, ok)
	_, ok = q.store(4, 1)
	require.False(t, ok)
	require.Equal(t, limContinuationPointSourceRefused, q.refusal())

	other := begin("c", "B")
	_, ok = other.store(5, 80)
	require.True(t, ok, "another source")
	_, ok = begin("d", "B").store(6, 1)
	require.False(t, ok, "in all")

	// A point that goes on is never refused, and keeps the count.
	q = begin("b", "A")
	_, ok = q.take(tok)
	require.True(t, ok)
	q.settle()
	q.storeNext(3, 15)
	q.done()
	require.Equal(t, map[string]int64{"A": 115, "B": 80}, mem.bySource)
	for _, owner := range []string{"a", "b", "c"} {
		c.releaseSession(owner)
	}
	require.Empty(t, mem.bySource)
	require.Zero(t, mem.usedBytes())
}

// TestBrowse_SourceShare: Browse counts the points for the source of the
// session.
func TestBrowse_SourceShare(t *testing.T) {
	srv := newTestServer()
	r := recordLimits(srv)
	svc := &ViewService{srv: srv}
	srv.view = svc
	node := wideFolder(srv, 1000)
	srv.cfg.maxContinuationPointBytesPerSource = 1000 * int(referenceBytes+32)
	results := map[string][]ua.StatusCode{}
	for _, source := range []string{"A", "A", "B"} {
		sess, hdr := activatedSession(t, srv)
		sess.source = source
		resp, err := svc.Browse(context.Background(), nil, browseWide(hdr, node, 1), 1)
		require.NoError(t, err)
		results[source] = append(results[source], resp.(*ua.BrowseResponse).Results[0].StatusCode)
	}
	require.Equal(t, map[string][]ua.StatusCode{"A": {ua.StatusOK, ua.StatusBadNoContinuationPoints}, "B": {ua.StatusOK}}, results)
	requireLimit(t, srv, r, LimitContinuationPointSourceRefused, "", 1)
}

// TestSourceOfAddresses: two clients of one address, or of one IPv6 /64, are
// one source.
func TestSourceOfAddresses(t *testing.T) {
	require.Empty(t, sourceOf(nil))
	a := netip.MustParseAddr("192.0.2.1")
	require.Equal(t, sourceOfString(netip.AddrPortFrom(a, 1).String()), sourceOfString(netip.AddrPortFrom(a, 2).String()))
	require.Equal(t, sourceOfString("[2001:db8::1]:1"), sourceOfString("[2001:db8::2]:1"))
}
