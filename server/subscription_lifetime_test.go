// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"math"
	"testing"
	"testing/synctest"
	"time"

	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uamethod"
	"github.com/stretchr/testify/require"
)

const hourMS = 3_600_000.0

// TestWithMaxSubscriptionLifetime: the default of one hour, zero and
// negative values select it, a value below three of the fastest publishing
// intervals is raised to them.
func TestWithMaxSubscriptionLifetime(t *testing.T) {
	require.Equal(t, hourMS, (&serverConfig{}).subscriptionLifetimeLimit(), "default")
	for _, c := range []struct {
		d    time.Duration
		want float64
	}{
		{0, hourMS},
		{-time.Second, hourMS},
		{2 * time.Hour, 2 * hourMS},
		{1500 * time.Microsecond * 1000, 1500},
		{30 * time.Millisecond, 30},
		{time.Millisecond, 30},
		{time.Nanosecond, 30},
	} {
		cfg := &serverConfig{}
		require.NoError(t, WithMaxSubscriptionLifetime(c.d)(cfg))
		require.Equal(t, c.want, cfg.subscriptionLifetimeLimit(), "%v", c.d)
	}
}

// requireRevision checks the relations every revision keeps: "The lifetime
// of the Subscription shall be a minimum of three times the keep-alive
// interval negotiated by the Server" (Part 4 §5.14.2.2), the clamps, and the
// lifetime within the limit.
func requireRevision(t *testing.T, pi float64, life, ka uint32, limit float64, msg string) {
	t.Helper()
	require.GreaterOrEqual(t, life, 3*ka, msg)
	require.GreaterOrEqual(t, ka, minKeepAliveCount, msg)
	require.LessOrEqual(t, ka, maxKeepAliveCount, msg)
	require.GreaterOrEqual(t, life, minLifetimeCount, msg)
	require.LessOrEqual(t, life, maxLifetimeCount, msg)
	require.GreaterOrEqual(t, pi, minPublishingIntervalMS, msg)
	require.LessOrEqual(t, pi, maxPublishingIntervalMS, msg)
	require.LessOrEqual(t, float64(life)*pi, limit, msg)
}

// TestReviseSubscriptionParams_Lifetime: the revision of the parameters to
// the maximum lifetime. The lifetime count is lowered first, the keep-alive
// count when three of it no longer fit, the publishing interval when not
// even the smallest counts fit.
func TestReviseSubscriptionParams_Lifetime(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name             string
		pi               float64
		life, ka         uint32
		limit            float64
		wantPI           float64
		wantLife, wantKA uint32
	}{
		{"within", 1000, 600, 10, hourMS, 1000, 600, 10},
		{"at the limit", 1000, 3600, 10, hourMS, 1000, 3600, 10},
		{"over the limit", 1000, 3601, 10, hourMS, 1000, 3600, 10},
		{"largest counts", 1000, math.MaxUint32, math.MaxUint32, hourMS, 1000, 3600, 1200},
		{"keep-alive lowered", 60_000, 3000, 1000, hourMS, 60_000, 60, 20},
		{"keep-alive raises the lifetime within the limit", 100, 5, 5, hourMS, 100, 15, 5},
		{"keep-alive lowered, lifetime raised to three of it", 1000, 3, 5000, hourMS, 1000, 3600, 1200},
		{"longest interval that fits", 1_200_000, 100, 10, hourMS, 1_200_000, 3, 1},
		{"interval lowered", hourMS, 100, 10, hourMS, 1_200_000, 3, 1},
		{"interval lowered to whole milliseconds", 30_000, 3, 1, 1000, 333, 3, 1},
		{"smallest limit", 1000, 1000, 1000, 30, minPublishingIntervalMS, 3, 1},
		{"zero requests", 0, 0, 0, hourMS, minPublishingIntervalMS, 3, 1},
		// 3.6e6/pi rounds up to 65, which takes a little longer than the limit.
		{"rounded quotient", 55384.61538461539, 1000, 1, hourMS, 55384.61538461539, 64, 1},
		{"no limit", hourMS, math.MaxUint32, math.MaxUint32, noLifetimeLimit, hourMS, maxLifetimeCount, maxKeepAliveCount},
		{"configured above the clamps", hourMS, math.MaxUint32, 10, 1e12, hourMS, maxLifetimeCount, 10},
	} {
		pi, life, ka := reviseSubscriptionParams(c.pi, c.life, c.ka, c.limit)
		require.Equal(t, c.wantPI, pi, c.name)
		require.Equal(t, c.wantLife, life, c.name)
		require.Equal(t, c.wantKA, ka, c.name)
		requireRevision(t, pi, life, ka, c.limit, c.name)
	}

	// The relations hold for any request.
	intervals := []float64{math.NaN(), -1, 0, 1, 10, 33.3, 100, 999.9, 1000, 55384.61538461539, 59_999, 600_000, 1_199_999.5, 1_200_001, hourMS, math.Inf(1)}
	counts := []uint32{0, 1, 2, 3, 4, 10, 1199, 1200, 1201, 3599, 3600, 3601, 10_000, 100_000, math.MaxUint32}
	limits := []float64{30, 31, 1000, 59_999.9, hourMS, 24 * hourMS, 1e12, noLifetimeLimit}
	for _, limit := range limits {
		for _, rpi := range intervals {
			for _, rl := range counts {
				for _, rk := range counts {
					pi, life, ka := reviseSubscriptionParams(rpi, rl, rk, limit)
					requireRevision(t, pi, life, ka, limit, "")
				}
			}
		}
	}
}

// lifetimeServer is a test server with a session and the given maximum
// lifetime of a subscription.
func lifetimeServer(t *testing.T, d time.Duration) (*Server, *session, *ua.RequestHeader) {
	t.Helper()
	srv := newTestServer()
	require.NoError(t, WithMaxSubscriptionLifetime(d)(srv.cfg))
	sess := srv.sb.NewSession()
	sess.activated.Store(true)
	return srv, sess, &ua.RequestHeader{RequestHandle: 1, AuthenticationToken: sess.AuthTokenID}
}

func createSub(t *testing.T, srv *Server, hdr *ua.RequestHeader, pi float64, life, ka uint32) *ua.CreateSubscriptionResponse {
	t.Helper()
	resp, err := srv.SubscriptionService.CreateSubscription(context.Background(), scNone(), &ua.CreateSubscriptionRequest{
		RequestHeader: hdr, RequestedPublishingInterval: pi, RequestedLifetimeCount: life, RequestedMaxKeepAliveCount: ka,
	}, 1)
	require.NoError(t, err)
	cr := resp.(*ua.CreateSubscriptionResponse)
	cleanup.Register(t, func() { srv.SubscriptionService.DeleteSubscription(cr.SubscriptionID) })
	return cr
}

func modifySub(t *testing.T, srv *Server, hdr *ua.RequestHeader, id uint32, pi float64, life, ka uint32) *ua.ModifySubscriptionResponse {
	t.Helper()
	resp, err := srv.SubscriptionService.ModifySubscription(context.Background(), nil, &ua.ModifySubscriptionRequest{
		RequestHeader: hdr, SubscriptionID: id, RequestedPublishingInterval: pi, RequestedLifetimeCount: life, RequestedMaxKeepAliveCount: ka,
	}, 1)
	require.NoError(t, err)
	mr := resp.(*ua.ModifySubscriptionResponse)
	require.Equal(t, ua.StatusOK, mr.ResponseHeader.ServiceResult)
	return mr
}

// TestCreateModifySubscription_MaxLifetime: CreateSubscription and
// ModifySubscription revise to the maximum lifetime, and the subscription
// keeps the numbers it returned.
func TestCreateModifySubscription_MaxLifetime(t *testing.T) {
	srv, _, hdr := lifetimeServer(t, 0)
	cr := createSub(t, srv, hdr, 1000, 100_000, 10)
	require.Equal(t, 1000.0, cr.RevisedPublishingInterval)
	require.Equal(t, uint32(3600), cr.RevisedLifetimeCount, "one hour by default")
	require.Equal(t, uint32(10), cr.RevisedMaxKeepAliveCount)

	sub := srv.SubscriptionService.Subs[cr.SubscriptionID]
	mr := modifySub(t, srv, hdr, cr.SubscriptionID, hourMS, 100, 10)
	require.Equal(t, 1_200_000.0, mr.RevisedPublishingInterval)
	require.Equal(t, uint32(3), mr.RevisedLifetimeCount)
	require.Equal(t, uint32(1), mr.RevisedMaxKeepAliveCount)
	interval, keepAlive, lifetime := sub.timing()
	require.Equal(t, 20*time.Minute, interval)
	require.Equal(t, 1, keepAlive)
	require.Equal(t, 3, lifetime)

	srv, _, hdr = lifetimeServer(t, 10*time.Second)
	cr = createSub(t, srv, hdr, 100, 1000, 50)
	require.Equal(t, uint32(100), cr.RevisedLifetimeCount)
	require.Equal(t, uint32(33), cr.RevisedMaxKeepAliveCount)
	mr = modifySub(t, srv, hdr, cr.SubscriptionID, 1000, 30, 3)
	require.Equal(t, uint32(10), mr.RevisedLifetimeCount)
	require.Equal(t, uint32(3), mr.RevisedMaxKeepAliveCount)

	srv, _, hdr = lifetimeServer(t, 200_000*time.Hour)
	cr = createSub(t, srv, hdr, hourMS, math.MaxUint32, 10)
	require.Equal(t, hourMS, cr.RevisedPublishingInterval)
	require.Equal(t, maxLifetimeCount, cr.RevisedLifetimeCount, "the clamp of the counts")
}

// TestDurableSubscription_NotBoundedByMaxLifetime: SetSubscriptionDurable and
// the ModifySubscription of a durable subscription keep their own lifetime
// limit (Part 4 §6.8), above that of WithMaxSubscriptionLifetime.
func TestDurableSubscription_NotBoundedByMaxLifetime(t *testing.T) {
	srv, sess, hdr := lifetimeServer(t, 10*time.Second)
	cr := createSub(t, srv, hdr, 1000, 1000, 3)
	require.Equal(t, uint32(10), cr.RevisedLifetimeCount)

	got, sc := srv.setSubscriptionDurableMethod(methodCtx(sess), nil, nil,
		(&uamethod.ServerTypeSetSubscriptionDurableInput{SubscriptionID: cr.SubscriptionID, LifetimeInHours: 2}).Pack())
	require.Equal(t, ua.StatusOK, sc)
	var out uamethod.ServerTypeSetSubscriptionDurableOutput
	require.NoError(t, out.Unpack(got))
	require.Equal(t, uint32(2), out.RevisedLifetimeInHours)
	_, _, lifetime := srv.SubscriptionService.Subs[cr.SubscriptionID].timing()
	require.Equal(t, 7200, lifetime, "2 h of 1 s")

	mr := modifySub(t, srv, hdr, cr.SubscriptionID, 60_000, math.MaxUint32, 100)
	require.Equal(t, 60_000.0, mr.RevisedPublishingInterval, "not lowered to a third of 10 s")
	require.Equal(t, uint32(100), mr.RevisedMaxKeepAliveCount)
	require.Equal(t, uint32(1440), mr.RevisedLifetimeCount, "24 h of 1 min, the durable limit")
}

// TestOrphanedSubscription_LivesItsLifetime: a subscription whose session is
// closed without DeleteSubscriptions lives exactly its revised lifetime,
// the lifetime count of publishing intervals without a Publish request
// (Part 4 §5.14.1.1), one hour by default, and not longer.
func TestOrphanedSubscription_LivesItsLifetime(t *testing.T) {
	newTestServer() // what is cached for all tests is not of the bubble
	synctest.Test(t, func(t *testing.T) {
		srv, _, hdr := lifetimeServer(t, 0)
		begin := time.Now()
		resp, err := srv.SubscriptionService.CreateSubscription(context.Background(), scNone(), &ua.CreateSubscriptionRequest{
			RequestHeader: hdr, RequestedPublishingInterval: 1000, RequestedLifetimeCount: math.MaxUint32,
			RequestedMaxKeepAliveCount: 10, PublishingEnabled: true,
		}, 1)
		require.NoError(t, err)
		cr := resp.(*ua.CreateSubscriptionResponse)
		require.Equal(t, uint32(3600), cr.RevisedLifetimeCount)

		_, err = (&SessionService{srv: srv}).CloseSession(context.Background(), nil,
			&ua.CloseSessionRequest{RequestHeader: hdr, DeleteSubscriptions: false}, 2)
		require.NoError(t, err)

		alive := func(ms int) bool {
			time.Sleep(time.Until(begin.Add(time.Duration(ms) * time.Millisecond)))
			synctest.Wait()
			srv.SubscriptionService.Mu.Lock()
			defer srv.SubscriptionService.Mu.Unlock()
			_, ok := srv.SubscriptionService.Subs[cr.SubscriptionID]
			return ok
		}
		require.True(t, alive(1000), "kept after its session")
		require.True(t, alive(3_599_999), "one hour")
		require.False(t, alive(3_600_000), "not longer")
	})
}
