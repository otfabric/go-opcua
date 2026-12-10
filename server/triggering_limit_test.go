// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"maps"
	"math"
	"slices"
	"testing"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// triggeringTest is a subscription with monitored items for SetTriggering.
type triggeringTest struct {
	t     *testing.T
	srv   *Server
	sub   *Subscription
	hdr   *ua.RequestHeader
	items []uint32
}

// newTriggeringTest returns a subscription of a new server with n items,
// whose links limitHit counts with r, and whose subscriptions may have limit
// triggering links (0: the default).
func newTriggeringTest(t *testing.T, n, limit int) (*triggeringTest, *limitRecorder) {
	t.Helper()
	srv := newTestServer()
	r := recordLimits(srv)
	srv.cfg.maxTriggeringLinksPerSub = limit
	sub, hdr := newItemTestSub(t, srv, 1)
	tt := &triggeringTest{t: t, srv: srv, sub: sub, hdr: hdr}
	node := ua.NewNumericNodeID(0, id.ServerServerStatusCurrentTime)
	for len(tt.items) < n {
		k := min(n-len(tt.items), 32)
		for _, st := range createItemsN(t, srv, hdr, sub.ID, node, k) {
			require.Equal(t, ua.StatusOK, st)
		}
		tt.items = tt.items[:0]
		for _, item := range srv.MonitoredItemService.Subs[sub.ID] {
			tt.items = append(tt.items, item.ID)
		}
	}
	return tt, r
}

// set sends a SetTriggering request for the item trigger.
func (tt *triggeringTest) set(trigger uint32, add, remove []uint32) *ua.SetTriggeringResponse {
	tt.t.Helper()
	resp, err := tt.srv.MonitoredItemService.SetTriggering(context.Background(), nil, &ua.SetTriggeringRequest{
		RequestHeader: tt.hdr, SubscriptionID: tt.sub.ID, TriggeringItemID: trigger,
		LinksToAdd: add, LinksToRemove: remove,
	}, 1)
	require.NoError(tt.t, err)
	return resp.(*ua.SetTriggeringResponse)
}

// links returns the items trigger links to.
func (tt *triggeringTest) links(trigger uint32) []uint32 {
	mis := tt.srv.MonitoredItemService
	mis.Mu.Lock()
	defer mis.Mu.Unlock()
	return slices.Sorted(maps.Keys(mis.Items[trigger].triggers))
}

// count returns the links the subscription counts, after checking that they
// are those its items have.
func (tt *triggeringTest) count() int {
	tt.t.Helper()
	mis := tt.srv.MonitoredItemService
	mis.Mu.Lock()
	defer mis.Mu.Unlock()
	n := 0
	for _, item := range mis.Subs[tt.sub.ID] {
		n += len(item.triggers)
	}
	require.Equal(tt.t, n, tt.sub.triggerLinks, "the links counted are those of the items")
	return n
}

// deleteItems deletes items with DeleteMonitoredItems.
func (tt *triggeringTest) deleteItems(items ...uint32) {
	tt.t.Helper()
	resp, err := tt.srv.MonitoredItemService.DeleteMonitoredItems(context.Background(), nil, &ua.DeleteMonitoredItemsRequest{
		RequestHeader: tt.hdr, SubscriptionID: tt.sub.ID, MonitoredItemIDs: items,
	}, 1)
	require.NoError(tt.t, err)
	for _, st := range resp.(*ua.DeleteMonitoredItemsResponse).Results {
		require.Equal(tt.t, ua.StatusOK, st)
	}
}

// requireTriggeringRefused checks that res refused the whole request with st.
func requireTriggeringRefused(t *testing.T, res *ua.SetTriggeringResponse, st ua.StatusCode) {
	t.Helper()
	require.Equal(t, st, res.ResponseHeader.ServiceResult)
	require.Empty(t, res.AddResults)
	require.Empty(t, res.RemoveResults)
}

// TestSetTriggering_LinkLimit: a request after which the subscription would
// have more links than WithMaxTriggeringLinksPerSubscription is
// Bad_TooManyOperations (Part 4 §5.13.5.3, Table 73) and changes nothing;
// removing links and deleting items make room again.
func TestSetTriggering_LinkLimit(t *testing.T) {
	ok := ua.StatusOK
	tt, r := newTriggeringTest(t, 4, 4)
	a, b, c, d := tt.items[0], tt.items[1], tt.items[2], tt.items[3]
	itemBytes := tt.sub.poolBytes.Load()

	// Up to the limit.
	res := tt.set(a, []uint32{b, c}, nil)
	require.Equal(t, ok, res.ResponseHeader.ServiceResult)
	require.Equal(t, []ua.StatusCode{ok, ok}, res.AddResults)
	res = tt.set(b, []uint32{c, d}, nil)
	require.Equal(t, []ua.StatusCode{ok, ok}, res.AddResults)
	require.Equal(t, 4, tt.count())
	require.Equal(t, itemBytes+4*triggeringLinkBytes, tt.sub.poolBytes.Load())

	// One more is refused as a whole: the removal of the same request is
	// not made either.
	requireTriggeringRefused(t, tt.set(a, []uint32{d}, nil), ua.StatusBadTooManyOperations)
	requireTriggeringRefused(t, tt.set(c, []uint32{a, b, a}, []uint32{c}), ua.StatusBadTooManyOperations)
	requireTriggeringRefused(t, tt.set(a, []uint32{d, a}, []uint32{b}), ua.StatusBadTooManyOperations)
	require.Equal(t, []uint32{b, c}, tt.links(a))
	require.Empty(t, tt.links(c))
	require.Equal(t, 4, tt.count())
	requireLimit(t, tt.srv, r, LimitTriggeringLinkRejected, "", 1+2+2)

	// At the limit, a link that exists, an invalid one and a replacement are
	// no more links.
	res = tt.set(a, []uint32{c, 999}, nil)
	require.Equal(t, []ua.StatusCode{ok, ua.StatusBadMonitoredItemIDInvalid}, res.AddResults)
	res = tt.set(a, []uint32{d}, []uint32{b})
	require.Equal(t, []ua.StatusCode{ok}, res.RemoveResults)
	require.Equal(t, []ua.StatusCode{ok}, res.AddResults)
	require.Equal(t, []uint32{c, d}, tt.links(a))
	res = tt.set(a, []uint32{d}, []uint32{d})
	require.Equal(t, []ua.StatusCode{ok}, res.AddResults)
	require.Equal(t, []uint32{c, d}, tt.links(a))
	require.Equal(t, 4, tt.count())

	// Removing a link makes room for one.
	res = tt.set(a, nil, []uint32{c, c})
	require.Equal(t, []ua.StatusCode{ok, ua.StatusBadMonitoredItemIDInvalid}, res.RemoveResults)
	require.Equal(t, 3, tt.count())
	require.Equal(t, ok, tt.set(c, []uint32{c}, nil).ResponseHeader.ServiceResult)
	require.Equal(t, 4, tt.count())

	// Deleting an item drops its links and the links to it: c links to
	// itself, a and b link to c and d.
	tt.deleteItems(c)
	require.Equal(t, []uint32{d}, tt.links(a))
	require.Equal(t, []uint32{d}, tt.links(b))
	require.Equal(t, 2, tt.count())
	require.Equal(t, itemBytes-monitoredItemBytes+2*triggeringLinkBytes, tt.sub.poolBytes.Load())
	res = tt.set(a, []uint32{a, b}, nil)
	require.Equal(t, []ua.StatusCode{ok, ok}, res.AddResults)
	require.Equal(t, 4, tt.count())

	// Deleting a triggering item drops its links.
	tt.deleteItems(a)
	require.Equal(t, []uint32{d}, tt.links(b))
	require.Equal(t, 1, tt.count())

	// Deleting the subscription's items gives back what the links held.
	tt.srv.MonitoredItemService.DeleteSub(tt.sub.ID)
	require.Zero(t, tt.sub.triggerLinks)
	require.Zero(t, tt.sub.poolBytes.Load())
	requireLimit(t, tt.srv, r, LimitTriggeringLinkRejected, "", 5)
}

// TestSetTriggering_LinkLimitBound: however a client asks, a subscription has
// no more links than the limit, and their memory is counted.
func TestSetTriggering_LinkLimitBound(t *testing.T) {
	const items, limit = 16, 40
	tt, r := newTriggeringTest(t, items, limit)
	itemBytes := tt.sub.poolBytes.Load()
	refused := 0
	for _, trigger := range tt.items {
		// Every item of the subscription, in two requests.
		for _, half := range [][]uint32{tt.items[:items/2], tt.items[items/2:]} {
			res := tt.set(trigger, half, nil)
			if res.ResponseHeader.ServiceResult == ua.StatusBadTooManyOperations {
				refused += len(half)
				continue
			}
			require.Equal(t, ua.StatusOK, res.ResponseHeader.ServiceResult)
		}
	}
	require.Equal(t, limit, tt.count())
	require.Equal(t, itemBytes+limit*triggeringLinkBytes, tt.sub.poolBytes.Load())
	require.Equal(t, items*items-limit, refused)
	requireLimit(t, tt.srv, r, LimitTriggeringLinkRejected, "", refused)
}

// TestSetTriggering_DefaultLinkLimit: a few links per item, which normal use
// has, fit the default limit.
func TestSetTriggering_DefaultLinkLimit(t *testing.T) {
	const items = 100
	tt, r := newTriggeringTest(t, items, 0)
	for i, trigger := range tt.items {
		var add []uint32
		for k := 1; k <= triggeringLinksPerItem; k++ {
			add = append(add, tt.items[(i+k)%items])
		}
		res := tt.set(trigger, add, nil)
		require.Equal(t, ua.StatusOK, res.ResponseHeader.ServiceResult)
		require.Equal(t, slices.Repeat([]ua.StatusCode{ua.StatusOK}, triggeringLinksPerItem), res.AddResults)
	}
	require.Equal(t, items*triggeringLinksPerItem, tt.count())
	requireLimit(t, tt.srv, r, LimitTriggeringLinkRejected, "", 0)
}

// TestSetTriggering_OutOfMemory: while the memory of the subscriptions is
// used up (WithMaxQueuedBytes), a request that adds links is Bad_OutOfMemory
// (Part 4 §7.38.2, Table 178) and changes nothing; one that adds none goes
// ahead.
func TestSetTriggering_OutOfMemory(t *testing.T) {
	tt, r := newTriggeringTest(t, 3, 0)
	a, b, c := tt.items[0], tt.items[1], tt.items[2]
	require.Equal(t, ua.StatusOK, tt.set(a, []uint32{b}, nil).ResponseHeader.ServiceResult)

	p := tt.srv.qpool
	shared := p.shared.Load()
	p.shared.Store(p.sharedLimit)
	requireTriggeringRefused(t, tt.set(a, []uint32{c, b}, nil), ua.StatusBadOutOfMemory)
	require.Equal(t, []uint32{b}, tt.links(a))
	res := tt.set(a, []uint32{c}, []uint32{b})
	require.Equal(t, ua.StatusOK, res.ResponseHeader.ServiceResult)
	require.Equal(t, []uint32{c}, tt.links(a))
	require.Equal(t, 1, tt.count())
	requireLimit(t, tt.srv, r, LimitAdmissionRejected, "", 1)

	p.shared.Store(shared)
	require.Equal(t, ua.StatusOK, tt.set(a, []uint32{b}, nil).ResponseHeader.ServiceResult)
	require.Equal(t, 2, tt.count())
}

// TestTriggeringLinkLimitOption: the limit and its default, four links per
// monitored item a subscription may have.
func TestTriggeringLinkLimitOption(t *testing.T) {
	limit := func(opts ...Option) int {
		cfg := &serverConfig{}
		for _, o := range opts {
			require.NoError(t, o(cfg))
		}
		return cfg.triggeringLinksPerSubscriptionLimit()
	}
	require.Equal(t, 40_000, limit())
	require.Equal(t, 20, limit(WithMaxMonitoredItemsPerSubscription(5)))
	require.Equal(t, 7, limit(WithMaxTriggeringLinksPerSubscription(7), WithMaxMonitoredItemsPerSubscription(5)))
	require.Equal(t, 40_000, limit(WithMaxTriggeringLinksPerSubscription(-1)))
	require.Equal(t, math.MaxInt, limit(WithMaxMonitoredItemsPerSubscription(math.MaxInt)))
	require.Equal(t, math.MaxInt/4*4, limit(WithMaxMonitoredItemsPerSubscription(math.MaxInt/4)))
}
