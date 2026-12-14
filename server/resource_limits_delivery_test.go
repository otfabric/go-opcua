// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"fmt"
	"log/slog"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/internal/callback"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// How an OnLimit of the tests fails.
type limitFailure string

const (
	limitReturns limitFailure = "returns"
	limitBlocks  limitFailure = "blocks"
	limitPanics  limitFailure = "panics"
	limitExits   limitFailure = "exits" // runtime.Goexit
)

var limitFailures = []limitFailure{limitReturns, limitBlocks, limitPanics, limitExits}

// failingLimits is a ResourceMetrics whose OnLimit counts the call and then
// fails as how says; one that blocks returns once release is closed.
type failingLimits struct {
	countingMetrics
	how     limitFailure
	release chan struct{}
	entered chan struct{} // gets a value at each call, if there is room
	calls   atomic.Int64
	// byKind counts the calls by kind.
	mu     sync.Mutex
	byKind map[LimitKind]int
}

func newFailingLimits(how limitFailure) *failingLimits {
	return &failingLimits{how: how, release: make(chan struct{}), entered: make(chan struct{}, 1), byKind: map[LimitKind]int{}}
}

func (m *failingLimits) OnLimit(kind LimitKind, _ string) {
	m.calls.Add(1)
	m.mu.Lock()
	m.byKind[kind]++
	m.mu.Unlock()
	select {
	case m.entered <- struct{}{}:
	default:
	}
	switch m.how {
	case limitReturns:
	case limitBlocks:
		<-m.release
	case limitPanics:
		panic("OnLimit fails")
	case limitExits:
		runtime.Goexit()
	}
}

func (m *failingLimits) kind(k LimitKind) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.byKind[k]
}

// TestLimitReports_EveryKind: for each kind of limit, an OnLimit that returns,
// blocks, panics or ends its goroutine does not hold up the goroutines that
// reach limits, concurrently; every limit is counted exactly, and OnLimit is
// called once for each when it returns.
func TestLimitReports_EveryKind(t *testing.T) {
	const goroutines, perKind = 8, 3
	transports := []string{"", transportTCP, transportWSS, transportHTTPS, transportUAJSON}
	for _, how := range limitFailures {
		t.Run(string(how), func(t *testing.T) {
			var log exitLog
			m := newFailingLimits(how)
			l := newLimitCounters(m, callback.NewLogger(slog.New(callback.SyncHandler{Handler: slog.NewTextHandler(&log, nil)})))
			var wg sync.WaitGroup
			for g := range goroutines {
				wg.Go(func() {
					for id := range numLimits {
						l.hit(id, transports[g%len(transports)], perKind)
					}
				})
			}
			wg.Wait() // all returned, whatever OnLimit does
			for _, kind := range limitKinds {
				require.Equal(t, uint64(goroutines*perKind), l.counts()[kind], kind)
			}
			if how == limitBlocks {
				<-m.entered
				require.Equal(t, int64(1), m.calls.Load(), "one call at a time")
				close(m.release)
			}
			settleReports(t, l.reports)
			require.Zero(t, l.dropped())
			require.Equal(t, int64(goroutines*perKind*int(numLimits)), m.calls.Load())
			for _, kind := range limitKinds {
				require.Equal(t, goroutines*perKind, m.kind(kind), kind)
			}
			switch how {
			case limitReturns, limitBlocks:
				require.Empty(t, log.String())
			case limitPanics:
				require.Contains(t, log.String(), "calling OnLimit")
			case limitExits:
				require.Equal(t, goroutines*perKind*int(numLimits), strings.Count(log.String(), "OnLimit ended its goroutine"))
			}
		})
	}
}

// TestLimitReports_Dropped: while OnLimit does not return, 1024 reports wait;
// the calls beyond them are dropped and counted, never waited for.
func TestLimitReports_Dropped(t *testing.T) {
	m := newFailingLimits(limitBlocks)
	srv := newTestServer()
	srv.limits = newLimitCounters(m, silentLogger())
	srv.limitHit(limQueueOverflow, "", 1)
	<-m.entered // the goroutine of the reports took the call and blocks
	for i := range limitReportCapacity {
		srv.limitHit(limitID(i%2), "", 1) // one report each
	}
	srv.limitHit(limQueueStarved, "", 7)
	srv.limitHit(limitID((limitReportCapacity-1)%2), "", 2) // the last report again
	require.Equal(t, uint64(7), srv.LimitReportsDropped())
	require.Equal(t, uint64(7), srv.ResourceUsage().Rejected[LimitQueueStarved], "counted all the same")
	if !raceEnabled {
		// Reaching a limit allocates nothing while the reports wait.
		require.Zero(t, testing.AllocsPerRun(100, func() { srv.limitHit(limQueueStarved, "", 1) }))
	}
	close(m.release)
	settleLimits(t, srv)
	require.Equal(t, int64(1+limitReportCapacity+2), m.calls.Load())
	require.Zero(t, m.kind(LimitQueueStarved))

	// Without a ResourceMetrics nothing waits, is dropped, or allocates.
	none := newTestServer()
	none.limitHit(limQueueStarved, "", 1)
	require.Nil(t, none.limits.reports)
	require.Zero(t, none.LimitReportsDropped())
	if !raceEnabled {
		require.Zero(t, testing.AllocsPerRun(100, func() { none.limitHit(limQueueStarved, "", 1) }))
	}
	require.Zero(t, (*limitCounters)(nil).dropped())
}

// tryLocks is a mutex that OnLimit tries.
type tryLock struct {
	name string
	mu   interface {
		TryLock() bool
		Unlock()
	}
}

// lockProbe is a ResourceMetrics whose OnLimit waits until open is closed,
// then tries the locks that the limits are reached under and records those
// that are held, and then fails as how says.
type lockProbe struct {
	*failingLimits
	open  chan struct{}
	locks []tryLock
	held  []string
}

func (p *lockProbe) OnLimit(kind LimitKind, transport string) {
	<-p.open
	for _, l := range p.locks {
		if l.mu.TryLock() {
			l.mu.Unlock()
		} else {
			p.mu.Lock()
			p.held = append(p.held, fmt.Sprintf("%s held in OnLimit(%s)", l.name, kind))
			p.mu.Unlock()
		}
	}
	p.failingLimits.OnLimit(kind, transport)
}

// TestOnLimit_NoLockHeld: the limits of the queues of a subscription and
// those of the requests are reached with locks of the subscription and of the
// services held; OnLimit is called after they were released, also when it
// blocks, panics or ends its goroutine. The goroutine that reached the limit
// goes on: it does not wait for OnLimit.
func TestOnLimit_NoLockHeld(t *testing.T) {
	for _, how := range limitFailures {
		t.Run(string(how), func(t *testing.T) {
			srv := newTestServer()
			p := &lockProbe{failingLimits: newFailingLimits(how), open: make(chan struct{})}
			srv.limits = newLimitCounters(p, silentLogger())
			svc, sub, _ := newTestSubscription(srv)
			items := srv.MonitoredItemService
			p.locks = []tryLock{
				{"MonitoredItemService.Mu", &items.Mu},
				{"SubscriptionService.Mu", &svc.Mu},
				{"Subscription.Mu", &sub.Mu},
				{"Subscription.evMu", &sub.evMu},
				{"retransmission queue", &sub.Session.retransmission.mu},
				{"session broker", &srv.sb.mu},
			}
			item := &MonitoredItem{Sub: sub, queueSize: 2, discardOldest: true, evQueueSize: 2, evDiscardOldest: true}
			reach := func() {
				// A data item's queue, under MonitoredItemService.Mu.
				items.Mu.Lock()
				for i := range 3 {
					item.enqueue(&ua.MonitoredItemNotification{Value: DataValueFromValue(int32(i))})
				}
				items.Mu.Unlock()
				// An event item's queue, under Subscription.evMu.
				for range 3 {
					sub.queueEvent(item, &ua.EventFieldList{}, false, &BaseEvent{})
				}
				// The events sent on EventNotifyChannel, under evMu.
				for range maxEventQueueSize + 1 {
					sub.queueLooseEvent(&ua.EventFieldList{})
				}
				// The retransmission queue, under Subscription.Mu and its own lock.
				for i := range sub.Session.retransmission.size() + 1 {
					sendSeqs(sub, uint32(i+1))
				}
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				reach()
			}()
			select {
			case <-done:
			case <-time.After(time.Minute):
				t.Fatal("a limit was not reached in time: OnLimit was waited for")
			}
			close(p.open)
			overflows := 3
			if how == limitBlocks {
				<-p.entered
				// OnLimit holds nothing while it blocks, and the queues go on.
				for _, l := range p.locks {
					require.True(t, l.mu.TryLock(), "%s held while OnLimit blocks", l.name)
					l.mu.Unlock()
				}
				items.Mu.Lock()
				item.enqueue(&ua.MonitoredItemNotification{Value: DataValueFromValue(int32(3))})
				items.Mu.Unlock()
				overflows++
				close(p.release)
			}
			settleLimits(t, srv)
			require.Empty(t, p.held)
			require.Equal(t, overflows, p.kind(LimitQueueOverflow))
			require.Equal(t, 1, p.kind(LimitRetransmissionDiscarded))
			require.Equal(t, uint64(overflows), srv.ResourceUsage().Rejected[LimitQueueOverflow])
			for _, l := range p.locks {
				require.True(t, l.mu.TryLock(), "%s left held", l.name)
				l.mu.Unlock()
			}
		})
	}
}

// TestOnLimit_RequestsGoOn: an OnLimit that blocks, panics or ends its
// goroutine where a request is refused at a limit holds up neither that
// request nor the others; the limits are counted exactly.
func TestOnLimit_RequestsGoOn(t *testing.T) {
	t.Parallel()
	for _, how := range limitFailures {
		t.Run(string(how), func(t *testing.T) {
			m := newFailingLimits(how)
			srv, newSession := limitServer(t, WithMaxSessions(4), WithMaxSubscriptionsPerSession(1),
				WithMaxMonitoredItemsPerSubscription(1), WithMetrics(m))
			defer close(m.release)
			node := ua.NewNumericNodeID(0, id.ServerServerStatusCurrentTime)
			var wg sync.WaitGroup
			for range 4 {
				wg.Go(func() {
					h, err := newSession()
					if !assert.NoError(t, err) {
						return
					}
					for range 5 {
						sub, err := createSubscription(srv, h)
						if err != nil {
							assert.ErrorIs(t, err, ua.StatusBadTooManySubscriptions)
							continue
						}
						assert.Equal(t, []ua.StatusCode{ua.StatusOK, ua.StatusBadTooManyMonitoredItems}, createItemsN(t, srv, h, sub, node, 2))
					}
				})
			}
			wg.Wait()
			_, err := newSession()
			require.ErrorIs(t, err, ua.StatusBadTooManySessions)
			u := srv.ResourceUsage()
			require.Equal(t, uint64(16), u.Rejected[LimitSubscriptionRejected])
			require.Equal(t, uint64(4), u.Rejected[LimitMonitoredItemRejected])
			require.Equal(t, uint64(1), u.Rejected[LimitSessionRejected])
			if how == limitBlocks {
				<-m.entered
				require.Equal(t, int64(1), m.calls.Load())
				return
			}
			settleLimits(t, srv)
			require.Equal(t, 16, m.kind(LimitSubscriptionRejected))
			require.Equal(t, 4, m.kind(LimitMonitoredItemRejected))
			require.Equal(t, 1, m.kind(LimitSessionRejected))
		})
	}
}

// TestMonitoredItemFilter_NoLockHeld: the deadband of a data item is checked
// against its Variable, whose value function the application gives, without
// MonitoredItemService.Mu, in CreateMonitoredItems and in
// ModifyMonitoredItems.
func TestMonitoredItemFilter_NoLockHeld(t *testing.T) {
	svc, sub, hdr, _ := setupMonitoredItemTest(t)
	ns, _ := addTestNamespace(svc.SubService.srv)
	n := ns.AddNewVariableStringNode("deadband_fn", int32(0))
	// A DataType as vague as BaseDataType: the Value tells whether it is a
	// Number.
	require.NoError(t, n.SetAttribute(ua.AttributeIDDataType, DataValueFromValue(ua.NewNumericNodeID(0, id.BaseDataType))))
	var calls, held atomic.Int32
	n.SetValueFunc(func() *ua.DataValue {
		calls.Add(1)
		if svc.Mu.TryLock() {
			svc.Mu.Unlock()
		} else {
			held.Add(1)
		}
		return DataValueFromValue(int32(1))
	})
	// The announcements of the namespace take Mu while they run.
	waitAnnounced(t, svc.SubService.srv)
	params := func() *ua.MonitoringParameters {
		return &ua.MonitoringParameters{SamplingInterval: -1, QueueSize: 1, Filter: ua.NewExtensionObject(&ua.DataChangeFilter{
			Trigger: ua.DataChangeTriggerStatusValue, DeadbandType: uint32(ua.DeadbandTypeAbsolute), DeadbandValue: 1,
		})}
	}
	resp, err := svc.CreateMonitoredItems(context.Background(), nil, &ua.CreateMonitoredItemsRequest{
		RequestHeader: hdr, SubscriptionID: sub.ID, TimestampsToReturn: ua.TimestampsToReturnBoth,
		ItemsToCreate: []*ua.MonitoredItemCreateRequest{{
			ItemToMonitor:       &ua.ReadValueID{NodeID: n.ID(), AttributeID: ua.AttributeIDValue},
			MonitoringMode:      ua.MonitoringModeReporting,
			RequestedParameters: params(),
		}},
	}, 1)
	require.NoError(t, err)
	res := resp.(*ua.CreateMonitoredItemsResponse).Results[0]
	require.Equal(t, ua.StatusOK, res.StatusCode)
	created := calls.Load()
	require.Positive(t, created)

	mresp, err := svc.ModifyMonitoredItems(context.Background(), nil, &ua.ModifyMonitoredItemsRequest{
		RequestHeader: hdr, SubscriptionID: sub.ID, TimestampsToReturn: ua.TimestampsToReturnBoth,
		ItemsToModify: []*ua.MonitoredItemModifyRequest{{MonitoredItemID: res.MonitoredItemID, RequestedParameters: params()}},
	}, 2)
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, mresp.(*ua.ModifyMonitoredItemsResponse).Results[0].StatusCode)
	require.Greater(t, calls.Load(), created)
	require.Zero(t, held.Load(), "a value function was called with MonitoredItemService.Mu held")
}

// TestModifyMonitoredItems_DeletedSinceChecked: an item that is deleted
// between the check of its new filter and the change is
// Bad_MonitoredItemIdInvalid.
func TestModifyMonitoredItems_DeletedSinceChecked(t *testing.T) {
	svc, sub, hdr, itemID := setupMonitoredItemTest(t)
	req := &ua.ModifyMonitoredItemsRequest{
		RequestHeader: hdr, SubscriptionID: sub.ID, TimestampsToReturn: ua.TimestampsToReturnBoth,
		ItemsToModify: []*ua.MonitoredItemModifyRequest{nil, {MonitoredItemID: itemID, RequestedParameters: &ua.MonitoringParameters{QueueSize: 1}}},
	}
	checks := svc.checkItemsToModify(sub, req.ItemsToModify)
	require.Nil(t, checks[0].item)
	require.NotNil(t, checks[1].item)
	svc.Mu.Lock()
	svc.removeItemsNeedsLock([]*MonitoredItem{checks[1].item})
	svc.Mu.Unlock()
	resp, _, err := svc.modifyItems(req, nil, checks)
	require.NoError(t, err)
	results := resp.(*ua.ModifyMonitoredItemsResponse).Results
	require.Equal(t, ua.StatusBadMonitoredItemIDInvalid, results[0].StatusCode)
	require.Equal(t, ua.StatusBadMonitoredItemIDInvalid, results[1].StatusCode)
}
