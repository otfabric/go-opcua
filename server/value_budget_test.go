// SPDX-License-Identifier: MIT

package server

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// budgetFixture is a sampler fixture whose session has a budget of n fields.
func budgetFixture(t *testing.T, n int) (*samplerFixture, *session) {
	t.Helper()
	f := newSamplerFixture(t)
	f.ns.AddNewVariableStringNode("rw_string", "")
	require.NoError(t, WithMaxQueuedPerSession(n)(f.srv.cfg))
	f.sub.Session = f.srv.sb.NewSession()
	return f, f.sub.Session
}

// text is a value of n weights beside dataNotificationWeight.
func text(n int, c string) string { return strings.Repeat(c, n*eventWeightBytes) }

// charges checks that the budgets are what items hold.
func (f *samplerFixture) charges(items ...*MonitoredItem) {
	f.t.Helper()
	f.svc.Mu.Lock()
	defer f.svc.Mu.Unlock()
	sum := int64(0)
	for _, it := range items {
		sum += it.charged
	}
	require.Equal(f.t, sum, f.sub.evWeight)
	require.Equal(f.t, sum, f.sub.Session.eventWeight.Load())
}

// TestDataQueueBudget: the queues of the data items hold as much as the budgets
// let them, whatever their QueueSize, and what they give back is free for
// others.
func TestDataQueueBudget(t *testing.T) {
	f, sess := budgetFixture(t, 2000) // 1000 for the subscription
	r := recordLimits(f.srv)
	node := f.node("rw_string")
	item := f.add(1, node, func(mi *MonitoredItem) { mi.queueSize = 100 })
	lengths := func() (out []int) {
		for _, v := range f.queued(item) {
			s, _ := v.(string)
			out = append(out, len(s)/eventWeightBytes)
		}
		return out
	}
	for _, c := range []string{"a", "b", "c"} {
		f.set(node, text(300, c))
	}
	f.charges(item)
	require.Equal(t, []int{300, 300, 300}, lengths())
	require.EqualValues(t, 906, sess.eventWeight.Load())

	// DiscardOldest.
	f.set(node, text(200, "d"))
	f.charges(item)
	require.Equal(t, []int{300, 300, 200}, lengths())
	require.True(t, item.queue[0].Value.Status.HasOverflow())
	f.set(node, text(990, "e"))
	require.Equal(t, []int{990}, lengths())
	require.True(t, item.queue[0].Value.Status.HasOverflow())

	// One without any room, once.
	f.set(node, text(1001, "f"))
	require.Equal(t, []int{990, 0}, lengths())
	require.Equal(t, ua.StatusBadOutOfMemory, item.queue[1].Value.Status)
	f.set(node, text(1001, "g"))
	require.Equal(t, []int{990, 0}, lengths())
	require.False(t, item.sampleDue.IsZero(), "it is sampled again")
	requireLimit(t, f.srv, r, LimitQueueStarved, "", 1)
	f.charges(item)

	// The retry finds room once there is some.
	out, _ := f.svc.DrainQueuedNotifications(1, 0)
	require.Len(t, out, 2)
	f.srv.cfg.maxQueuedPerSession = 4000
	f.svc.Mu.Lock()
	f.svc.due.move(item, time.Now())
	f.svc.Mu.Unlock()
	f.svc.runSampler()
	require.Equal(t, []int{1001}, lengths())
	f.charges(item)

	// Its value is held while it is the last one sent, and compared with.
	f.svc.DrainQueuedNotifications(1, 0)
	require.EqualValues(t, 1001, sess.eventWeight.Load())
	f.set(node, "x")
	require.EqualValues(t, 1001+2, sess.eventWeight.Load())
	f.svc.DrainQueuedNotifications(1, 0)
	require.Zero(t, sess.eventWeight.Load())
	require.True(t, f.svc.resend(1))
	require.EqualValues(t, 2, sess.eventWeight.Load())

	// The newest is replaced without DiscardOldest.
	f.srv.cfg.maxQueuedPerSession = 2000
	item.discardOldest = false
	f.svc.DrainQueuedNotifications(1, 0)
	for _, c := range []string{"a", "b", "c", "d"} {
		f.set(node, text(330, c))
	}
	require.Equal(t, []int{330, 330, 330}, lengths())
	require.True(t, item.queue[2].Value.Status.HasOverflow())
	require.Equal(t, text(330, "d"), item.queue[2].Value.Value.Value())

	// A small value needs no room.
	other := f.add(2, f.node("rw_int32"), nil)
	f.sub.evWeight += 1000
	f.set(f.node("rw_int32"), int32(1))
	require.Len(t, other.queue, 1)
	f.set(f.node("rw_int32"), int32(2))
	require.Equal(t, []any{int32(2)}, f.queued(other))
	f.sub.evWeight -= 1000
	f.charges(item, other)

	// What is disabled, denied or deleted gives everything back.
	f.svc.Mu.Lock()
	item.setAccess(ua.StatusBadUserAccessDenied, time.Now())
	f.svc.Mu.Unlock()
	require.Zero(t, item.charged)
	f.set(f.node("rw_int32"), int32(3))
	f.svc.DeleteMonitoredItem(2)
	f.charges(item)
	require.Zero(t, f.sub.evWeight)
	(&MonitoredItem{queueSize: 1}).enqueue(&ua.MonitoredItemNotification{})
}

// TestDataQueueBudget_Enqueue: a value that is not sampled, as that of ResendData,
// needs room too.
func TestDataQueueBudget_Enqueue(t *testing.T) {
	f, _ := budgetFixture(t, 2000)
	r := recordLimits(f.srv)
	item := f.add(1, f.node("rw_string"), nil)
	f.svc.Mu.Lock()
	item.enqueue(&ua.MonitoredItemNotification{Value: DataValueFromValue(text(1001, "a"))})
	f.svc.Mu.Unlock()
	require.Len(t, item.queue, 1)
	require.Equal(t, ua.StatusBadOutOfMemory, item.queue[0].Value.Status)
	require.Nil(t, item.queue[0].Value.Value)
	f.charges(item)
	requireLimit(t, f.srv, r, LimitQueueStarved, "", 1)
}

// TestDataQueueBudget_LastValue: an item holds the value its samples are
// compared with also when it is not the one it has sent.
func TestDataQueueBudget_LastValue(t *testing.T) {
	f, sess := budgetFixture(t, 2000)
	item := f.add(1, f.node("rw_string"), func(mi *MonitoredItem) { mi.queueSize = 1 })
	f.svc.Mu.Lock()
	item.setLast(sampleState{value: ua.MustVariant(text(100, "a"))})
	item.setLastSent(&ua.MonitoredItemNotification{Value: DataValueFromValue(text(50, "b"))})
	f.svc.Mu.Unlock()
	require.EqualValues(t, 150, sess.eventWeight.Load())
	f.set(f.node("rw_string"), text(200, "c"))
	require.EqualValues(t, 252, sess.eventWeight.Load(), "the queue and the one sent")
	f.svc.Mu.Lock()
	item.forgetLast()
	item.setLastSent(nil)
	item.clearQueue()
	f.svc.Mu.Unlock()
	require.Zero(t, sess.eventWeight.Load())
}

// TestDataQueueBudget_Modify: a queue that shrinks and a mode that is Disabled
// give back what they held; the queue keeps the newest values.
func TestDataQueueBudget_Modify(t *testing.T) {
	srv := newTestServer()
	ns, _ := addTestNamespace(srv)
	ns.AddNewVariableStringNode("rw_string", "")
	sub, hdr := newItemTestSub(t, srv, 1)
	node := ua.NewStringNodeID(ns.ID(), "rw_string")
	resp, err := srv.MonitoredItemService.CreateMonitoredItems(t.Context(), nil, &ua.CreateMonitoredItemsRequest{
		RequestHeader: hdr, SubscriptionID: 1, TimestampsToReturn: ua.TimestampsToReturnNeither,
		ItemsToCreate: []*ua.MonitoredItemCreateRequest{{
			ItemToMonitor:       &ua.ReadValueID{NodeID: node, AttributeID: ua.AttributeIDValue},
			MonitoringMode:      ua.MonitoringModeSampling,
			RequestedParameters: &ua.MonitoringParameters{QueueSize: 10, DiscardOldest: true},
		}},
	}, 1)
	require.NoError(t, err)
	item := resp.(*ua.CreateMonitoredItemsResponse).Results[0].MonitoredItemID
	mi := srv.MonitoredItemService.Items[item]
	for _, c := range []string{"a", "b", "c"} {
		require.Equal(t, ua.StatusOK, ns.SetAttribute(node, ua.AttributeIDValue, DataValueFromValue(text(10, c))))
	}
	_, err = srv.MonitoredItemService.ModifyMonitoredItems(t.Context(), nil, &ua.ModifyMonitoredItemsRequest{
		RequestHeader: hdr, SubscriptionID: 1, TimestampsToReturn: ua.TimestampsToReturnNeither,
		ItemsToModify: []*ua.MonitoredItemModifyRequest{{MonitoredItemID: item, RequestedParameters: &ua.MonitoringParameters{QueueSize: 2, DiscardOldest: true}}},
	}, 1)
	require.NoError(t, err)
	require.Len(t, mi.queue, 2)
	require.EqualValues(t, 24, sub.Session.eventWeight.Load())
	_, err = srv.MonitoredItemService.SetMonitoringMode(t.Context(), nil, &ua.SetMonitoringModeRequest{
		RequestHeader: hdr, SubscriptionID: 1, MonitoringMode: ua.MonitoringModeDisabled, MonitoredItemIDs: []uint32{item},
	}, 1)
	require.NoError(t, err)
	require.Zero(t, sub.Session.eventWeight.Load())
}

// TestAggregateBudget: the raw values of the AggregateFilters of a session are
// bounded together; the next value tells that some were dropped.
func TestAggregateBudget(t *testing.T) {
	f := newAggregateFixture(t, id.AggregateFunctionCount, time.Second, ua.TimestampsToReturnSource)
	f.srv.cfg.maxQueuedPerSession = 40 // 20 for the subscription: 10 raw values
	f.sub.Session = f.srv.sb.NewSession()
	for i := range 25 {
		f.write(i, float64(i), ua.StatusOK)
	}
	require.Len(t, f.item.agg.raw, 10)
	require.Equal(t, 15.0, f.item.agg.raw[0].Value.Value())
	f.charges(f.item)

	// Another item has nothing left but its newest value.
	second := f.add(2, f.node, func(mi *MonitoredItem) {
		mi.agg = &aggregateItem{fn: f.item.agg.fn, cfg: f.item.agg.cfg, pi: time.Second, start: aggT0, next: aggT0}
	})
	f.write(100, 1, ua.StatusOK)
	f.write(101, 2, ua.StatusOK)
	require.Len(t, second.agg.raw, 1)

	f.svc.calculateAggregates(1, aggT0.Add(time.Second))
	values := f.values()
	require.Len(t, values, 1)
	require.True(t, values[0].Status.HasOverflow(), "got %v", values[0].Status)
	require.False(t, f.item.agg.lost)
	f.svc.calculateAggregates(1, aggT0.Add(2*time.Second))
	values = f.values()
	require.Len(t, values, 1)
	require.False(t, values[0].Status.HasOverflow(), "got %v", values[0].Status)
	f.svc.Mu.Lock()
	second.queueSize = 1
	second.agg.lost = true
	second.agg.next = aggT0
	f.svc.Mu.Unlock()
	f.svc.calculateAggregates(1, aggT0.Add(3*time.Second))
	require.False(t, second.queue[0].Value.Status.HasOverflow(), "the queue has one value")

	// One that was deleted meanwhile is not calculated.
	f.svc.DeleteMonitoredItem(2)
	f.svc.calculateAggregateOf(second, aggT0.Add(time.Hour))
	require.Empty(t, second.queue)
	require.Empty(t, second.agg.raw)
	f.svc.DeleteMonitoredItem(1)
	require.Zero(t, f.sub.Session.eventWeight.Load())
}

// TestAggregateBudget_Large: a large raw value without room is not kept.
func TestAggregateBudget_Large(t *testing.T) {
	f, sess := budgetFixture(t, 200)
	item := f.add(1, f.node("rw_string"), func(mi *MonitoredItem) {
		mi.agg = &aggregateItem{fn: aggID(id.AggregateFunctionEnd), pi: time.Second, start: aggT0, next: aggT0}
	})
	f.set(f.node("rw_string"), text(101, "a"))
	require.Empty(t, item.agg.raw)
	require.Zero(t, sess.eventWeight.Load())
	f.set(f.node("rw_string"), text(90, "a"))
	require.Len(t, item.agg.raw, 1)
	require.EqualValues(t, 92, sess.eventWeight.Load())
}

// TestValueMemory: what values count for.
func TestValueMemory(t *testing.T) {
	require.Zero(t, valueMemory(nil, 0))
	require.Zero(t, valueMemory((*ua.Variant)(nil), 0))
	require.Equal(t, 8, valueMemory(1.0, 0))
	require.Equal(t, 3, valueMemory("abc", 0))
	require.Equal(t, 400, valueMemory(make([]int32, 100), 0))
	const word = strconv.IntSize / 8
	require.Equal(t, 100*2*word+300, valueMemory(slicesOf("abc", 100), 0))
	nulls := make([]*ua.Variant, 100)
	for i := range nulls {
		nulls[i] = &ua.Variant{}
	}
	require.Greater(t, valueMemory(nulls, 0), 100*4*word, "more than the bytes of their encoding")
	require.Greater(t, valueMemory([]*ua.Variant{ua.MustVariant(text(10, "a"))}, 0), 10*eventWeightBytes)
	require.Greater(t, valueMemory(ua.NewExtensionObject(&ua.Argument{Name: text(10, "a")}), 0), 10*eventWeightBytes)
	require.Positive(t, valueMemory([][]byte{{1}}, maxValueDepth))
	require.Zero(t, valueWeight(nil))
}

func slicesOf(s string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = s
	}
	return out
}

// TestIndexRangeSample: the sample of an IndexRange shares no memory with the
// value it is a part of.
func TestIndexRangeSample(t *testing.T) {
	b := []byte{1, 2, 3, 4}
	out := detached(ua.MustVariant(b[1:3])).Value().([]byte)
	require.Equal(t, []byte{2, 3}, out)
	b[1] = 9
	require.Equal(t, byte(2), out[0])
	bs := [][]byte{{1, 2}, nil}
	cp := detached(ua.MustVariant(bs)).Value().([][]byte)
	bs[0][0] = 9
	require.Equal(t, [][]byte{{1, 2}, nil}, cp)
	require.Equal(t, "a", detached(ua.MustVariant("a")).Value())
	require.Nil(t, detached(&ua.Variant{}).Value())
}
