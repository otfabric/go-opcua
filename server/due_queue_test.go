// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"math/rand/v2"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testhook"
	"github.com/otfabric/go-opcua/ua"
)

// checkDueQueue checks the heap order and the places that the items and the
// groups remember.
func checkDueQueue(t *testing.T, q *dueQueue) {
	t.Helper()
	n := 0
	for i, e := range q.heap {
		g := e.g
		require.Equal(t, i, g.pos)
		require.Equal(t, q.key(g.at), e.key)
		require.NotEmpty(t, g.items)
		if i > 0 {
			require.False(t, g.at.Before(q.heap[(i-1)/2].g.at), "heap order at %d", i)
		}
		for j, item := range g.items {
			require.Same(t, g, item.dueIn)
			require.Equal(t, j, item.dueSlot)
			require.True(t, item.sampleDue.Equal(g.at))
		}
		n += len(g.items)
	}
	require.Equal(t, n, q.len())
}

// TestDueQueue_Order: the items leave the queue by the time they are due,
// whatever is added, moved and removed meanwhile.
func TestDueQueue_Order(t *testing.T) {
	var q dueQueue
	base := time.Now()
	require.True(t, q.next().IsZero())
	require.Nil(t, q.take(base))

	rnd := rand.New(rand.NewPCG(1, 2))
	at := func() time.Time { return base.Add(time.Duration(rnd.IntN(200)) * time.Millisecond) }
	items := make([]*MonitoredItem, 1000)
	for i := range items {
		items[i] = &MonitoredItem{ID: uint32(i)}
		q.add(items[i], at())
	}
	checkDueQueue(t, &q)
	for i, item := range items {
		switch i % 3 {
		case 0:
			q.remove(item)
			require.False(t, q.has(item))
			require.True(t, item.sampleDue.IsZero())
			q.remove(item) // not in the queue: nothing happens
		case 1:
			q.move(item, at())
			require.True(t, q.has(item))
		}
	}
	checkDueQueue(t, &q)
	want := q.len()

	last, got := base, 0
	for now := base; q.len() > 0; now = now.Add(10 * time.Millisecond) {
		require.False(t, q.next().Before(last))
		for {
			due := q.next()
			item := q.take(now)
			if item == nil {
				break
			}
			require.False(t, due.After(now))
			require.False(t, due.Before(last), "taken in the order they are due")
			last = due
			got++
		}
		checkDueQueue(t, &q)
	}
	require.Equal(t, want, got)
}

// TestDueQueue_Groups: items due at the same time share a group, and the
// memory of the groups that are gone is used again, within its limits.
func TestDueQueue_Groups(t *testing.T) {
	var q dueQueue
	at := time.Now()
	items := make([]*MonitoredItem, maxFreeDueGroups*2)
	for i := range items {
		items[i] = &MonitoredItem{}
		q.add(items[i], at)
	}
	require.Len(t, q.heap, 1)
	for q.take(at) != nil {
	}
	require.Empty(t, q.heap)
	require.Empty(t, q.free, "a large group is not kept")

	q.add(items[0], at)
	g := items[0].dueIn
	q.remove(items[0])
	require.Nil(t, q.last)
	q.add(items[1], at.Add(time.Second))
	require.Same(t, g, items[1].dueIn, "used again")
	q.remove(items[1])

	for i := range items {
		q.add(items[i], at.Add(time.Duration(i)))
	}
	require.Len(t, q.heap, len(items))
	for _, item := range items {
		q.remove(item)
	}
	require.Len(t, q.free, maxFreeDueGroups)
}

// TestSampler_Batches: more items than a batch has are sampled in one run of
// the sampler, and count their next interval from the same moment.
func TestSampler_Batches(t *testing.T) {
	f := newSamplerFixture(t)
	node := f.node("rw_int32")
	items := make([]*MonitoredItem, 2*sampleBatch+10)
	for i := range items {
		items[i] = f.add(uint32(i+1), node, func(mi *MonitoredItem) { mi.samplingInterval = time.Hour })
	}
	f.set(node, int32(1))
	f.set(node, int32(2))
	f.svc.Mu.Lock()
	require.Equal(t, len(items), f.svc.due.len())
	for _, item := range items {
		f.svc.due.move(item, time.Now().Add(-time.Millisecond))
	}
	f.svc.Mu.Unlock()

	f.svc.runSampler()
	f.svc.Mu.Lock()
	defer f.svc.Mu.Unlock()
	require.False(t, f.svc.sampling)
	require.True(t, f.svc.samplerAt.IsZero(), "nothing is due")
	starts := map[time.Time]int{}
	for _, item := range items {
		require.Len(t, item.queue, 2)
		require.Equal(t, int32(2), item.queue[1].Value.Value.Value())
		require.Zero(t, item.reading)
		starts[item.lastSampled]++
	}
	require.LessOrEqual(t, len(starts), 3, "one for each batch")
	if runtime.GOOS != "windows" { // its clock can give two batches the same time
		require.Len(t, starts, 3, "one for each batch")
	}
}

// TestSampler_WhileSampling: an item that becomes due while the sampler takes
// samples leaves the timer to it, which finds the item.
func TestSampler_WhileSampling(t *testing.T) {
	f := newSamplerFixture(t)
	node := f.node("rw_int32")
	item := f.add(1, node, func(mi *MonitoredItem) { mi.samplingInterval = time.Hour })
	now := time.Now()
	f.svc.Mu.Lock()
	f.svc.deferSample(item, now.Add(time.Hour)) // the timer does not fire
	f.svc.due.move(item, now.Add(-time.Second))
	f.svc.Mu.Unlock()
	batch, alone := f.svc.beginDueSamples(nil, true)
	require.True(t, alone)
	require.Len(t, batch, 1)

	other := f.add(2, node, nil)
	f.svc.Mu.Lock()
	require.True(t, f.svc.sampling)
	guard := f.svc.samplerAt
	require.True(t, guard.After(now), "another run goes on when this one is held up")
	f.svc.deferSample(other, now.Add(-time.Second))
	require.Equal(t, guard, f.svc.samplerAt)
	f.svc.Mu.Unlock()

	f.svc.takeBatch(batch, "sampling")
	batch, _ = f.svc.beginDueSamples(batch[:0], false)
	require.Len(t, batch, 1)
	require.Same(t, other, batch[0].item)
	f.svc.takeBatch(batch, "sampling")

	// The run ends with something due later: the timer is armed for it.
	due := time.Now().Add(time.Hour)
	f.svc.Mu.Lock()
	f.svc.deferSample(other, due)
	f.svc.Mu.Unlock()
	f.svc.endSampling(batch)
	f.svc.Mu.Lock()
	defer f.svc.Mu.Unlock()
	require.False(t, f.svc.sampling)
	require.Equal(t, due, f.svc.samplerAt)
}

// TestTakeBatch_Fails: a value function of the server that panics or ends the
// goroutine while a batch is read fails its item only.
func TestTakeBatch_Fails(t *testing.T) {
	for name, fail := range map[string]func(){
		"panic":  func() { panic("boom") },
		"goexit": runtime.Goexit,
	} {
		t.Run(name, func(t *testing.T) {
			f := newSamplerFixture(t)
			nid := f.node("fails")
			calls := 0
			f.ns.AddNode(NewVariableNode(nid, "fails", func() *ua.DataValue {
				if calls++; calls == 1 {
					fail()
				}
				return DataValueFromValue(int32(7))
			}).serverValue())
			before := f.add(1, f.node("rw_int32"), nil)
			item := f.add(2, nid, nil)
			after := f.add(3, f.node("rw_float64"), nil)
			f.svc.Mu.Lock()
			for _, x := range []*MonitoredItem{after, item, before} { // the last one added is taken first
				f.svc.deferSample(x, time.Now().Add(time.Hour)) // the timer does not fire
				f.svc.due.move(x, time.Now().Add(-time.Second))
			}
			f.svc.Mu.Unlock()
			onGoroutine(f.svc.runSampler)

			for _, x := range []*MonitoredItem{before, after} {
				require.Eventually(t, func() bool { return len(f.queued(x)) == 1 }, 5*time.Second, time.Millisecond)
			}
			require.Eventually(t, func() bool {
				f.svc.Mu.Lock()
				defer f.svc.Mu.Unlock()
				return item.reading == 0 && !f.svc.due.has(item)
			}, 5*time.Second, time.Millisecond)
			if name == "goexit" {
				require.Equal(t, []any{ua.StatusBadInternalError}, slices.DeleteFunc(f.drain(), func(v any) bool {
					_, ok := v.(ua.StatusCode)
					return !ok
				}))
				return
			}
			require.Empty(t, f.queued(item), "no sample")
			f.srv.ChangeNotification(nid)
			require.Equal(t, []any{int32(7)}, f.queued(item))
		})
	}
}

// TestNotifySample: the loop of a subscription is not woken for each sample.
func TestNotifySample(t *testing.T) {
	sub := NewSubscription()
	n := &ua.MonitoredItemNotification{ClientHandle: 4}
	sub.notifySample(n)
	require.Same(t, n, <-sub.NotifyChannel)
	sub.serving.Store(true)
	sub.notifySample(n)
	require.Empty(t, sub.NotifyChannel)
	sub.serving.Store(false)
	for range cap(sub.NotifyChannel) + 1 {
		sub.notifySample(n)
	}
	require.Len(t, sub.NotifyChannel, cap(sub.NotifyChannel), "a full channel does not block")
}

// TestModifyMonitoredItems_PostponedSample: a sample postponed under the old
// sampling interval is due under the new one.
func TestModifyMonitoredItems_PostponedSample(t *testing.T) {
	svc, sub, hdr, itemID := setupMonitoredItemTest(t)
	svc.Mu.Lock()
	item := svc.Items[itemID]
	item.samplingInterval = time.Hour
	item.lastSampled = time.Now()
	svc.deferSample(item, item.lastSampled.Add(time.Hour))
	svc.Mu.Unlock()
	_, err := svc.ModifyMonitoredItems(context.Background(), nil, &ua.ModifyMonitoredItemsRequest{
		RequestHeader: hdr, SubscriptionID: sub.ID, TimestampsToReturn: ua.TimestampsToReturnBoth,
		ItemsToModify: []*ua.MonitoredItemModifyRequest{{MonitoredItemID: itemID, RequestedParameters: &ua.MonitoringParameters{SamplingInterval: 60_000, QueueSize: 1}}},
	}, 1)
	require.NoError(t, err)
	svc.Mu.Lock()
	defer svc.Mu.Unlock()
	require.True(t, svc.due.has(item))
	require.Equal(t, item.lastSampled.Add(time.Minute), item.sampleDue)
	require.False(t, svc.samplerAt.After(item.sampleDue))
	checkDueQueue(t, &svc.due)
	svc.cancelDeferredSample(item)
}

// TestSampler_Slack: the sampler timer fires at most samplerSlack later than an
// item is due, and has no slack while an item with a short sampling interval
// waits, whichever of them was postponed first.
func TestSampler_Slack(t *testing.T) {
	f := newSamplerFixture(t)
	node := f.node("rw_int32")
	long := f.add(1, node, func(mi *MonitoredItem) { mi.samplingInterval = minSlackInterval })
	short := f.add(2, node, func(mi *MonitoredItem) { mi.samplingInterval = minSlackInterval - 1 })
	f.svc.Mu.Lock()
	defer f.svc.Mu.Unlock()
	due := time.Now().Add(time.Hour)

	f.svc.deferSample(long, due)
	require.Equal(t, due, f.svc.samplerAt)
	require.True(t, f.svc.samplerLate)
	require.Zero(t, f.svc.due.short)

	// Due later, but maybe before the timer would fire.
	f.svc.deferSample(short, due.Add(samplerSlack/2))
	require.Equal(t, due, f.svc.samplerAt)
	require.False(t, f.svc.samplerLate)
	require.Equal(t, 1, f.svc.due.short)

	// The interval may be modified while the item waits.
	short.samplingInterval = time.Hour
	f.svc.cancelDeferredSample(short)
	require.Zero(t, f.svc.due.short)
	f.svc.deferSample(short, due.Add(-time.Second))
	require.Equal(t, due.Add(-time.Second), f.svc.samplerAt)
	require.True(t, f.svc.samplerLate)
}

// TestSamplerState: what the leak checks see of the sampler.
func TestSamplerState(t *testing.T) {
	f := newSamplerFixture(t)
	item := f.add(1, f.node("rw_int32"), nil)
	require.Equal(t, testhook.ServerSampler{}, f.svc.samplerState())
	f.svc.Mu.Lock()
	f.svc.deferSample(item, time.Now().Add(time.Hour))
	f.svc.Mu.Unlock()
	require.Equal(t, testhook.ServerSampler{Due: 1, Timers: 1}, f.svc.samplerState())
}

// TestSampler_SkipsWhatIsGone: an item that is deleted or disabled while it
// waits in the queue is taken out of it without a sample.
func TestSampler_SkipsWhatIsGone(t *testing.T) {
	f := newSamplerFixture(t)
	node := f.node("rw_int32")
	past := time.Now().Add(-time.Second)
	deleted, disabled, active := f.add(1, node, nil), f.add(2, node, nil), f.add(3, node, nil)
	f.svc.Mu.Lock()
	for _, item := range []*MonitoredItem{deleted, disabled, active} {
		f.svc.due.add(item, past)
	}
	delete(f.svc.Items, deleted.ID)
	disabled.Mode = ua.MonitoringModeDisabled
	f.svc.Mu.Unlock()

	batch, _ := f.svc.beginDueSamples(nil, true)
	require.Len(t, batch, 1)
	require.Same(t, active, batch[0].item)
	require.Zero(t, deleted.reading)
	require.Zero(t, disabled.reading)
	f.svc.Mu.Lock()
	require.Zero(t, f.svc.due.len())
	f.svc.Mu.Unlock()
	f.svc.takeBatch(batch, "sampling")
	f.svc.endSampling(batch)
}

// TestSampler_ArmedForTheNext: when the application decides about access, the
// sampler does not look for more that is due itself: the timer is armed for it.
func TestSampler_ArmedForTheNext(t *testing.T) {
	f := newSamplerFixture(t)
	f.srv.cfg.accessController = readOnlyController{}
	node := f.node("rw_int32")
	now := time.Now()
	later := now.Add(time.Hour)
	due, waiting := f.add(1, node, nil), f.add(2, node, nil)
	f.svc.Mu.Lock()
	f.svc.due.add(due, now.Add(-time.Second))
	f.svc.due.add(waiting, later)
	f.svc.Mu.Unlock()

	batch, alone := f.svc.beginDueSamples(nil, true)
	require.False(t, alone)
	require.Len(t, batch, 1)
	require.Same(t, due, batch[0].item)
	f.svc.Mu.Lock()
	require.False(t, f.svc.sampling)
	require.True(t, later.Equal(f.svc.samplerAt))
	f.svc.Mu.Unlock()
	f.svc.takeBatch(batch, "sampling")
	f.svc.endSampling(batch)
}
