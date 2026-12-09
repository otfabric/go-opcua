// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// triggerFixture has an event item of the Server object (42) and a data item.
type triggerFixture struct {
	*samplerFixture
	hdr   *ua.RequestHeader
	event *MonitoredItem
	data  *MonitoredItem
	node  *ua.NodeID
}

func newTriggerFixture(t *testing.T) *triggerFixture {
	t.Helper()
	srv := newTestServer()
	ns, _ := addTestNamespace(srv)
	sub, hdr := newItemTestSub(t, srv, 1)
	f := &triggerFixture{samplerFixture: &samplerFixture{t: t, srv: srv, ns: ns, sub: sub, svc: srv.MonitoredItemService}, hdr: hdr}
	f.event = newEventItem(t, srv, hdr, 1, 10, true)
	f.node = f.samplerFixture.node("rw_int32")
	f.data = f.add(1000, f.node, nil)
	return f
}

func (f *triggerFixture) mode(item *MonitoredItem, mode ua.MonitoringMode) {
	f.t.Helper()
	resp, err := f.svc.SetMonitoringMode(context.Background(), nil, &ua.SetMonitoringModeRequest{
		RequestHeader: f.hdr, SubscriptionID: f.sub.ID, MonitoringMode: mode, MonitoredItemIDs: []uint32{item.ID},
	}, 1)
	require.NoError(f.t, err)
	require.Equal(f.t, []ua.StatusCode{ua.StatusOK}, resp.(*ua.SetMonitoringModeResponse).Results)
}

func (f *triggerFixture) link(from, to *MonitoredItem) {
	f.t.Helper()
	resp, err := f.svc.SetTriggering(context.Background(), nil, &ua.SetTriggeringRequest{
		RequestHeader: f.hdr, SubscriptionID: f.sub.ID, TriggeringItemID: from.ID, LinksToAdd: []uint32{to.ID},
	}, 1)
	require.NoError(f.t, err)
	require.Equal(f.t, []ua.StatusCode{ua.StatusOK}, resp.(*ua.SetTriggeringResponse).AddResults)
}

// events returns the messages of the events a Publish response takes.
func (f *triggerFixture) events() []string {
	out := []string{}
	evs, _, _ := f.sub.takeAll()
	for _, ef := range evs {
		out = append(out, eventMsg(ef))
	}
	return out
}

// An event item in Sampling mode queues its events and reports them when a
// data item triggers it (Part 4 §5.13.1.6, §7.23).
//
// Regression: an event item that was not in Reporting mode queued nothing.
func TestTriggering_EventItemInSampling(t *testing.T) {
	f := newTriggerFixture(t)
	f.mode(f.event, ua.MonitoringModeSampling)
	f.svc.Subs[f.sub.ID] = append(f.svc.Subs[f.sub.ID], nil)
	f.set(f.node, int32(1))
	f.link(f.data, f.event)
	require.False(t, f.event.evTriggered, "the first trigger occurs after the creation of the link")

	emitN(f.srv, 2, 0)
	require.False(t, f.sub.pendingEvents())
	require.Empty(t, f.events())

	f.set(f.node, int32(2))
	require.True(t, f.sub.pendingEvents())
	// What is queued until the Publish response goes with it, at most the
	// limit of a response at a time.
	emitN(f.srv, 1, 2)
	evs, _, more := f.sub.takeEvents(2, messageLimits{}, 0)
	require.Len(t, evs, 2)
	require.True(t, more)
	f.svc.endTriggers(f.sub.ID)
	require.True(t, f.sub.pendingEvents(), "an event is left to report")
	require.Equal(t, []string{"c"}, f.events())
	f.svc.endTriggers(f.sub.ID)

	// The trigger ends with the Publish response.
	emitN(f.srv, 1, 3)
	require.False(t, f.sub.pendingEvents())
	require.Empty(t, f.events())

	// An event without an item is pending whatever the modes.
	f.sub.queueLooseEvent(&ua.EventFieldList{})
	require.True(t, f.sub.pendingEvents())
	evs, _, _ = f.sub.takeAll()
	require.Len(t, evs, 1)

	// A trigger without anything to report ends with the publishing cycle.
	f.set(f.node, int32(3))
	require.Equal(t, []string{"d"}, f.events())
	f.set(f.node, int32(4))
	f.svc.endTriggers(f.sub.ID)
	emitN(f.srv, 1, 4)
	require.Empty(t, f.events())

	// "Setting the mode to DISABLED causes all queued Notifications to be
	// deleted" (§5.13.4.1).
	f.mode(f.event, ua.MonitoringModeDisabled)
	require.Empty(t, f.event.events)
	emitN(f.srv, 1, 5)
	f.mode(f.event, ua.MonitoringModeReporting)
	require.Empty(t, f.events())
	emitN(f.srv, 1, 6)
	require.Equal(t, []string{"g"}, f.events())
}

// A triggering event item triggers when it queues an event, whether it is
// reported or not; one that is disabled does not (Part 4 §5.13.1.6).
func TestTriggering_ByEventItem(t *testing.T) {
	for _, c := range []struct {
		mode    ua.MonitoringMode
		events  []string
		reports bool
	}{
		{ua.MonitoringModeReporting, []string{"a"}, true},
		{ua.MonitoringModeSampling, []string{}, true},
		{ua.MonitoringModeDisabled, []string{}, false},
	} {
		f := newTriggerFixture(t)
		f.mode(f.data, ua.MonitoringModeSampling)
		f.mode(f.event, c.mode)
		f.link(f.event, f.data)
		f.set(f.node, int32(1))
		require.Empty(t, f.drain())
		emitN(f.srv, 1, 0)
		require.Equal(t, c.reports, f.svc.PendingReportableNotifications(f.sub.ID))
		if c.reports {
			require.Equal(t, []any{int32(1)}, f.drain())
		} else {
			require.Empty(t, f.drain())
		}
		require.Equal(t, c.events, f.events())
		f.svc.endTriggers(f.sub.ID)
		f.set(f.node, int32(2))
		require.Empty(t, f.drain(), "nothing triggered since")

		// The same by Server.EmitEvent.
		require.NoError(t, f.srv.EmitEvent(ua.NewNumericNodeID(0, id.Server), &ua.EventFieldList{}))
		require.Equal(t, c.reports, len(f.drain()) == 1)
	}
}

// A data item in Sampling mode triggers without being reported; a disabled
// one does not trigger (Part 4 §5.13.1.6).
//
// Regression: an item triggered only when it was reported.
func TestTriggering_ByDataItemInSampling(t *testing.T) {
	f := newTriggerFixture(t)
	other := f.add(1001, f.samplerFixture.node("rw_float64"), nil)
	f.mode(other, ua.MonitoringModeSampling)
	f.mode(f.data, ua.MonitoringModeSampling)
	f.link(f.data, other)
	f.set(f.samplerFixture.node("rw_float64"), 1.5)
	require.Empty(t, f.drain())
	f.set(f.node, int32(1))
	require.Equal(t, []any{1.5}, f.drain(), "the triggering item is not reported")

	f.mode(other, ua.MonitoringModeDisabled)
	f.set(f.node, int32(2))
	require.False(t, other.triggered)
	require.Empty(t, f.drain())

	f.svc.Mu.Lock()
	other.Mode, f.data.Mode = ua.MonitoringModeSampling, ua.MonitoringModeDisabled
	f.svc.triggerLocked(f.data)
	require.False(t, other.triggered)
	f.svc.Mu.Unlock()
}

// An item that is enabled reports its first sample as soon as possible (Part 4
// §5.13.1.3), and a triggering item that is enabled after its links are made
// brings the first samples of the items it triggers with it (§5.13.1.6).
//
// Regression: an item enabled from Disabled took no sample until its value
// changed, so neither it nor the items it triggers were reported.
func TestSetMonitoringMode_EnabledItemReportsFirstSample(t *testing.T) {
	f := newTriggerFixture(t)
	f.set(f.node, int32(4))
	f.drain()
	f.mode(f.data, ua.MonitoringModeDisabled)
	require.Empty(t, f.drain())
	f.mode(f.data, ua.MonitoringModeReporting)
	require.Equal(t, []any{int32(4)}, f.drain(), "the first sample of the enabled item")

	f.set(f.samplerFixture.node("rw_float64"), 2.5)
	other := f.add(1001, f.samplerFixture.node("rw_float64"), func(item *MonitoredItem) { item.Mode = ua.MonitoringModeDisabled })
	f.mode(other, ua.MonitoringModeSampling)
	require.Equal(t, []any{2.5}, f.queued(other), "a sample is queued when the item is enabled in Sampling mode")
	require.Empty(t, f.drain(), "an item in Sampling mode is not reported by itself")
	f.mode(f.data, ua.MonitoringModeDisabled)
	f.link(f.data, other)
	f.mode(f.data, ua.MonitoringModeReporting)
	require.ElementsMatch(t, []any{int32(4), 2.5}, f.drain(), "the triggering item's first sample brings the triggered one")
}

// A triggering item enabled in Sampling mode queues its first sample, which
// triggers the items it links to without being reported itself (Part 4
// §5.13.1.3, §5.13.1.6: "If the monitoring mode of the triggering item is
// SAMPLING, then it is not reported when the triggering item triggers the
// items to report").
func TestSetMonitoringMode_EnabledSamplingTriggerReportsLinked(t *testing.T) {
	f := newTriggerFixture(t)
	f.set(f.node, int32(6))
	f.set(f.samplerFixture.node("rw_float64"), 3.5)
	f.drain()
	other := f.add(1001, f.samplerFixture.node("rw_float64"), func(item *MonitoredItem) { item.Mode = ua.MonitoringModeDisabled })
	f.mode(other, ua.MonitoringModeSampling)
	require.Equal(t, []any{3.5}, f.queued(other))
	f.mode(f.data, ua.MonitoringModeDisabled)
	f.link(f.data, other)
	require.Empty(t, f.drain(), "a Disabled triggering item does not trigger")

	f.mode(f.data, ua.MonitoringModeSampling)
	require.Equal(t, []any{int32(6)}, f.queued(f.data), "the first sample is queued")
	require.Equal(t, []any{3.5}, f.drain(), "the linked item is reported, the triggering one is not")
}

// The first sample of an enabled item is the starting point of its next
// sampling interval (Part 4 §5.13.1.3): a change right after it waits for the
// interval to end.
func TestSetMonitoringMode_EnabledSampleStartsInterval(t *testing.T) {
	f := newTriggerFixture(t)
	item := f.add(1001, f.samplerFixture.node("rw_float64"), func(mi *MonitoredItem) {
		mi.Mode = ua.MonitoringModeDisabled
		mi.samplingInterval = time.Hour
		mi.lastSampled = time.Now().Add(-2 * time.Hour)
	})
	f.drain()
	before := time.Now()
	f.mode(item, ua.MonitoringModeReporting)
	require.Len(t, f.drain(), 1, "the first sample")
	f.svc.Mu.Lock()
	started := item.lastSampled
	f.svc.Mu.Unlock()
	require.False(t, started.Before(before), "the interval starts at the first sample")

	f.set(f.samplerFixture.node("rw_float64"), 4.5)
	require.Empty(t, f.drain(), "a change within the interval waits")
	f.svc.Mu.Lock()
	defer f.svc.Mu.Unlock()
	require.Equal(t, started.Add(time.Hour), item.sampleDue)
}

// A calculated aggregate triggers as a sample does.
func TestTriggering_ByAggregateItem(t *testing.T) {
	f := newAggregateFixture(t, id.AggregateFunctionCount, time.Second, ua.TimestampsToReturnBoth)
	linked := &MonitoredItem{ID: 99, Sub: f.sub, Mode: ua.MonitoringModeSampling}
	f.svc.Mu.Lock()
	f.svc.Items[linked.ID] = linked
	f.item.triggers = map[uint32]struct{}{linked.ID: {}}
	f.svc.Mu.Unlock()
	f.svc.calculateAggregates(f.sub.ID, aggT0.Add(999*time.Millisecond))
	require.False(t, linked.triggered)
	f.svc.calculateAggregates(f.sub.ID, aggT0.Add(time.Second))
	require.True(t, linked.triggered)
}

// ConditionRefresh reports to the items in Sampling mode what they queue.
func TestConditionRefresh_SamplingItem(t *testing.T) {
	f := newTriggerFixture(t)
	f.mode(f.event, ua.MonitoringModeSampling)
	f.link(f.data, f.event)
	sess, _ := f.sub.sessionChannel()
	ctx := new(Server).withMethodCaller(context.Background(), sess, nil)
	require.Equal(t, ua.StatusOK, f.srv.conditionRefresh(ctx, f.sub.ID, 0, false))
	require.Empty(t, f.events())
	f.set(f.node, int32(1))
	require.Len(t, f.events(), 2, "the start and the end of the refresh")

	f.mode(f.event, ua.MonitoringModeDisabled)
	require.Equal(t, ua.StatusOK, f.srv.conditionRefresh(ctx, f.sub.ID, 0, false))
	f.mode(f.event, ua.MonitoringModeReporting)
	require.Empty(t, f.events())
}
