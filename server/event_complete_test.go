// SPDX-License-Identifier: MIT

package server

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// baseFields are the fields the test items select, in this order.
var baseFields = []string{"EventId", "EventType", "Time", "ReceiveTime", "Message", "SourceNode"}

// watchNode adds an event item on n, with its filter on the EventType ofType
// (nil: none); next returns the fields of the next event.
func watchNode(s *Server, n *ua.NodeID, itemID uint32, ofType *ua.NodeID) (next func() ([]any, bool)) {
	sub := NewSubscription()
	sub.srv = s.SubscriptionService
	sub.ID = itemID
	sub.Session = s.sb.NewSession()
	sub.Session.setRoles(adminRoles())
	item := &MonitoredItem{ID: itemID, Sub: sub, Mode: ua.MonitoringModeReporting,
		Req: &ua.MonitoredItemCreateRequest{ItemToMonitor: &ua.ReadValueID{NodeID: n}, RequestedParameters: &ua.MonitoringParameters{}}}
	s.MonitoredItemService.Mu.Lock()
	s.MonitoredItemService.Nodes[n.String()] = append(s.MonitoredItemService.Nodes[n.String()], item)
	s.MonitoredItemService.Mu.Unlock()
	s.eventItems.register(itemID, &EventMonitoredItem{SelectClauses: ua.NewEventFilter().Select(baseFields...).Build().SelectClauses, OfTypeNodeID: ofType})
	return func() ([]any, bool) {
		ef, ok := nextQueuedEvent(sub)
		if !ok {
			return nil, false
		}
		out := make([]any, len(ef.EventFields))
		for i, v := range ef.EventFields {
			out[i] = v.Value()
		}
		return out, true
	}
}

// What an application leaves unset is the server's (Part 5 §6.4.2); what it
// set stays, and its BaseEvent does not change.
func TestEventCompleted(t *testing.T) {
	t.Parallel()
	s, _, src := alarmTestServer(t)
	next := watchNode(s, src.ID(), 1, nil)
	alarms := watchNode(s, src.ID(), 2, ua.NewNumericNodeID(0, id.AlarmConditionType))
	require.NoError(t, s.EmitBaseEvent(src.ID(), nil))

	// Nothing set.
	empty := &BaseEvent{}
	before := s.now()
	require.NoError(t, s.EmitBaseEvent(src.ID(), empty))
	f, ok := next()
	require.True(t, ok)
	require.Len(t, f[0], 16)
	require.True(t, ua.NewNumericNodeID(0, id.BaseEventType).Equal(f[1].(*ua.NodeID)))
	require.False(t, f[2].(time.Time).Before(before))
	require.Equal(t, f[2], f[3])
	require.Equal(t, src.BrowseName().Name, f[4].(*ua.LocalizedText).Text, "the BrowseName of the notifier")
	require.Equal(t, &BaseEvent{}, empty, "the event of the application is not changed")
	_, ok = alarms()
	require.False(t, ok, "a BaseEventType event is no alarm")

	// The same BaseEvent again is another event.
	require.NoError(t, s.EmitBaseEvent(src.ID(), empty))
	g, _ := next()
	require.NotEqual(t, f[0], g[0])

	// Everything set.
	when, received := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC), time.Date(2021, 1, 2, 3, 4, 5, 0, time.UTC)
	full := &BaseEvent{EventID: []byte("mine"), EventType: ua.NewNumericNodeID(0, id.SystemEventType), SourceNode: ua.NewNumericNodeID(0, id.Server),
		Time: when, Message: ua.NewLocalizedText("text"), Fields: map[string]*ua.Variant{"ReceiveTime": ua.MustVariant(received)}}
	require.NoError(t, s.EmitBaseEvent(src.ID(), full))
	f, _ = next()
	require.Equal(t, []byte("mine"), f[0])
	require.Equal(t, uint32(id.SystemEventType), f[1].(*ua.NodeID).IntID())
	require.Equal(t, []any{when, received}, f[2:4])
	require.Equal(t, "text", f[4].(*ua.LocalizedText).Text)

	// The Time set, a null ReceiveTime, an empty Message: the BrowseName of
	// the SourceNode.
	require.NoError(t, s.EmitBaseEvent(src.ID(), &BaseEvent{EventID: []byte("x"), EventType: full.EventType, Time: when,
		SourceNode: ua.NewNumericNodeID(0, id.Server), Message: ua.NewLocalizedText(""),
		Fields: map[string]*ua.Variant{"ReceiveTime": {}}}))
	f, _ = next()
	require.Equal(t, when, f[2])
	require.False(t, f[3].(time.Time).Before(before), "the ReceiveTime is the time of the report")
	require.Equal(t, "Server", f[4].(*ua.LocalizedText).Text)

	// No node has a BrowseName: the Message stays null.
	gone := ua.NewStringNodeID(1, "gone")
	next = watchNode(s, gone, 3, nil)
	require.NoError(t, s.EmitBaseEvent(gone, &BaseEvent{}))
	f, _ = next()
	require.Nil(t, f[4])

	// An event the server builds for one item: received when it occurred.
	ev := s.refreshEvent(id.RefreshStartEventType, "refresh")
	require.Equal(t, ev.Time, resolveBaseEventField(ev, "ReceiveTime").Value())
}

// The history keeps the event the items receive.
func TestEventCompletedInHistory(t *testing.T) {
	s, _, h, src := eventHistoryServer(t)
	next := watchNode(s, src.ID(), 1, nil)
	require.NoError(t, s.EmitBaseEvent(src.ID(), &BaseEvent{}))
	f, _ := next()
	settle(s)
	events, _, st := h.ReadEvents(src.ID(), time.Time{}, s.now().Add(time.Hour), 1, nil, nil)
	require.Equal(t, ua.StatusOK, st)
	require.Len(t, events, 1)
	require.Equal(t, f[0], any(events[0].EventID()))
	require.Equal(t, f[2], any(events[0].Time()))
	require.Equal(t, f[3], events[0].field("ReceiveTime"))
}

// ReportEvent reports one event at the Server Object (Part 5 §8.3.2), the
// notifiers and those above them (Part 3 §7.18), once at each.
func TestReportEvent(t *testing.T) {
	t.Parallel()
	s, _, src := alarmTestServer(t)
	srvID := ua.NewNumericNodeID(0, id.Server)
	ns := s.Namespaces()[src.ID().Namespace()]
	node := func(name string) *Node {
		n := NewFolderNode(ua.NewStringNodeID(src.ID().Namespace(), name), name)
		ns.AddNode(n)
		return n
	}
	// plant -> area -> src and plant -> src; the Server refers to plant.
	area, plant, other := node("area"), node("plant"), node("other")
	linkChild(area, src, id.HasNotifier)
	linkChild(plant, area, id.HasNotifier)
	linkChild(plant, src, id.HasNotifier)
	linkChild(s.ownNode(id.Server), plant, id.HasNotifier)
	linkChild(other, src, id.Organizes)
	var items []func() ([]any, bool)
	for i, n := range []*ua.NodeID{srvID, src.ID(), area.ID(), plant.ID()} {
		items = append(items, watchNode(s, n, uint32(i+1), nil))
	}
	not := watchNode(s, other.ID(), 9, nil)

	s.ReportEvent(nil, src.ID())
	ev := &BaseEvent{}
	s.ReportEvent(ev, src.ID(), nil, src.ID(), srvID, ua.NewStringNodeID(1, "unknown"))
	require.Equal(t, &BaseEvent{}, ev)
	var first []any
	for i, next := range items {
		f, ok := next()
		require.True(t, ok, "item %d", i)
		if first == nil {
			first = f
		}
		require.Equal(t, first, f, "one event")
		_, again := next()
		require.False(t, again, "item %d: once", i)
	}
	require.Equal(t, src.BrowseName().Name, first[4].(*ua.LocalizedText).Text)
	_, ok := not()
	require.False(t, ok, "Organizes is no notifier hierarchy")

	// Without a notifier: the Server Object.
	s.ReportEvent(ev)
	f, ok := items[0]()
	require.True(t, ok)
	require.Equal(t, "Server", f[4].(*ua.LocalizedText).Text)
	_, ok = items[1]()
	require.False(t, ok)

	// An audit event has the Server as its SourceNode when it has none
	// (Part 5 §6.4.3), and takes the same way.
	s.SetAuditing(true)
	require.True(t, s.ReportAuditEvent(callerCtx(nil), &BaseEvent{EventType: ua.NewNumericNodeID(0, id.AuditEventType)}, src.ID()))
	for i, next := range items {
		f, ok := next()
		require.True(t, ok, "item %d", i)
		require.True(t, srvID.Equal(f[5].(*ua.NodeID)))
		require.IsType(t, time.Time{}, f[3])
	}
}

// TestEventSeverity: "Values will range from 1 to 1 000" (Part 5 §6.4.2). An
// event of the application is reported with the Severity in the range; the
// BaseEvent is not changed.
//
// Regression: 0 and values above 1000 were reported as they were.
func TestEventSeverity(t *testing.T) {
	s, _, pump := alarmTestServer(t)
	next := watchFields(t, s, pump.ID(), 1, "Severity")
	for set, want := range map[uint16]uint16{0: 1, 1: 1, 500: 500, 1000: 1000, 1001: 1000, 65535: 1000} {
		ev := sampleBaseEvent(set)
		require.NoError(t, s.EmitBaseEvent(pump.ID(), ev))
		require.Equal(t, set, ev.Severity)
		evs := next()
		require.Len(t, evs, 1)
		require.Equal(t, want, evs[0]["Severity"])
	}
}
