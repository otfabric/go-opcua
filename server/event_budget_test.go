// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// eventItems creates n event items on the Server Object with the EventFilter f.
func eventItems(t *testing.T, srv *Server, hdr *ua.RequestHeader, subID uint32, n int, queue uint32, f *ua.EventFilter) []*MonitoredItem {
	t.Helper()
	items := make([]*MonitoredItem, 0, n)
	for range n {
		req := eventItemRequest(queue, true)
		req.RequestedParameters.Filter = ua.NewExtensionObject(f)
		resp, err := srv.MonitoredItemService.CreateMonitoredItems(t.Context(), nil, &ua.CreateMonitoredItemsRequest{
			RequestHeader: hdr, SubscriptionID: subID, TimestampsToReturn: ua.TimestampsToReturnBoth,
			ItemsToCreate: []*ua.MonitoredItemCreateRequest{req},
		}, 1)
		require.NoError(t, err)
		r := resp.(*ua.CreateMonitoredItemsResponse).Results[0]
		require.Equal(t, ua.StatusOK, r.StatusCode)
		items = append(items, srv.MonitoredItemService.Items[r.MonitoredItemID])
	}
	return items
}

// queuedFields are the fields of the events of sub, without the overflow
// events, and how many of these there are.
func queuedFields(sub *Subscription) (fields, markers int) {
	sub.evMu.Lock()
	defer sub.evMu.Unlock()
	for it := range sub.evItems {
		for _, e := range it.events {
			if e.overflow {
				markers++
			} else {
				fields += len(e.ef.EventFields)
			}
		}
	}
	return fields, markers
}

// TestEventQueueBudget: the queues of the event items of a subscription have a
// bounded number of fields together, also those of a ConditionRefresh; a queue
// without room overflows.
func TestEventQueueBudget(t *testing.T) {
	t.Parallel()
	srv, _, src := alarmTestServer(t)
	_, err := srv.AddCondition(ConditionConfig{Name: "A", Source: src.ID()})
	require.NoError(t, err)
	sub, hdr := newItemTestSub(t, srv, 1)
	const n = 500
	items := eventItems(t, srv, hdr, 1, n, 1, &ua.EventFilter{SelectClauses: nodeIDClauses(maxSelectClauses)})
	ctx := sessionCallerCtx(sub.Session)
	for range 10 {
		require.Equal(t, ua.StatusOK, srv.conditionRefresh(ctx, 1, 0, false))
	}
	// A commit waits for the delivery itself, but not for ever.
	srv.modelJournal().waitIdle()
	fields, markers := queuedFields(sub)
	require.LessOrEqual(t, fields, maxSubscriptionEventFields)
	require.Equal(t, n, markers, "every item says that events were lost")
	require.Positive(t, sub.evWeight)
	require.Equal(t, sub.evWeight, sub.Session.eventWeight.Load())

	// The room comes back with the events taken, and with the items deleted.
	_, _, more := sub.takeAll()
	require.False(t, more)
	require.Zero(t, sub.evWeight)
	require.Zero(t, sub.Session.eventWeight.Load())
	emitN(srv, 1, 0)
	srv.modelJournal().waitIdle()
	require.Positive(t, sub.evWeight)
	srv.MonitoredItemService.DeleteSub(1)
	require.Zero(t, sub.Session.eventWeight.Load())
	sub.queueEvent(items[0], &ua.EventFieldList{EventFields: []*ua.Variant{nil}}, false, nil)
	sub.loseEvent(items[0])
	require.Zero(t, sub.Session.eventWeight.Load(), "a deleted item queues nothing")
	require.False(t, sub.pendingEvents())
}

// TestEventQueueBudget_Overflow: which events are lost without room.
func TestEventQueueBudget_Overflow(t *testing.T) {
	srv := newTestServer()
	sub, hdr := newItemTestSub(t, srv, 1)
	item := newEventItem(t, srv, hdr, 1, 100, true)
	event := func(n int) *ua.EventFieldList { return &ua.EventFieldList{EventFields: make([]*ua.Variant, n)} }
	sizes := func() (out []int) {
		for _, e := range item.events {
			if e.overflow {
				out = append(out, 0)
			} else {
				out = append(out, len(e.ef.EventFields))
			}
		}
		return out
	}
	// All but 10 fields are taken.
	sub.evWeight = maxSubscriptionEventFields - 10
	for range 10 {
		sub.queueEvent(item, event(1), false, nil)
	}
	sub.queueEvent(item, event(5), false, nil)
	require.Equal(t, []int{0, 1, 1, 1, 1, 1, 5}, sizes(), "the oldest are discarded")
	require.Equal(t, uint64(1), item.events[0].seq)
	sub.evWeight = maxSubscriptionEventFields // and more are
	sub.queueEvent(item, event(1), false, nil)
	require.Equal(t, []int{0, 1, 1, 1, 1, 5, 1}, sizes())
	sub.queueEvent(item, event(20), false, nil)
	require.Equal(t, []int{0}, sizes(), "there is no room at all")

	item.evDiscardOldest = false
	sub.dropEvents(item)
	sub.evWeight = maxSubscriptionEventFields - 1
	for range 3 {
		sub.queueEvent(item, event(1), false, nil)
	}
	require.Equal(t, []int{1, 0}, sizes(), "the new ones are discarded")

	// The session of another subscription has the budget of the session, and
	// a transferred one takes from that of its new session.
	sub.dropEvents(item)
	sub.evWeight = 0
	old := sub.Session
	old.eventWeight.Store(maxSessionEventFields)
	sub.queueEvent(item, event(1), false, nil)
	require.Equal(t, []int{0}, sizes())
	require.Equal(t, maxSessionEventFields+sub.evWeight, old.eventWeight.Load())
	sub.Mu.Lock()
	sub.moveLocked(srv.sb.NewSession())
	sub.Mu.Unlock()
	sub.queueEvent(item, event(1), false, nil)
	require.Equal(t, []int{0, 1}, sizes())
	require.EqualValues(t, maxSessionEventFields, old.eventWeight.Load())
	require.Equal(t, sub.evWeight, sub.Session.eventWeight.Load())

	// The queues of a durable subscription are larger.
	sub.dropEvents(item)
	sub.durable.Store(true)
	srv.cfg.durable.MaxQueueSize = 2 * maxEventQueueSize
	sub.evWeight = maxSubscriptionEventFields
	sub.queueEvent(item, event(1), false, nil)
	require.Equal(t, []int{1}, sizes())
}

// dropEvents empties the queue of item.
func (s *Subscription) dropEvents(item *MonitoredItem) {
	s.evMu.Lock()
	defer s.evMu.Unlock()
	item.discardEventsLocked()
}

// TestEventWeight: a large field takes more of the budget.
func TestEventWeight(t *testing.T) {
	require.EqualValues(t, 2, eventWeight(&ua.EventFieldList{EventFields: []*ua.Variant{nil, ua.MustVariant("x")}}))
	require.EqualValues(t, 1+1024, eventWeight(&ua.EventFieldList{EventFields: []*ua.Variant{ua.MustVariant(make([]byte, 64<<10))}}))
}

// TestRefreshFilterSteps: the filters of the items of a session take a bounded
// number of steps for each event of a ConditionRefresh; an item that is left
// without says that an event was lost. Those of another session have their own.
func TestRefreshFilterSteps(t *testing.T) {
	srv, _, src := alarmTestServer(t)
	c, err := srv.AddCondition(ConditionConfig{Name: "A", Source: src.ID()})
	require.NoError(t, err)
	require.NoError(t, c.SetActive(true))
	sub, hdr := newItemTestSub(t, srv, 1)
	const n, cost = 500, maxFilterSteps / 4
	text := lit(ua.MustVariant(make([]byte, cost/2)))
	typ := []*ua.SimpleAttributeOperand{{TypeDefinitionID: n0(id.BaseEventType), BrowsePath: []*ua.QualifiedName{{Name: "EventType"}}, AttributeID: ua.AttributeIDValue}}
	eventItems(t, srv, hdr, 1, n, 10, &ua.EventFilter{SelectClauses: typ, WhereClause: &ua.ContentFilter{Elements: []*ua.ContentFilterElement{cfe(ua.FilterOperatorEquals, text, text)}}})
	other, otherHdr := newItemTestSub(t, srv, 2)
	eventItems(t, srv, otherHdr, 2, 1, 10, &ua.EventFilter{SelectClauses: typ})

	counts := func(sub *Subscription) map[uint32]int {
		out := map[uint32]int{}
		evs, _, _ := sub.takeAll()
		for _, e := range evs {
			out[eventType(e)]++
		}
		return out
	}
	require.Equal(t, ua.StatusOK, srv.conditionRefresh(sessionCallerCtx(sub.Session), 1, 0, false))
	srv.modelJournal().waitIdle()
	got := counts(sub)
	require.Equal(t, n, got[id.RefreshStartEventType])
	require.Equal(t, n, got[id.RefreshEndEventType])
	most := maxFilterStepsPerEvent / cost
	require.InDelta(t, most, got[id.AlarmConditionType], 1)
	require.Equal(t, n-got[id.AlarmConditionType], got[id.EventQueueOverflowEventType])

	emitN(srv, 1, 0)
	srv.modelJournal().waitIdle()
	require.InDelta(t, most, counts(sub)[id.BaseEventType], 1)
	require.Equal(t, map[uint32]int{id.BaseEventType: 1}, counts(other))
}

func sessionCallerCtx(sess *session) context.Context {
	return context.WithValue(context.Background(), methodCallerKey{}, &MethodCaller{SessionID: sess.ID})
}

// TestSelectSteps: the fields of an item take steps, those with an IndexRange
// as many as the value they are of has bytes.
func TestSelectSteps(t *testing.T) {
	srv := newTestServer()
	sub, hdr := newItemTestSub(t, srv, 1)
	text := &ua.SimpleAttributeOperand{
		TypeDefinitionID: n0(id.BaseEventType), BrowsePath: []*ua.QualifiedName{{Name: "Text"}}, AttributeID: ua.AttributeIDValue, IndexRange: "0:9",
	}
	items := eventItems(t, srv, hdr, 1, 2, 10, &ua.EventFilter{SelectClauses: []*ua.SimpleAttributeOperand{text}})
	ev := &BaseEvent{EventType: n0(id.BaseEventType), Fields: map[string]*ua.Variant{"Text": ua.MustVariant(strings.Repeat("x", maxFilterStepsPerEvent/2))}}
	budget := &filterBudget{}
	for _, it := range items {
		srv.deliverToItem(it, ev, false, false, budget)
	}
	require.Zero(t, *budget.of(sub.Session))
	evs, _, _ := sub.takeAll()
	require.Len(t, evs, 2)
	require.Equal(t, strings.Repeat("x", 10), evs[0].EventFields[0].Value())
	require.Nil(t, evs[1].EventFields[0].Value(), "an overflow event has no such field")

	// A field of a WhereClause takes them as well, and what is NULL without
	// them is no null value.
	where := &ua.ContentFilter{Elements: []*ua.ContentFilterElement{cfe(ua.FilterOperatorIsNull, ua.NewExtensionObject(text))}}
	require.False(t, srv.evalEventFilter(ev, where, nil))
	require.True(t, srv.evalEventFilter(&BaseEvent{EventType: n0(id.BaseEventType)}, where, nil))
	ev.Fields["Text"] = ua.MustVariant("short")
	require.False(t, srv.evalEventFilter(ev, where, nil))
}

// TestLoseEvent: the overflow event of an event that was not selected.
func TestLoseEvent(t *testing.T) {
	srv := newTestServer()
	sub, hdr := newItemTestSub(t, srv, 1)
	item := newEventItem(t, srv, hdr, 1, 2, true)
	emitN(srv, 2, 0)
	sub.loseEvent(item)
	sub.loseEvent(item)
	evs, _, _ := sub.takeAll()
	require.Len(t, evs, 3)
	require.EqualValues(t, id.EventQueueOverflowEventType, eventType(evs[0]))
	last := newEventItem(t, srv, hdr, 1, 2, false)
	emitN(srv, 1, 0)
	sub.loseEvent(last)
	require.Len(t, last.events, 2)
	require.True(t, last.events[1].overflow)
}

// TestRefreshOutside: a ConditionRefresh does not hold the lock of the request
// while it delivers its events.
func TestRefreshOutside(t *testing.T) {
	srv := newTestServer()
	ac := &movingAccess{}
	srv.cfg.accessController = ac
	sub, hdr := newItemTestSub(t, srv, 1)
	newEventItem(t, srv, hdr, 1, 2, true)
	free := false
	move := func() {
		if free = srv.serviceMu.TryLock(); free {
			srv.serviceMu.Unlock()
		}
	}
	ac.move.Store(&move)
	ctx, unlock := srv.lockService(sessionCallerCtx(sub.Session))
	defer unlock()
	require.Equal(t, ua.StatusOK, srv.conditionRefresh(ctx, 1, 0, false))
	require.True(t, free)
}
