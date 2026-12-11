// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// asyncJournal returns the journal of s with commits that do not wait for
// their delivery, and its dispatcher held until release is called.
func asyncJournal(s *Server) (j *modelJournal, release func()) {
	j = s.modelJournal()
	j.waits = false
	return j, holdDispatcher(j)
}

// types returns the EventTypes of the events r recorded since the last call,
// in order.
func (r *changeRecorder) types() []uint32 {
	r.s.modelJournal().waitIdle()
	r.sub.evMu.Lock()
	defer r.sub.evMu.Unlock()
	var out []uint32
	for _, q := range r.item.events {
		out = append(out, q.ef.EventFields[0].Value().(*ua.NodeID).IntID())
	}
	r.item.events = nil
	return out
}

// baseEvent returns an event of the application.
func baseEvent() *BaseEvent {
	return &BaseEvent{EventType: ua.NewNumericNodeID(0, id.BaseEventType)}
}

// TestEventJournalOrder: the events of the server are delivered after the
// commit, in commit order with the model changes.
func TestEventJournalOrder(t *testing.T) {
	s := newTestServer()
	rec := recordChanges(t, s)
	j, release := asyncJournal(s)
	j.commit(changeRecord(1, ua.ModelChangeStructureVerbMaskNodeAdded))
	s.ReportEvent(baseEvent())
	j.commit(changeRecord(2, ua.ModelChangeStructureVerbMaskNodeAdded))
	require.NoError(t, s.EmitBaseEvent(ua.NewNumericNodeID(0, id.Server), baseEvent()))
	require.Empty(t, rec.item.events, "nothing is delivered before the dispatcher runs")
	release()
	require.Equal(t, []uint32{id.GeneralModelChangeEventType, id.BaseEventType, id.GeneralModelChangeEventType, id.BaseEventType}, rec.types())
}

// TestEventJournalCompressionKeepsEvents: merging the model changes at a
// bound keeps the events in their places; the merged record takes the place
// of the last model change, so no event is delivered before its commit.
func TestEventJournalCompressionKeepsEvents(t *testing.T) {
	s := newTestServer()
	rec := recordChanges(t, s)
	j, release := asyncJournal(s)
	j.commit(changeRecord(1, ua.ModelChangeStructureVerbMaskNodeAdded))
	s.ReportEvent(baseEvent())
	for i := range uint32(journalMaxRecords) {
		j.commit(changeRecord(i, ua.ModelChangeStructureVerbMaskReferenceAdded))
	}
	j.mu.Lock()
	require.Len(t, j.records, 2)
	require.NotNil(t, j.records[0].event)
	require.Nil(t, j.records[1].event)
	require.Equal(t, 1, j.events)
	require.Equal(t, 1, j.models)
	j.mu.Unlock()
	release()
	require.Equal(t, []uint32{id.BaseEventType, id.GeneralModelChangeEventType}, rec.types())
}

// TestEventJournalOverflow: an event past the bound of the journal is not
// kept; each item that would receive it gets an overflow of its event queue
// instead, once, after the events committed before, and the loss is
// counted. The batch being delivered counts against the bound.
func TestEventJournalOverflow(t *testing.T) {
	s := newTestServer()
	rec := recordChanges(t, s)
	j, release := asyncJournal(s)
	s.ReportEvent(baseEvent())
	j.mu.Lock()
	j.events = journalMaxEvents
	j.mu.Unlock()
	s.ReportEvent(baseEvent())
	s.refreshItems([]refreshTarget{{item: rec.item, node: ua.NewNumericNodeID(0, id.Server)}}, baseEvent(), true)
	require.Equal(t, uint64(2), j.statsSnapshot().Overflowed)
	j.mu.Lock()
	require.Len(t, j.records, 2, "the event, then one record of both overflows")
	require.True(t, j.records[1].event.overflow)
	j.events = 1
	j.mu.Unlock()
	require.Empty(t, rec.item.events, "the overflow waits for the events before it")
	release()
	j.waitIdle()
	rec.sub.evMu.Lock()
	require.Len(t, rec.item.events, 2)
	require.False(t, rec.item.events[0].overflow)
	require.True(t, rec.item.events[1].overflow)
	rec.sub.evMu.Unlock()

	// While a batch is delivered, its events count.
	block := make(chan struct{})
	j.deliverFn = func(r *journalRecord) {
		<-block
		j.deliver(r)
	}
	s.ReportEvent(baseEvent())
	require.Eventually(t, func() bool { j.mu.Lock(); defer j.mu.Unlock(); return j.flight == 1 }, 5*time.Second, time.Millisecond)
	j.mu.Lock()
	j.events = journalMaxEvents - 1
	j.mu.Unlock()
	s.ReportEvent(baseEvent())
	require.Equal(t, uint64(3), j.statsSnapshot().Overflowed)
	j.mu.Lock()
	j.events = 0
	j.mu.Unlock()
	close(block)
	j.waitIdle()
}

// TestEventJournalOwnsEvents: the server delivers a copy of the event of the
// application, which may reuse the event, its Fields and its EventID right
// after the call.
func TestEventJournalOwnsEvents(t *testing.T) {
	s := newTestServer()
	rec := recordChanges(t, s)
	j, release := asyncJournal(s)
	ev := &BaseEvent{EventType: ua.NewNumericNodeID(0, id.BaseEventType), EventID: []byte("first"),
		Message: ua.NewLocalizedText("first"), Fields: map[string]*ua.Variant{"EventType": ua.MustVariant(ua.NewNumericNodeID(0, id.BaseEventType))}}
	s.ReportEvent(ev)
	require.NoError(t, s.EmitBaseEvent(ua.NewNumericNodeID(0, id.Server), ev))
	ev.EventID[0] = 'X'
	ev.Message.Text = "changed"
	ev.Fields["EventType"] = ua.MustVariant(ua.NewNumericNodeID(0, id.AuditEventType))
	release()
	require.Equal(t, []uint32{id.BaseEventType, id.BaseEventType}, rec.types())
	_ = j
}

// TestEventJournalClosedStage: an event for an item of a deleted
// subscription is no overflow of that item.
func TestEventJournalClosedStage(t *testing.T) {
	ctrl := &blockingBrowse{release: make(chan struct{})}
	close(ctrl.release)
	s, _ := newModelChangeServer(t, WithAccessController(ctrl))
	defer s.closeModelEvents()
	rec := recordChanges(t, s)
	rec.sub.closeAuthStage()
	s.ReportEvent(baseEvent())
	require.Empty(t, rec.item.events)
}

// TestEventJournalClosed: an event committed after Close is not kept.
func TestEventJournalClosed(t *testing.T) {
	s := newTestServer()
	j := s.modelJournal()
	j.close()
	s.ReportEvent(baseEvent())
	require.Equal(t, uint64(1), j.statsSnapshot().Dropped)
}

// TestEventJournalRefreshOrder: the events of a ConditionRefresh are
// committed with the events of the conditions, so a refresh never overtakes
// an event committed before it (Part 9 §5.5.7).
func TestEventJournalRefreshOrder(t *testing.T) {
	s := newTestServer()
	rec := recordChanges(t, s)
	_, release := asyncJournal(s)
	s.ReportEvent(baseEvent())
	targets := []refreshTarget{{item: rec.item, node: ua.NewNumericNodeID(0, id.Server)}}
	s.refreshItems(targets, s.refreshEvent(id.RefreshStartEventType, "start"), true)
	s.refreshItems(nil, baseEvent(), false)
	s.refreshItems(targets, s.refreshEvent(id.RefreshEndEventType, "end"), true)
	release()
	require.Equal(t, []uint32{id.BaseEventType, id.RefreshStartEventType, id.RefreshEndEventType}, rec.types())
}

// TestEventJournalStaged: with an AccessController, the events and the
// refresh go through the authorization stage of the subscription; a commit
// that waits for its delivery waits for the stages, at most stageWait.
func TestEventJournalStaged(t *testing.T) {
	ctrl := &blockingBrowse{release: make(chan struct{})}
	close(ctrl.release)
	s, ns := newModelChangeServer(t, WithAccessController(ctrl))
	defer s.closeModelEvents()
	rec := recordChanges(t, s)
	server := ua.NewNumericNodeID(0, id.Server)
	s.ReportEvent(baseEvent())
	s.refreshItems([]refreshTarget{{item: rec.item, node: server}}, s.refreshEvent(id.RefreshStartEventType, "start"), true)
	require.Equal(t, []uint32{id.BaseEventType, id.RefreshStartEventType}, rec.types())

	// A decision that does not return: the commit stops waiting.
	waiting := &blockingBrowse{release: make(chan struct{})}
	defer close(waiting.release)
	s.cfg.accessController = waiting
	s.modelJournal().stageWait = 10 * time.Millisecond
	a := NewFolderNode(ua.NewStringNodeID(ns.ID(), "A"), "A")
	ns.AddNode(a)
	start := time.Now()
	s.ReportEvent(modelChangeEvent([]*ua.ExtensionObject{ua.NewExtensionObject(
		&ua.ModelChangeStructureDataType{Affected: a.ID(), Verb: uint8(ua.ModelChangeStructureVerbMaskNodeAdded)})}, nil, false))
	require.Less(t, time.Since(start), time.Second)
}

// TestEventJournalReentrant: an event committed while the dispatcher
// delivers, by the dispatcher itself, does not wait for its own delivery.
func TestEventJournalReentrant(t *testing.T) {
	s := newTestServer()
	rec := recordChanges(t, s)
	j := s.modelJournal()
	var once sync.Once
	j.deliverFn = func(r *journalRecord) {
		j.deliver(r)
		once.Do(func() { s.ReportEvent(baseEvent()) })
	}
	s.ReportEvent(baseEvent())
	require.Len(t, rec.types(), 2)
}

// TestEventJournalItemCreatedLater: an event item gets the events committed
// after it was created, not those committed before and delivered later.
func TestEventJournalItemCreatedLater(t *testing.T) {
	s := newTestServer()
	rec := recordChanges(t, s)
	j, release := asyncJournal(s)
	s.ReportEvent(baseEvent())
	// The item is created now, after the first event was committed.
	rec.item.since = j.position()
	s.ReportEvent(baseEvent())
	release()
	require.Equal(t, []uint32{id.BaseEventType}, rec.types())
}

// TestEventJournalItemEnabledLater: an event item that was Disabled does not
// get the events committed before it was enabled and delivered after
// (Part 4 §7.23).
func TestEventJournalItemEnabledLater(t *testing.T) {
	f := newTriggerFixture(t)
	f.mode(f.event, ua.MonitoringModeDisabled)
	j, release := asyncJournal(f.srv)
	emitN(f.srv, 1, 0)
	f.mode(f.event, ua.MonitoringModeReporting)
	emitN(f.srv, 1, 1)
	release()
	j.waitIdle()
	require.Len(t, f.events(), 1)
}

// TestEventJournalCommitWaitBounded: in the tests, a commit waits for its
// delivery at most stageWait.
func TestEventJournalCommitWaitBounded(t *testing.T) {
	s := newTestServer()
	j := s.modelJournal()
	j.stageWait = 10 * time.Millisecond
	release := holdDispatcher(j)
	start := time.Now()
	s.ReportEvent(baseEvent())
	require.Less(t, time.Since(start), time.Second)
	release()
	j.waitIdle()
}

// TestEventJournalHistoryEnabledLater: the event history of a notifier and
// a PubSub subscription to its events keep the events committed after they
// were enabled, not those committed before and delivered later.
func TestEventJournalHistoryEnabledLater(t *testing.T) {
	s, _, src := alarmTestServer(t)
	h := NewHistorian()
	h.EnableEvents(src.ID(), 0)
	s.SetHistorian(h)
	j, release := asyncJournal(s)
	ev := func(name string) *BaseEvent {
		return &BaseEvent{EventID: []byte(name), EventType: ua.NewNumericNodeID(0, id.BaseEventType), Time: time.Now()}
	}
	require.NoError(t, s.EmitBaseEvent(src.ID(), ev("before")))
	require.NoError(t, s.EnableEventHistory(src.ID(), EventHistoryOptions{}))
	var got int
	stop, err := serverEventSource{s}.SubscribeEvents(context.Background(),
		&ua.PublishedEventsDataType{EventNotifier: src.ID(), SelectedFields: []*ua.SimpleAttributeOperand{{
			TypeDefinitionID: ua.NewNumericNodeID(0, id.BaseEventType), BrowsePath: []*ua.QualifiedName{{Name: "EventType"}}, AttributeID: ua.AttributeIDValue}}},
		func([]*ua.Variant) { got++ })
	require.NoError(t, err)
	defer stop()
	require.NoError(t, s.EmitBaseEvent(src.ID(), ev("after")))
	release()
	j.waitIdle()
	settle(s)
	evs, _, st := h.ReadEvents(src.ID(), time.Time{}, time.Now().Add(time.Hour), 0, nil, nil)
	require.Equal(t, ua.StatusOK, st)
	require.Len(t, evs, 1)
	require.Equal(t, "after", string(evs[0].EventID()))
	require.Equal(t, 1, got)
}

// TestEventJournalHistoryEnabledAgain: enabling the event history of a
// notifier again keeps the position of its first enabling, so the events
// committed in between are kept.
func TestEventJournalHistoryEnabledAgain(t *testing.T) {
	s, _, src := alarmTestServer(t)
	h := NewHistorian()
	h.EnableEvents(src.ID(), 0)
	s.SetHistorian(h)
	j, release := asyncJournal(s)
	require.NoError(t, s.EnableEventHistory(src.ID(), EventHistoryOptions{}))
	require.NoError(t, s.EmitBaseEvent(src.ID(), &BaseEvent{EventID: []byte("kept"), EventType: ua.NewNumericNodeID(0, id.BaseEventType), Time: time.Now()}))
	require.NoError(t, s.EnableEventHistory(src.ID(), EventHistoryOptions{Writable: true}))
	release()
	j.waitIdle()
	settle(s)
	evs, _, st := h.ReadEvents(src.ID(), time.Time{}, time.Now().Add(time.Hour), 0, nil, nil)
	require.Equal(t, ua.StatusOK, st)
	require.Len(t, evs, 1)
	require.Equal(t, "kept", string(evs[0].EventID()))
}
