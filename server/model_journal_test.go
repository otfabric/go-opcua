// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/callback"
	"github.com/otfabric/go-opcua/ua"
)

// changeRecord is a record of one model change of the Server Object with the
// change of the Node ns=1;i=n and verb.
func changeRecord(n uint32, verb ua.ModelChangeStructureVerbMask) *journalRecord {
	return &journalRecord{at: time.Now(), sources: []journalSource{{
		node: ua.NewNumericNodeID(0, id.Server), kind: journalModel,
		changes: []*ua.ExtensionObject{ua.NewExtensionObject(&ua.ModelChangeStructureDataType{
			Affected: ua.NewNumericNodeID(1, n), Verb: uint8(verb)})},
	}}}
}

// holdDispatcher keeps the journal from starting its dispatcher, so that
// records stay undelivered; the returned function starts it.
func holdDispatcher(j *modelJournal) (release func()) {
	j.mu.Lock()
	j.running = true
	j.wg.Add(1)
	j.mu.Unlock()
	return func() { go j.run() }
}

// TestModelJournalOrder: the records are delivered in commit order, and the
// changes of a record keep their order.
func TestModelJournalOrder(t *testing.T) {
	s := newTestServer()
	rec := recordChanges(t, s)
	const n = 50 // within the queue of the recorder
	for i := range uint32(n) {
		s.modelJournal().commit(changeRecord(i, ua.ModelChangeStructureVerbMaskReferenceAdded))
	}
	evs := rec.take(t)
	require.Len(t, evs, n)
	for i, ev := range evs {
		require.Len(t, ev.changes, 1)
		require.Equal(t, uint32(i), ev.changes[0].Affected.IntID(), "event %d", i)
	}
	st := s.modelJournal().statsSnapshot()
	require.Equal(t, uint64(n), st.Committed)
	require.Equal(t, uint64(n), st.Delivered)
}

// TestModelJournalNoLostSequence: an update whose goroutine panics or ends
// after its commit, or panics while it notes its changes, is delivered, and
// so is every later one (design §14.2, "Model commit fails before handoff").
func TestModelJournalNoLostSequence(t *testing.T) {
	s, ns := newModelChangeServer(t)
	a := NewFolderNode(ua.NewStringNodeID(ns.ID(), "A"), "A")
	ns.AddNode(a)
	ns.AddNodeVersion(a)
	rec := recordChanges(t, s)

	done := make(chan struct{})
	go func() {
		defer close(done)
		s.modelJournal().commit(changeRecord(1, ua.ModelChangeStructureVerbMaskReferenceAdded))
		runtime.Goexit()
	}()
	<-done

	func() {
		defer func() { _ = recover() }()
		mc := s.modelChanges()
		defer mc.flush()
		mc.note(a, ua.ModelChangeStructureVerbMaskReferenceAdded)
		panic("after the change was noted")
	}()

	s.modelJournal().commit(changeRecord(3, ua.ModelChangeStructureVerbMaskReferenceDeleted))
	evs := rec.take(t)
	require.Len(t, evs, 3)
	require.Equal(t, uint32(1), evs[0].changes[0].Affected.IntID())
	require.True(t, evs[1].changes[0].Affected.Equal(a.ID()))
	require.Equal(t, "1", nodeVersion(t, s, a))
	require.Equal(t, uint32(3), evs[2].changes[0].Affected.IntID())
}

// TestModelJournalCompression: at its record bound the journal merges the
// undelivered records into one update, the verbs of each Node ORed, and a
// client gets one event with every change (Part 3 §9.32.4).
func TestModelJournalCompression(t *testing.T) {
	s := newTestServer()
	rec := recordChanges(t, s)
	j := s.modelJournal()
	release := holdDispatcher(j)
	for i := range uint32(journalMaxRecords + 10) {
		verb := ua.ModelChangeStructureVerbMaskReferenceAdded
		if i%2 == 1 {
			verb = ua.ModelChangeStructureVerbMaskReferenceDeleted
		}
		j.commit(changeRecord(i%10, verb))
	}
	j.mu.Lock()
	records := len(j.records)
	j.mu.Unlock()
	require.LessOrEqual(t, records, journalMaxRecords)
	require.NotZero(t, j.statsSnapshot().Compressed)

	release()
	var changes []*ua.ModelChangeStructureDataType
	for _, ev := range rec.take(t) {
		require.Equal(t, uint32(id.GeneralModelChangeEventType), ev.eventType)
		changes = append(changes, ev.changes...)
	}
	verbs := verbsOf(changes)
	require.Len(t, verbs, 10)
	for i := range uint32(10) {
		want := ua.ModelChangeStructureVerbMaskReferenceAdded
		if i%2 == 1 {
			want = ua.ModelChangeStructureVerbMaskReferenceDeleted
		}
		require.Equal(t, want, verbs[ua.NewNumericNodeID(1, i).String()]&want, "node %d", i)
	}
}

// TestModelJournalDegrade: when the merged changes exceed the entry bound,
// each source keeps its own event, a BaseModelChangeEvent without Changes
// (Part 3 §9.32.5): the event of a View is not replaced by the Server's.
func TestModelJournalDegrade(t *testing.T) {
	s := newTestServer()
	rec := recordEvents(s, 90, ua.NewNumericNodeID(0, id.Server))
	j := s.modelJournal()
	release := holdDispatcher(j)
	view := ua.NewNumericNodeID(1, 9999)
	big := func(base uint32) *journalRecord {
		changes := make([]*ua.ExtensionObject, journalMaxEntries/2+1)
		for i := range changes {
			changes[i] = ua.NewExtensionObject(&ua.ModelChangeStructureDataType{Affected: ua.NewNumericNodeID(1, base+uint32(i))})
		}
		return &journalRecord{at: time.Now(), sources: []journalSource{
			{node: ua.NewNumericNodeID(0, id.Server), kind: journalModel, changes: changes},
			{node: view, view: true, name: "V", kind: journalModel, changes: changes[:1]},
		}}
	}
	j.commit(big(0))
	j.commit(big(1 << 20))
	j.mu.Lock()
	require.Len(t, j.records, 1)
	srcs := j.records[0].sources
	require.Len(t, srcs, 2)
	for _, src := range srcs {
		require.True(t, src.base, "%s", src.node)
		require.Empty(t, src.changes)
	}
	require.True(t, srcs[1].view)
	require.Zero(t, j.entries)
	j.mu.Unlock()
	require.Equal(t, uint64(2), j.statsSnapshot().Degraded)

	release()
	evs := rec.take()
	require.Len(t, evs, 2, "the Server's event and the View's, which the Server Object provides too")
	for _, ev := range evs {
		require.Equal(t, uint32(id.BaseModelChangeEventType), ev.typ)
		require.Empty(t, ev.verbs)
	}
	require.Equal(t, "Server", evs[0].name)
	require.Equal(t, "V", evs[1].name)
}

// blockingBrowse is an AccessController whose first CheckBrowse blocks until
// release is closed; it counts its calls.
type blockingBrowse struct {
	DefaultAccessController
	calls   atomic.Int32
	release chan struct{}
}

func (b *blockingBrowse) CheckBrowse(ctx context.Context, _ *Session, _ *ua.NodeID) ua.StatusCode {
	if b.calls.Add(1) == 1 {
		select {
		case <-b.release:
		case <-ctx.Done():
		}
	}
	return ua.StatusOK
}

// TestModelJournalControllerBlocks: an application decision that blocks
// delays only the subscription that waits for it; the dispatcher, the other
// subscriptions and the updates go on (design §6.3 point 4; C1, C7).
func TestModelJournalControllerBlocks(t *testing.T) {
	ctrl := &blockingBrowse{release: make(chan struct{})}
	s, ns := newModelChangeServer(t, WithAccessController(ctrl))
	// The authorization stages run on the executor, closed with the server.
	defer s.closeModelEvents()
	defer close(ctrl.release)
	a := NewFolderNode(ua.NewStringNodeID(ns.ID(), "A"), "A")
	ns.AddNode(a)
	ns.AddNodeVersion(a)
	first := recordChanges(t, s)
	second := recordChanges(t, s)
	second.item.ID = 78
	s.eventItems.register(78, s.eventItems.get(77))

	b := ns.AddNewVariableStringNode("b", int32(1))
	a.AddRef(b, id.HasComponent, true)
	require.Eventually(t, func() bool { return ctrl.calls.Load() >= 1 }, 5*time.Second, time.Millisecond)
	c := ns.AddNewVariableStringNode("c", int32(1))
	a.AddRef(c, id.HasComponent, true)
	require.Equal(t, "2", nodeVersion(t, s, a), "the updates were not held up")

	s.modelJournal().waitIdle()
	require.Equal(t, uint64(2), s.modelJournal().statsSnapshot().Delivered, "the dispatcher was not held up")
	// The first decision blocks the subscription that asked for it, whichever
	// of the two that is; the other gets both events.
	var gotFirst, gotSecond int
	require.Eventually(t, func() bool {
		gotFirst += len(first.takeQueued())
		gotSecond += len(second.takeQueued())
		return gotFirst == 2 || gotSecond == 2
	}, 5*time.Second, time.Millisecond, "one subscription got both events")
	require.Equal(t, 2, gotFirst+gotSecond, "the blocked subscription waits for its decision")
}

// takeQueued returns the events queued so far, without waiting for the
// journal.
func (r *changeRecorder) takeQueued() []recorded {
	r.sub.evMu.Lock()
	defer r.sub.evMu.Unlock()
	var out []recorded
	for range r.item.events {
		out = append(out, recorded{})
	}
	r.item.events = nil
	return out
}

// TestModelJournalClose: Close delivers what was committed before it, and a
// commit after it is dropped; no dispatcher is left running.
func TestModelJournalClose(t *testing.T) {
	s := newTestServer()
	rec := recordChanges(t, s)
	j := s.modelJournal()
	release := holdDispatcher(j)
	j.commit(changeRecord(1, ua.ModelChangeStructureVerbMaskNodeAdded))
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		j.close()
	}()
	require.Eventually(t, func() bool { j.mu.Lock(); defer j.mu.Unlock(); return j.closed }, 5*time.Second, time.Millisecond)
	release()
	wg.Wait()
	j.commit(changeRecord(2, ua.ModelChangeStructureVerbMaskNodeAdded))
	st := j.statsSnapshot()
	require.Equal(t, uint64(1), st.Delivered)
	require.Equal(t, uint64(1), st.Dropped)
	require.Len(t, rec.take(t), 1)
}

// TestModelJournalNoGoroutine: a server whose address space does not change
// runs no dispatcher, and one returns when it delivered everything (C11).
func TestModelJournalNoGoroutine(t *testing.T) {
	s := newTestServer()
	j := s.modelJournal()
	j.mu.Lock()
	require.False(t, j.running)
	j.mu.Unlock()
	j.commit(changeRecord(1, ua.ModelChangeStructureVerbMaskNodeAdded))
	j.waitIdle()
	j.mu.Lock()
	require.False(t, j.running)
	j.mu.Unlock()
}

// TestModelJournalHistoryFails: a history provider that panics or ends the
// goroutine while it records a model change event keeps no event from the
// MonitoredItems, and the journal goes on.
func TestModelJournalHistoryFails(t *testing.T) {
	for _, how := range bothFailures {
		t.Run(string(how), func(t *testing.T) {
			s := newTestServer()
			h := eventHistoryOf(t, s)
			rec := recordChanges(t, s)
			h.arm(how)
			for i := range uint32(3) {
				s.modelJournal().commit(changeRecord(i, ua.ModelChangeStructureVerbMaskNodeAdded))
			}
			evs := rec.take(t)
			require.Len(t, evs, 3)
			require.Equal(t, uint64(3), s.modelJournal().statsSnapshot().Delivered)
		})
	}
}

// TestModelJournalDispatcherExits: a delivery that panics or ends the
// goroutine of the dispatcher (runtime.Goexit) fails its record only: a new
// dispatcher delivers the later ones in order, and the journal goes idle.
func TestModelJournalDispatcherExits(t *testing.T) {
	for _, how := range bothFailures {
		t.Run(string(how), func(t *testing.T) {
			s := newTestServer()
			rec := recordChanges(t, s)
			j := s.modelJournal()
			release := holdDispatcher(j)
			var once sync.Once
			j.deliverFn = func(r *journalRecord) {
				once.Do(how.fail)
				j.deliver(r)
			}
			for i := range uint32(3) {
				j.commit(changeRecord(i, ua.ModelChangeStructureVerbMaskNodeAdded))
			}
			release()
			evs := rec.take(t)
			require.Len(t, evs, 2)
			require.Equal(t, uint32(1), evs[0].changes[0].Affected.IntID())
			require.Equal(t, uint32(2), evs[1].changes[0].Affected.IntID())
			st := j.statsSnapshot()
			require.Equal(t, uint64(1), st.Panicked)
			require.Equal(t, uint64(2), st.Delivered)
		})
	}
}

// ctxBrowse is an AccessController whose CheckBrowse waits for its context.
type ctxBrowse struct {
	DefaultAccessController
	calls atomic.Int32
}

func (b *ctxBrowse) CheckBrowse(ctx context.Context, _ *Session, _ *ua.NodeID) ua.StatusCode {
	b.calls.Add(1)
	<-ctx.Done()
	return ua.StatusOK
}

// TestModelJournalDecisionTimesOut: a decision that does not return within
// the execution limit of the authorization stage gets its context ended and
// denies the event; the stage goes on with the next one.
func TestModelJournalDecisionTimesOut(t *testing.T) {
	ctrl := &ctxBrowse{}
	s, ns := newModelChangeServer(t, WithAccessController(ctrl))
	budgets := callback.DefaultBudgets()
	b := budgets[callback.Authorization]
	b.Limit = 20 * time.Millisecond
	budgets[callback.Authorization] = b
	s.closeCallbacks(context.Background())
	s.cbExec = callback.New(callback.NewAccount(budgets), callback.Config{})
	defer s.closeModelEvents()
	a := NewFolderNode(ua.NewStringNodeID(ns.ID(), "A"), "A")
	ns.AddNode(a)
	ns.AddNodeVersion(a)
	rec := recordChanges(t, s)

	for _, name := range []string{"b", "c"} {
		a.AddRef(ns.AddNewVariableStringNode(name, int32(1)), id.HasComponent, true)
	}
	s.modelJournal().waitIdle()
	stage := rec.sub.authStage(s)
	require.Eventually(t, func() bool { return stage.Stats().TimedOut == 2 }, 5*time.Second, time.Millisecond)
	require.Empty(t, rec.takeQueued(), "a decision that timed out denies")
	require.GreaterOrEqual(t, ctrl.calls.Load(), int32(2))
}

// TestModelJournalMerge: merging per source unions the deleted Nodes, ORs
// the verbs of a Node, keeps one semantic change per Node and entries
// without a Node, and a base event absorbs the changes of its source.
func TestModelJournalMerge(t *testing.T) {
	s := newTestServer()
	j := s.modelJournal()
	server := ua.NewNumericNodeID(0, id.Server)
	view := ua.NewNumericNodeID(1, 500)
	g1, g2 := NewFolderNode(ua.NewNumericNodeID(1, 1), "g1"), NewFolderNode(ua.NewNumericNodeID(1, 2), "g2")
	model := func(n uint32, verb ua.ModelChangeStructureVerbMask) *ua.ExtensionObject {
		return ua.NewExtensionObject(&ua.ModelChangeStructureDataType{Affected: ua.NewNumericNodeID(1, n), Verb: uint8(verb)})
	}
	semantic := func(n uint32) *ua.ExtensionObject {
		return ua.NewExtensionObject(&ua.SemanticChangeStructureDataType{Affected: ua.NewNumericNodeID(1, n)})
	}
	j.mu.Lock()
	j.records = []*journalRecord{
		{sources: []journalSource{
			{node: server, kind: journalModel, changes: []*ua.ExtensionObject{model(10, ua.ModelChangeStructureVerbMaskReferenceAdded)}, gone: []*Node{g1}},
			{node: server, kind: journalSemantic, changes: []*ua.ExtensionObject{semantic(10)}},
			{node: view, view: true, kind: journalModel, changes: []*ua.ExtensionObject{model(10, ua.ModelChangeStructureVerbMaskNodeAdded)}},
		}},
		{sources: []journalSource{
			{node: server, kind: journalModel, changes: []*ua.ExtensionObject{
				model(10, ua.ModelChangeStructureVerbMaskReferenceDeleted),
				model(10, ua.ModelChangeStructureVerbMaskReferenceDeleted),
				ua.NewExtensionObject(nil), ua.NewExtensionObject(nil),
			}, gone: []*Node{g1, g2}},
			{node: server, kind: journalSemantic, changes: []*ua.ExtensionObject{semantic(10), semantic(11)}},
			{node: view, view: true, kind: journalModel, base: true},
			{node: view, view: true, kind: journalModel, changes: []*ua.ExtensionObject{model(12, ua.ModelChangeStructureVerbMaskNodeAdded)}},
		}},
	}
	j.compressLocked()
	merged := j.records
	j.mu.Unlock()
	require.Len(t, merged, 1)
	srcs := merged[0].sources
	require.Len(t, srcs, 3)

	require.Equal(t, []*Node{g1, g2}, srcs[0].gone)
	require.Len(t, srcs[0].changes, 3, "one change of the Node and the two without one")
	mc := srcs[0].changes[0].Value.(*ua.ModelChangeStructureDataType)
	require.Equal(t, uint8(ua.ModelChangeStructureVerbMaskReferenceAdded|ua.ModelChangeStructureVerbMaskReferenceDeleted), mc.Verb)

	require.Len(t, srcs[1].changes, 2, "one semantic change per Node")

	require.True(t, srcs[2].base)
	require.Empty(t, srcs[2].changes, "the base event absorbs the changes of the View")
}

// TestModelJournalCloseBound: what is left when the delivery bound of close
// has passed is dropped; close returns at its wait when a delivery does not.
func TestModelJournalCloseBound(t *testing.T) {
	s := newTestServer()
	j := s.modelJournal()
	release := holdDispatcher(j)
	for i := range uint32(2) {
		j.commit(changeRecord(i, ua.ModelChangeStructureVerbMaskNodeAdded))
	}
	j.mu.Lock()
	j.closed, j.until = true, time.Now().Add(-time.Second)
	j.mu.Unlock()
	release()
	j.waitIdle()
	require.Equal(t, uint64(2), j.statsSnapshot().Dropped)

	s2 := newTestServer()
	j2 := s2.modelJournal()
	block := make(chan struct{})
	j2.deliverFn = func(*journalRecord) { <-block }
	j2.closeWait = 10 * time.Millisecond
	j2.commit(changeRecord(1, ua.ModelChangeStructureVerbMaskNodeAdded))
	start := time.Now()
	j2.close()
	require.Less(t, time.Since(start), time.Second, "close does not wait for a delivery that does not return")
	close(block)
	j2.waitIdle()
}

// TestModelJournalStageFull: an event that the authorization stage of a
// subscription cannot take is an overflow of the MonitoredItem; a stage of
// a deleted subscription takes none.
func TestModelJournalStageFull(t *testing.T) {
	ctrl := &blockingBrowse{release: make(chan struct{})}
	s, ns := newModelChangeServer(t, WithAccessController(ctrl))
	defer s.closeModelEvents()
	defer close(ctrl.release)
	a := NewFolderNode(ua.NewStringNodeID(ns.ID(), "A"), "A")
	ns.AddNode(a)
	rec := recordChanges(t, s)
	server := ua.NewNumericNodeID(0, id.Server)
	// A change of a Node, which the session must be allowed to browse.
	ev := s.completeEvent(server, modelChangeEvent([]*ua.ExtensionObject{ua.NewExtensionObject(
		&ua.ModelChangeStructureDataType{Affected: a.ID(), Verb: uint8(ua.ModelChangeStructureVerbMaskNodeAdded)})}, nil, false))
	for range authStageSize + 2 {
		s.dispatchAt(s.modelJournal().position()+1, []*ua.NodeID{server}, ev, nil)
	}
	stage := rec.sub.authStage(s)
	require.Positive(t, stage.Stats().Dropped)

	rec.sub.closeAuthStage()
	require.False(t, rec.sub.authStage(s).Append(stagedEvent{}), "closed with the subscription")
	fresh := &Subscription{Session: rec.sub.Session}
	fresh.closeAuthStage()
	require.False(t, fresh.authStage(s).Append(stagedEvent{}), "created after the subscription was deleted")
}

// TestModelJournalStageAuditReserve: OBS-R03. With the decision of the
// application blocked, a flood of ordinary events takes at most three
// quarters of the authorization stage; the audit events take the rest, and
// an audit event the stage cannot take is counted as security_event_lost,
// apart from the overflows. The events of a stage closed with its
// subscription are no loss.
func TestModelJournalStageAuditReserve(t *testing.T) {
	ctrl := &blockingBrowse{release: make(chan struct{})}
	s, ns := newModelChangeServer(t, WithAccessController(ctrl))
	defer s.closeModelEvents()
	defer close(ctrl.release)
	a := NewFolderNode(ua.NewStringNodeID(ns.ID(), "A"), "A")
	ns.AddNode(a)
	rec := recordChanges(t, s)
	server := ua.NewNumericNodeID(0, id.Server)
	ev := s.completeEvent(server, modelChangeEvent([]*ua.ExtensionObject{ua.NewExtensionObject(
		&ua.ModelChangeStructureDataType{Affected: a.ID(), Verb: uint8(ua.ModelChangeStructureVerbMaskNodeAdded)})}, nil, false))
	for range authStageSize {
		s.dispatchAt(s.modelJournal().position()+1, []*ua.NodeID{server}, ev, nil)
	}
	stage := rec.sub.authStage(s)
	st := stage.Stats()
	require.Equal(t, authStageSize*3/4, st.Queued, "ordinary events stop at the reserve")
	require.Positive(t, st.Dropped)
	require.Zero(t, s.limits.counts()[LimitSecurityEventLost])

	audit := &BaseEvent{EventType: ua.NewNumericNodeID(0, id.AuditEventType), SourceNode: server, audit: true}
	for range authStageSize / 4 {
		s.stage(stagedEvent{item: rec.item, event: audit})
	}
	st = stage.Stats()
	require.Equal(t, authStageSize, st.Queued)
	require.Zero(t, st.DroppedReserved, "the audit events took the reserve")
	require.Zero(t, s.limits.counts()[LimitSecurityEventLost])
	overflows := s.limits.counts()[LimitQueueOverflow]

	var done sync.WaitGroup
	s.stage(stagedEvent{item: rec.item, event: audit, done: &done})
	done.Wait()
	require.EqualValues(t, 1, stage.Stats().DroppedReserved)
	require.EqualValues(t, 1, s.limits.counts()[LimitSecurityEventLost], "a lost audit is a security loss")
	require.Equal(t, overflows, s.limits.counts()[LimitQueueOverflow], "the item already has its overflow event")

	rec.sub.closeAuthStage()
	require.EqualValues(t, 1, s.limits.counts()[LimitSecurityEventLost], "a deleted subscription loses nothing")
}
