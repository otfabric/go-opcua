// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/callback"
	"github.com/otfabric/go-opcua/internal/goid"
	"github.com/otfabric/go-opcua/ua"
)

// The commit journal of model changes (design docs/design/callback-isolation.md
// §6.3, workstream 2a).
//
// An update of the address space (one service request, one call of the Go API)
// commits its ModelChangeEvents and SemanticChangeEvents by appending one
// owned, immutable record to the journal: a sequence number, the time of the
// commit, and one event obligation per source (the Server Object, and each
// View that reports events and that the update changes). The versions the
// events announce were changed before the append. The append runs no
// application code, never blocks, and never fails: it is the commit point of
// the events. From then on the record belongs to the dispatcher.
//
// One dispatcher goroutine per server, started at the first append, delivers
// the records in sequence order with no lock held: to the event history, to
// PubSub, and to the event queues of the monitored items. An item whose
// event needs a decision of the application (an AccessController other than
// the default, or guards) gets it through the authorization stage of its
// subscription, so the dispatcher never waits for the application; a full
// stage is an overflow of the event queue of the item (Part 4 §5.13.1.5).
// A consumer may change the address space: that update is committed with its
// own sequence number and dispatched after the current one, never inline.
//
// The journal is bounded in records, in change entries and in bytes of the
// undelivered records. At a bound the undelivered records are merged into one
// update (Part 3 §9.32.4): per source, the changes of each Node with the verbs
// ORed. When the merged changes still exceed a bound, each source of the
// merged update is reported with a BaseModelChangeEvent ("re-read this
// source", §9.32.5) and no Changes. Every source keeps its own event: one
// event never stands in for events required at different sources.
//
// The other events of the server (the events of Conditions, audits, the
// events of the application, §6.6, workstream 2b) are committed the same way,
// as one record with a complete event and its notifiers, and so are the
// events of a ConditionRefresh with the items they go to: in commit order
// with the model changes, after the locks of the update are released. They
// are never merged. The merged record of the model changes takes the place of
// the last one it merges, so no event is delivered before its commit. Past
// their own bound (journalMaxEvents, journalMaxEventBytes) events are not
// kept: each item that would receive one gets an overflow of its event queue
// instead (Part 4 §5.13.1.5), and the loss is counted.

const (
	journalMaxRecords = 1024
	journalMaxEntries = 1 << 16
	journalMaxBytes   = 16 << 20
	// journalMaxEvents and journalMaxEventBytes bound the undelivered
	// complete events.
	journalMaxEvents     = 1 << 16
	journalMaxEventBytes = 64 << 20
	// journalCloseBound is how long Close lets the dispatcher deliver what
	// was committed before the server closed.
	journalCloseBound = 5 * time.Second
	// authStageSize is the capacity of the authorization stage of a
	// subscription, in (event, item) pairs.
	authStageSize = 1024
)

// waitForCommits makes a commit of an event wait until the dispatcher
// delivered it, unless the dispatcher commits it. It is set by the tests of
// this package only, so that a test reads the events of a change right after
// it; delivery still runs on the dispatcher.
var waitForCommits bool

// journalKind is the EventType family of an obligation.
type journalKind uint8

const (
	journalModel    journalKind = iota // GeneralModelChangeEvent, or BaseModelChangeEvent when base
	journalSemantic                    // SemanticChangeEvent
)

// journalSource is the event obligation of one source of a record.
type journalSource struct {
	node *ua.NodeID // the Server Object or a View
	view bool
	name string // the SourceName of a View's event, the String part of its BrowseName
	kind journalKind
	// changes are ModelChangeStructureDataType or SemanticChangeStructureDataType
	// values, owned by the record; nil when base.
	changes []*ua.ExtensionObject
	base    bool
	gone    []*Node
}

// journalRecord is one committed update: the model change obligations of its
// sources, or one complete event.
type journalRecord struct {
	seq     uint64
	at      time.Time
	sources []journalSource
	event   *eventRecord
	entries int
	bytes   int64
}

// eventRecord is a complete event and where it goes: the event items of its
// notifiers, or for a ConditionRefresh the items that asked for it.
type eventRecord struct {
	nodes       []*ua.NodeID
	event       *BaseEvent
	items       []refreshTarget
	bypassWhere bool // RefreshStart and RefreshEnd pass every filter (Part 9 §5.5.7)
	// overflow marks the record of events that were not kept: its items get
	// an overflow of their event queue, in order with the events before.
	overflow bool
	// native marks a mandatory audit the server generated: it is not bound
	// by journalMaxEvents and counts in Server.auditPending until it is
	// handed to the event queues (audit_capacity.go).
	native bool
	// staged counts the deliveries of the event in authorization stages,
	// for a commit that waits for them (waitForCommits); nil otherwise.
	staged *sync.WaitGroup
}

// counted reports whether the record counts against the bound of the events:
// an overflow record does not, it is what the bound leaves.
func (e *eventRecord) counted() bool { return !e.overflow && !e.native }

// size estimates the bytes the event retains.
func (e *eventRecord) size() int64 {
	return int64(512 + 64*(len(e.nodes)+len(e.items)) + 96*len(e.event.Fields))
}

// journalStats are the counters of the journal.
type journalStats struct {
	Committed  uint64 // records appended
	Delivered  uint64 // records the dispatcher delivered
	Compressed uint64 // times undelivered records were merged at a bound
	Degraded   uint64 // sources reported with a BaseModelChangeEvent at a bound
	Panicked   uint64 // deliveries of a source that panicked (recovered)
	Dropped    uint64 // records not delivered because the server closed first
	Overflowed uint64 // events not kept past their bound, an overflow of the items
}

// modelJournal is the commit journal of a server.
type modelJournal struct {
	s *Server

	mu      sync.Mutex
	records []*journalRecord // undelivered, in sequence order
	entries int              // of the model records
	bytes   int64            // of the model records
	models  int              // model records
	events  int              // event records
	evBytes int64            // of the event records
	flight  int              // event records of the batch being delivered
	flBytes int64            // of the event records of the batch being delivered
	next    uint64
	running bool      // a dispatcher runs; it returns when nothing is left
	closed  bool      // close was called
	until   time.Time // after close: the end of the delivery of what was committed before
	stats   journalStats

	deliverFn func(*journalRecord) // deliver; replaced by tests
	waits     bool                 // waitForCommits when the journal was made
	stageWait time.Duration        // the longest a commit that waits waits for the stages
	delivered uint64               // the sequence number of the last record delivered or dropped
	runner    uint64               // the goroutine of the dispatcher, when waits
	closeWait time.Duration        // the longest close waits for the dispatcher

	wg   sync.WaitGroup // the dispatcher
	idle *sync.Cond     // signalled when the dispatcher returns
}

func newModelJournal(s *Server) *modelJournal {
	j := &modelJournal{s: s}
	j.deliverFn = j.deliver
	j.waits = waitForCommits
	j.stageWait = journalCloseBound
	j.closeWait = 2 * journalCloseBound
	j.idle = sync.NewCond(&j.mu)
	return j
}

// modelJournal returns the journal of s.
func (s *Server) modelJournal() *modelJournal {
	s.journalOnce.Do(func() { s.journal = newModelJournal(s) })
	return s.journal
}

// commit appends r. It never blocks, runs no application code and never
// fails; after close it drops r, since nothing can receive it any more.
func (j *modelJournal) commit(r *journalRecord) {
	if j == nil || r == nil || len(r.sources) == 0 {
		return
	}
	r.entries, r.bytes = 0, 0
	for i := range r.sources {
		r.entries += len(r.sources[i].changes)
		r.bytes += sourceSize(&r.sources[i])
	}
	j.mu.Lock()
	if j.closed {
		j.stats.Dropped++
		j.mu.Unlock()
		return
	}
	j.next++
	r.seq = j.next
	j.records = append(j.records, r)
	j.entries += r.entries
	j.bytes += r.bytes
	j.models++
	j.stats.Committed++
	if j.models > journalMaxRecords || j.entries > journalMaxEntries || j.bytes > journalMaxBytes {
		j.compressLocked()
	}
	j.startLocked()
	j.mu.Unlock()
}

// commitEvent appends the complete event e. Like commit it never blocks and
// runs no application code. Past the bound of the events, e is not kept and
// each item that would receive it gets an overflow of its event queue.
func (j *modelJournal) commitEvent(e *eventRecord) {
	size := e.size()
	e.native = e.event != nil && e.event.native
	j.mu.Lock()
	if j.closed {
		j.stats.Dropped++
		j.mu.Unlock()
		if e.native {
			j.s.auditsLost(auditClassShutdown, 1, false)
		}
		return
	}
	if e.native {
		// A mandatory audit: its capacity was reserved (audit_capacity.go).
		j.s.auditPending.Add(1)
	} else if j.events+j.flight >= journalMaxEvents || j.evBytes+j.flBytes+size > journalMaxEventBytes {
		// Not kept: its items get an overflow, after the events committed
		// before it. Consecutive overflows are one record.
		j.stats.Overflowed++
		if n := len(j.records); n > 0 && j.records[n-1].event != nil && j.records[n-1].event.overflow {
			last := j.records[n-1].event
			last.nodes = append(last.nodes, e.nodes...)
			last.items = append(last.items, e.items...)
		} else {
			j.next++
			j.records = append(j.records, &journalRecord{seq: j.next, at: time.Now(),
				event: &eventRecord{overflow: true, nodes: slices.Clone(e.nodes), items: slices.Clone(e.items)}})
		}
		j.startLocked()
		j.mu.Unlock()
		return
	}
	if j.waits {
		e.staged = &sync.WaitGroup{}
	}
	j.next++
	seq := j.next
	j.records = append(j.records, &journalRecord{seq: seq, at: time.Now(), event: e})
	if e.counted() {
		j.events++
		j.evBytes += size
	}
	j.stats.Committed++
	j.startLocked()
	wait := j.waits && goid.ID() != j.runner
	if wait {
		// Bounded: a hook of the application that waits for the caller
		// must not hang the tests.
		expired := false
		t := time.AfterFunc(j.stageWait, func() {
			j.mu.Lock()
			expired = true
			j.idle.Broadcast()
			j.mu.Unlock()
		})
		for j.delivered < seq && j.running && !expired {
			j.idle.Wait()
		}
		t.Stop()
	}
	j.mu.Unlock()
	if wait {
		waitBounded(e.staged, j.stageWait)
	}
}

// waitBounded waits for wg, at most for d; it reports whether wg was done.
func waitBounded(wg *sync.WaitGroup, d time.Duration) bool {
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-done:
		return true
	case <-t.C:
		return false
	}
}

// position returns the sequence number of the last record committed.
func (j *modelJournal) position() uint64 {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.next
}

// startLocked starts the dispatcher if none runs. j.mu must be held.
func (j *modelJournal) startLocked() {
	if !j.running {
		// The dispatcher runs while there is something to deliver, so a
		// server without model changes has none (C11).
		j.running = true
		j.wg.Add(1)
		go j.run()
	}
}

// recountLocked computes the counters of the undelivered records. j.mu must
// be held.
func (j *modelJournal) recountLocked() {
	j.entries, j.bytes, j.models, j.events, j.evBytes = 0, 0, 0, 0, 0
	for _, r := range j.records {
		if r.event != nil {
			if r.event.counted() {
				j.events++
				j.evBytes += r.event.size()
			}
			continue
		}
		j.models++
		j.entries += r.entries
		j.bytes += r.bytes
	}
}

// compressLocked merges the undelivered model records into one, which takes
// the place of the last of them; the event records keep theirs. j.mu must be
// held.
func (j *modelJournal) compressLocked() {
	j.stats.Compressed++
	var models []*journalRecord
	for _, r := range j.records {
		if r.event == nil {
			models = append(models, r)
		}
	}
	last := models[len(models)-1]
	merged := &journalRecord{seq: last.seq, at: last.at}
	type key struct {
		node string
		kind journalKind
	}
	index := map[key]*sourceMerge{}
	var order []*sourceMerge
	for _, r := range models {
		for i := range r.sources {
			src := &r.sources[i]
			k := key{src.node.String(), src.kind}
			m, ok := index[k]
			if !ok {
				m = newSourceMerge(src)
				index[k] = m
				order = append(order, m)
			}
			m.add(src)
		}
	}
	for _, m := range order {
		merged.sources = append(merged.sources, m.dst)
	}
	for i := range merged.sources {
		merged.entries += len(merged.sources[i].changes)
		merged.bytes += sourceSize(&merged.sources[i])
	}
	if merged.entries > journalMaxEntries || merged.bytes > journalMaxBytes {
		// Each source keeps its own event, without Changes.
		for i := range merged.sources {
			src := &merged.sources[i]
			src.kind, src.base, src.changes, src.gone = journalModel, true, nil, nil
		}
		// A semantic and a model obligation of one source are one event now.
		var kept []journalSource
		for _, src := range merged.sources {
			if !slices.ContainsFunc(kept, func(k journalSource) bool { return k.node.Equal(src.node) }) {
				kept = append(kept, src)
			}
		}
		merged.sources = kept
		j.stats.Degraded += uint64(len(kept))
		merged.entries, merged.bytes = 0, 0
		for i := range merged.sources {
			merged.bytes += sourceSize(&merged.sources[i])
		}
	}
	records := make([]*journalRecord, 0, len(j.records)-len(models)+1)
	for _, r := range j.records {
		switch {
		case r == last:
			records = append(records, merged)
		case r.event != nil:
			records = append(records, r)
		}
	}
	j.records = records
	j.recountLocked()
}

// sourceMerge merges the obligations of one source and kind: the union of
// the changes per Node with the verbs ORed, and of the deleted Nodes, in the
// order they were first committed. A base obligation absorbs the changes.
type sourceMerge struct {
	dst     journalSource
	changes map[string]int // Affected → index in dst.changes
	gone    map[*Node]bool
}

func newSourceMerge(src *journalSource) *sourceMerge {
	return &sourceMerge{
		dst:     journalSource{node: src.node, view: src.view, name: src.name, kind: src.kind},
		changes: map[string]int{},
		gone:    map[*Node]bool{},
	}
}

func (m *sourceMerge) add(src *journalSource) {
	for _, g := range src.gone {
		if !m.gone[g] {
			m.gone[g] = true
			m.dst.gone = append(m.dst.gone, g)
		}
	}
	if m.dst.base || src.base {
		m.dst.base, m.dst.changes, m.changes = true, nil, nil
		return
	}
	for _, c := range src.changes {
		affected, verb := changeOf(c)
		if affected == nil {
			m.dst.changes = append(m.dst.changes, c)
			continue
		}
		k := affected.String()
		i, ok := m.changes[k]
		if !ok {
			m.changes[k] = len(m.dst.changes)
			m.dst.changes = append(m.dst.changes, c)
			continue
		}
		if mc, ok := m.dst.changes[i].Value.(*ua.ModelChangeStructureDataType); ok && mc.Verb|verb != mc.Verb {
			o := *mc
			o.Verb |= verb
			m.dst.changes[i] = ua.NewExtensionObject(&o)
		}
	}
}

// changeOf returns the Affected Node and the Verb of a change entry.
func changeOf(c *ua.ExtensionObject) (*ua.NodeID, uint8) {
	switch v := c.Value.(type) {
	case *ua.ModelChangeStructureDataType:
		return v.Affected, v.Verb
	case *ua.SemanticChangeStructureDataType:
		return v.Affected, 0
	}
	return nil, 0
}

// sourceSize estimates the bytes an obligation retains: NodeIds, not values.
func sourceSize(src *journalSource) int64 {
	size := int64(64+len(src.name)+8*len(src.gone)) + nodeIDSize(src.node)
	for _, c := range src.changes {
		switch v := c.Value.(type) {
		case *ua.ModelChangeStructureDataType:
			size += 32 + nodeIDSize(v.Affected) + nodeIDSize(v.AffectedType)
		case *ua.SemanticChangeStructureDataType:
			size += 32 + nodeIDSize(v.Affected) + nodeIDSize(v.AffectedType)
		}
	}
	return size
}

func nodeIDSize(n *ua.NodeID) int64 {
	if n == nil {
		return 0
	}
	return int64(16 + len(n.StringID()))
}

// run is the dispatcher: it delivers the undelivered records in sequence
// order, a batch at a time with no lock held, and returns when none is left.
// After close it delivers what was committed before until j.until and drops
// the rest.
func (j *modelJournal) run() {
	if j.waits {
		id := goid.ID()
		j.mu.Lock()
		j.runner = id
		j.mu.Unlock()
	}
	var rest []*journalRecord // of the batch, not yet delivered
	natives := false          // native audit records left the journal
	returned := false
	defer func() {
		r := recover()
		if r != nil {
			logPanic(j.s.cfg.logger, "delivering a model change event", r)
		}
		if r != nil || !returned {
			// Delivery panicked or ended the goroutine (runtime.Goexit):
			// the record it delivered counts as failed, the later ones go
			// to a new dispatcher, ahead of those committed meanwhile.
			if natives {
				j.s.inflight.wakeAudits()
			}
			j.mu.Lock()
			j.stats.Panicked++
			j.records = append(rest, j.records...)
			j.flight, j.flBytes = 0, 0
			j.recountLocked()
			j.wg.Add(1)
			go j.run()
			j.mu.Unlock()
		}
		j.wg.Done()
	}()
	for {
		j.mu.Lock()
		batch := j.records
		j.records = nil
		// The batch counts against the bound of the events until each of
		// its records is delivered.
		j.flight, j.flBytes = j.events, j.evBytes
		j.recountLocked()
		if len(batch) == 0 {
			j.running = false
			j.idle.Broadcast()
			j.mu.Unlock()
			returned = true
			return
		}
		j.mu.Unlock()
		for i, r := range batch {
			if j.expired() {
				j.mu.Lock()
				j.stats.Dropped += uint64(len(batch) - i)
				j.mu.Unlock()
				var lost uint64
				for _, d := range batch[i:] {
					if j.handed(d) {
						lost++
					}
				}
				j.s.auditsLost(auditClassShutdown, lost, false)
				if lost > 0 {
					j.s.inflight.wakeAudits()
				}
				break
			}
			rest = batch[i+1:]
			if j.handed(r) {
				natives = true
			}
			j.deliverFn(r)
			j.mu.Lock()
			j.delivered = r.seq
			if r.event != nil && r.event.counted() {
				j.flight--
				j.flBytes -= r.event.size()
			}
			j.idle.Broadcast()
			j.mu.Unlock()
		}
		j.mu.Lock()
		j.flight, j.flBytes = 0, 0
		j.mu.Unlock()
		if natives {
			// Once per batch: the requests that wait for audit records.
			natives = false
			j.s.inflight.wakeAudits()
		}
		rest = nil
	}
}

// handed releases the capacity of a native audit record that leaves the
// journal, delivered or dropped, and reports whether r was one.
func (j *modelJournal) handed(r *journalRecord) bool {
	if r.event == nil || !r.event.native {
		return false
	}
	j.s.auditPending.Add(-1)
	return true
}

// expired reports whether the delivery bound of close has passed.
func (j *modelJournal) expired() bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.closed && time.Now().After(j.until)
}

// deliver delivers the events of r. The application code it reaches (the
// event history, PubSub, the MonitoredItems) recovers on its own; a panic
// of the library fails the record (run).
func (j *modelJournal) deliver(r *journalRecord) {
	switch {
	case r.event == nil:
		for i := range r.sources {
			j.deliverSource(r, &r.sources[i])
		}
	case r.event.overflow:
		j.s.overflowItems(r.seq, r.event)
	case r.event.items != nil:
		j.s.refreshAt(r.event)
	default:
		j.s.dispatchAt(r.seq, r.event.nodes, r.event.event, r.event.staged)
	}
	j.mu.Lock()
	j.stats.Delivered++
	j.mu.Unlock()
}

// deliverSource delivers the event of one source of r.
func (j *modelJournal) deliverSource(r *journalRecord, src *journalSource) {
	ev := src.event(r.at)
	server := ua.NewNumericNodeID(0, id.Server)
	if !src.view {
		j.s.dispatchAt(r.seq, []*ua.NodeID{server}, j.s.completeEvent(server, ev), nil)
		return
	}
	ev.SourceNode, ev.SourceName = src.node, src.name
	// The Server Object provides the event of a View too, as one Event.
	j.s.dispatchAt(r.seq, []*ua.NodeID{src.node, server}, j.s.completeEvent(src.node, ev), nil)
}

// event returns the event of the obligation, at the time of its commit.
func (src *journalSource) event(at time.Time) *BaseEvent {
	var ev *BaseEvent
	switch {
	case src.kind == journalSemantic && !src.base:
		ev = changeEvent(id.SemanticChangeEventType, "The semantics of a node changed")
		ev.Fields = map[string]*ua.Variant{changesField: ua.MustVariant(src.changes)}
	default:
		ev = modelChangeEvent(src.changes, src.gone, src.base)
	}
	ev.Time = at
	return ev
}

// close stops the journal: what was committed before is delivered within
// journalCloseBound, later commits are dropped. It returns when the
// dispatcher returned, or after closeWait (twice the bound), when a delivery
// does not return.
func (j *modelJournal) close() {
	j.mu.Lock()
	if !j.closed {
		j.closed = true
		j.until = time.Now().Add(journalCloseBound)
	}
	j.mu.Unlock()
	done := make(chan struct{})
	go func() {
		j.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(j.closeWait):
	}
}

// waitIdle waits until every record committed so far was delivered.
func (j *modelJournal) waitIdle() {
	j.mu.Lock()
	defer j.mu.Unlock()
	for j.running {
		j.idle.Wait()
	}
}

// statsSnapshot returns the counters of the journal.
func (j *modelJournal) statsSnapshot() journalStats {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.stats
}

// dispatchAt delivers the complete event at each of nodes from the
// dispatcher: like emitAt, but an item whose event needs a decision of the
// application gets it through the authorization stage of its subscription,
// so the dispatcher never waits for the application.
// seq is the sequence number of the record: an item created after it does
// not get the event. done, when not nil, counts the deliveries left to the
// stages.
func (s *Server) dispatchAt(seq uint64, nodes []*ua.NodeID, event *BaseEvent, done *sync.WaitGroup) {
	budget := &filterBudget{}
	staged := s.asksApplication()
	for _, n := range nodes {
		s.forwardPubSubEvent(seq, n, event)
		s.recordEventHistory(seq, n, event)
		for _, item := range s.eventTargets(n) {
			if seq <= item.since {
				// Created after the commit of the event.
				continue
			}
			if !staged {
				s.deliverToItem(item, event, false, false, budget)
				continue
			}
			s.stage(stagedEvent{item: item, event: event, done: done})
		}
	}
}

// stage hands e to the authorization stage of the subscription of its item.
// An event the stage does not process is handled by stageDropped.
func (s *Server) stage(e stagedEvent) {
	if e.done != nil {
		e.done.Add(1)
	}
	e.item.Sub.authStage(s).Append(e)
}

// stageDropped handles an event that the authorization stage of a
// subscription did not process (OBS-R03). While the subscription exists it
// is an overflow of the event queue of the item, and the loss of an audit
// event is also counted as security_event_lost, apart from the ordinary
// overflows; a stage closed with its subscription loses nothing a client
// could still receive.
func (s *Server) stageDropped(e stagedEvent, closed bool) {
	if !closed {
		if e.event.isAudit() {
			s.limitHit(limSecurityEventLost, "", 1)
		}
		s.overflow(e.item)
	}
	if e.done != nil {
		e.done.Done()
	}
}

// isAudit reports whether e is an audit event, of any class.
func (e *BaseEvent) isAudit() bool { return e != nil && (e.audit || e.class != classOrdinary) }

// overflow counts a lost event for item (Part 4 §5.13.1.5).
func (s *Server) overflow(item *MonitoredItem) {
	item.Sub.loseEvent(item)
	s.MonitoredItemService.trigger(item)
}

// refreshAt delivers the event of a ConditionRefresh to the items that asked
// for it (Part 9 §5.5.7), each through the authorization stage of its
// subscription when the application decides.
func (s *Server) refreshAt(e *eventRecord) {
	budget := &filterBudget{}
	staged := s.asksApplication()
	for _, t := range e.items {
		if !staged {
			s.deliverToItem(t.item, e.event, e.bypassWhere, true, budget)
			continue
		}
		s.stage(stagedEvent{item: t.item, event: e.event, bypassWhere: e.bypassWhere, refresh: true, done: e.staged})
	}
}

// overflowItems gives each item that would have received the events of the
// overflow record e (seq) an overflow of its event queue, once.
func (s *Server) overflowItems(seq uint64, e *eventRecord) {
	done := map[*MonitoredItem]bool{}
	once := func(item *MonitoredItem) {
		if !done[item] {
			done[item] = true
			s.overflow(item)
		}
	}
	for _, t := range e.items {
		once(t.item)
	}
	for _, n := range e.nodes {
		for _, item := range s.eventTargets(n) {
			if seq > item.since {
				once(item)
			}
		}
	}
}

// eventTargets returns the event items watching nodeID that queue events.
func (s *Server) eventTargets(nodeID *ua.NodeID) []*MonitoredItem {
	if s.monitoredItems() == nil || s.eventItems == nil {
		return nil
	}
	s.MonitoredItemService.Mu.Lock()
	defer s.MonitoredItemService.Mu.Unlock()
	items := s.MonitoredItemService.Nodes[nodeID.String()]
	targets := make([]*MonitoredItem, 0, len(items))
	for _, item := range items {
		// An item in Sampling mode queues the event, a disabled one does not
		// (Part 4 §7.23).
		if item != nil && item.Sub != nil && item.Mode != ua.MonitoringModeDisabled {
			targets = append(targets, item)
		}
	}
	return targets
}

// stagedEvent is an event waiting in the authorization stage of a
// subscription for the decision of the application.
type stagedEvent struct {
	item        *MonitoredItem
	event       *BaseEvent
	bypassWhere bool // of a ConditionRefresh: RefreshStart, RefreshEnd
	refresh     bool // of a ConditionRefresh
	done        *sync.WaitGroup
}

// authStage returns the authorization stage of the subscription, created at
// first use. A stage of a deleted subscription is closed and refuses.
func (s *Subscription) authStage(srv *Server) *callback.Stage[stagedEvent] {
	s.authMu.Lock()
	defer s.authMu.Unlock()
	if s.auth == nil {
		// Ordinary events are admitted only while a quarter of the stage is
		// free: the rest is the room of the audit events (OBS-R03).
		s.auth = callback.NewReservedStage(srv.callbacks(), callback.Authorization, "events", sessionKey(s.Session), authStageSize,
			func(e stagedEvent) bool { return !e.event.isAudit() }, srv.stageDropped,
			func(ctx context.Context, e stagedEvent) {
				if e.done != nil {
					defer e.done.Done()
				}
				// ctx ends at the execution limit of the category, when the
				// subscription is deleted and when the server closes. A
				// refused, failed or timed-out decision denies the item the
				// event (deliverToItem fails closed).
				srv.deliverToItemCtx(ctx, e.item, e.event, e.bypassWhere, e.refresh, &filterBudget{})
			})
		if s.authClosed {
			s.auth.Close()
		}
	}
	return s.auth
}

// authStageClosed reports whether the subscription was deleted.
func (s *Subscription) authStageClosed() bool {
	s.authMu.Lock()
	defer s.authMu.Unlock()
	return s.authClosed
}

// closeAuthStage closes the authorization and the data stage of a deleted
// subscription.
func (s *Subscription) closeAuthStage() {
	s.authMu.Lock()
	defer s.authMu.Unlock()
	s.authClosed = true
	if s.auth != nil {
		s.auth.Close()
	}
	if s.samples != nil {
		s.samples.Close()
	}
}

// callbacks returns the executor of the application code the server runs
// off its own goroutines, created at first use and again after Close, so
// that the stages of a restarted server do not submit to a closed one.
func (s *Server) callbacks() *callback.Executor {
	if s.callsClosed.Load() {
		return closedExecutor()
	}
	s.cbMu.Lock()
	defer s.cbMu.Unlock()
	if s.cbExec == nil {
		s.cbExec = callback.New(callback.NewAccount(callback.DefaultBudgets()), callback.Config{})
	}
	return s.cbExec
}

// closedExecutor returns an executor that refuses every call.
func closedExecutor() *callback.Executor {
	e := callback.New(callback.NewAccount(callback.DefaultBudgets()), callback.Config{})
	_ = e.Close(context.Background())
	return e
}

// closeCallbacks closes the executor of callbacks within ctx.
func (s *Server) closeCallbacks(ctx context.Context) {
	s.cbMu.Lock()
	e := s.cbExec
	s.cbExec = nil
	s.cbMu.Unlock()
	if e != nil {
		_ = e.Close(ctx)
	}
}

// closeModelEvents stops the journal and then the executor of the
// authorization stages, each within its bound.
func (s *Server) closeModelEvents() {
	s.modelJournal().close()
	s.callsClosed.Store(true)
	ctx, cancel := context.WithTimeout(context.Background(), journalCloseBound)
	defer cancel()
	s.closeCallbacks(ctx)
	s.closeWorkerDecisions(ctx)
	s.closeDataCalls(ctx)
}
