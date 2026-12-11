// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/callback"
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

const (
	journalMaxRecords = 1024
	journalMaxEntries = 1 << 16
	journalMaxBytes   = 16 << 20
	// journalCloseBound is how long Close lets the dispatcher deliver what
	// was committed before the server closed.
	journalCloseBound = 5 * time.Second
	// authStageSize is the capacity of the authorization stage of a
	// subscription, in (event, item) pairs.
	authStageSize = 1024
)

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

// journalRecord is one committed update.
type journalRecord struct {
	seq     uint64
	at      time.Time
	sources []journalSource
	entries int
	bytes   int64
}

// journalStats are the counters of the journal.
type journalStats struct {
	Committed  uint64 // records appended
	Delivered  uint64 // records the dispatcher delivered
	Compressed uint64 // times undelivered records were merged at a bound
	Degraded   uint64 // sources reported with a BaseModelChangeEvent at a bound
	Panicked   uint64 // deliveries of a source that panicked (recovered)
	Dropped    uint64 // records not delivered because the server closed first
}

// modelJournal is the commit journal of a server.
type modelJournal struct {
	s *Server

	mu      sync.Mutex
	records []*journalRecord // undelivered, in sequence order
	entries int
	bytes   int64
	next    uint64
	running bool      // a dispatcher runs; it returns when nothing is left
	closed  bool      // close was called
	until   time.Time // after close: the end of the delivery of what was committed before
	stats   journalStats

	deliverFn func(*journalRecord) // deliver; replaced by tests

	wg   sync.WaitGroup // the dispatcher
	idle *sync.Cond     // signalled when the dispatcher returns
}

func newModelJournal(s *Server) *modelJournal {
	j := &modelJournal{s: s}
	j.deliverFn = j.deliver
	j.idle = sync.NewCond(&j.mu)
	return j
}

// modelJournal returns the journal of s, nil without a server.
func (s *Server) modelJournal() *modelJournal {
	if s == nil {
		return nil
	}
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
	j.stats.Committed++
	if len(j.records) > journalMaxRecords || j.entries > journalMaxEntries || j.bytes > journalMaxBytes {
		j.compressLocked()
	}
	if !j.running {
		// The dispatcher runs while there is something to deliver, so a
		// server without model changes has none (C11).
		j.running = true
		j.wg.Add(1)
		go j.run()
	}
	j.mu.Unlock()
}

// compressLocked merges the undelivered records into one. j.mu must be held.
func (j *modelJournal) compressLocked() {
	if len(j.records) == 0 {
		return
	}
	j.stats.Compressed++
	merged := &journalRecord{seq: j.records[len(j.records)-1].seq, at: j.records[len(j.records)-1].at}
	type key struct {
		node string
		kind journalKind
	}
	index := map[key]*sourceMerge{}
	var order []*sourceMerge
	for _, r := range j.records {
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
	j.records = []*journalRecord{merged}
	j.entries, j.bytes = merged.entries, merged.bytes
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
	if c == nil {
		return nil, 0
	}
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
	var rest []*journalRecord // of the batch, not yet delivered
	returned := false
	defer func() {
		if !returned {
			// Delivery ended the goroutine (runtime.Goexit): the record it
			// delivered counts as failed, the later ones go to a new
			// dispatcher, ahead of those committed meanwhile.
			j.mu.Lock()
			j.stats.Panicked++
			j.records = append(rest, j.records...)
			j.wg.Add(1)
			go j.run()
			j.mu.Unlock()
		}
		j.wg.Done()
	}()
	for {
		j.mu.Lock()
		batch := j.records
		j.records, j.entries, j.bytes = nil, 0, 0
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
				break
			}
			rest = batch[i+1:]
			j.deliverFn(r)
		}
		rest = nil
	}
}

// expired reports whether the delivery bound of close has passed.
func (j *modelJournal) expired() bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.closed && time.Now().After(j.until)
}

// deliver delivers the events of r, each source on its own: a panic of one
// is logged and counted and does not keep the others from theirs.
func (j *modelJournal) deliver(r *journalRecord) {
	for i := range r.sources {
		j.deliverSource(r, &r.sources[i])
	}
	j.mu.Lock()
	j.stats.Delivered++
	j.mu.Unlock()
}

func (j *modelJournal) deliverSource(r *journalRecord, src *journalSource) {
	defer func() {
		if p := recover(); p != nil {
			j.mu.Lock()
			j.stats.Panicked++
			j.mu.Unlock()
			logPanic(j.s.cfg.logger, "delivering a model change event", p, "seq", r.seq)
		}
	}()
	ev := src.event(r.at)
	server := ua.NewNumericNodeID(0, id.Server)
	if !src.view {
		j.s.dispatchAt([]*ua.NodeID{server}, j.s.completeEvent(server, ev))
		return
	}
	ev.SourceNode, ev.SourceName = src.node, src.name
	// The Server Object provides the event of a View too, as one Event.
	j.s.dispatchAt([]*ua.NodeID{src.node, server}, j.s.completeEvent(src.node, ev))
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
// dispatcher returned, or at twice the bound.
func (j *modelJournal) close() {
	if j == nil {
		return
	}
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
	case <-time.After(2 * journalCloseBound):
	}
}

// waitIdle waits until every record committed so far was delivered.
func (j *modelJournal) waitIdle() {
	if j == nil {
		return
	}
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
func (s *Server) dispatchAt(nodes []*ua.NodeID, event *BaseEvent) {
	budget := &filterBudget{}
	staged := s.asksApplication()
	for _, n := range nodes {
		s.forwardPubSubEvent(n, event)
		s.recordEventHistory(n, event)
		for _, item := range s.eventTargets(n) {
			if !staged {
				s.deliverToItem(item, event, false, false, budget)
				continue
			}
			if !item.Sub.authStage(s).Append(stagedEvent{item: item, event: event}) {
				// A full stage is an overflow of the items it serves.
				item.Sub.loseEvent(item)
				s.MonitoredItemService.trigger(item)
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
	item  *MonitoredItem
	event *BaseEvent
}

// authStage returns the authorization stage of the subscription, created at
// first use. A stage of a deleted subscription is closed and refuses.
func (sub *Subscription) authStage(s *Server) *callback.Stage[stagedEvent] {
	sub.authMu.Lock()
	defer sub.authMu.Unlock()
	if sub.auth == nil {
		sub.auth = callback.NewStage(s.callbacks(), callback.Authorization, "events", sessionKey(sub.Session), authStageSize,
			func(ctx context.Context, e stagedEvent) {
				// ctx ends at the execution limit of the category, when the
				// subscription is deleted and when the server closes. A
				// refused, failed or timed-out decision denies the item the
				// event (deliverToItem fails closed).
				s.deliverToItemCtx(ctx, e.item, e.event, false, false, &filterBudget{})
			})
		if sub.authClosed {
			sub.auth.Close()
		}
	}
	return sub.auth
}

// closeAuthStage closes the authorization stage of a deleted subscription.
func (sub *Subscription) closeAuthStage() {
	sub.authMu.Lock()
	defer sub.authMu.Unlock()
	sub.authClosed = true
	if sub.auth != nil {
		sub.auth.Close()
	}
}

// callbacks returns the executor of the application code the server runs
// off its own goroutines, created at first use.
func (s *Server) callbacks() *callback.Executor {
	s.cbExecOnce.Do(func() {
		s.cbExec = callback.New(callback.NewAccount(callback.DefaultBudgets()), callback.Config{})
	})
	return s.cbExec
}

// closeModelEvents stops the journal and then the executor of the
// authorization stages, each within its bound.
func (s *Server) closeModelEvents() {
	s.modelJournal().close()
	ctx, cancel := context.WithTimeout(context.Background(), journalCloseBound)
	defer cancel()
	_ = s.callbacks().Close(ctx)
}
