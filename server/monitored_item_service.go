// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"fmt"
	"math"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/otfabric/go-opcua/server/aggregate"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// MonitoredItemService implements the MonitoredItem Service Set.
//
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.13
type MonitoredItemService struct {
	SubService *SubscriptionService
	Mu         sync.Mutex

	// items tracked by ID
	Items map[uint32]*MonitoredItem
	// items tracked by node
	Nodes map[string][]*MonitoredItem
	// items tracked by subscription
	Subs map[uint32][]*MonitoredItem

	id uint32

	// due holds the items whose next sample was postponed to the end of
	// their sampling interval, and sampler is the one timer that serves
	// them; see monitored_item_filter.go. Guarded by Mu.
	due       dueQueue
	sampler   *time.Timer
	samplerAt time.Time
	// samplerLate is set when the timer may fire up to samplerSlack later
	// than samplerAt.
	samplerLate bool
	// sampling is set while the sampler takes samples and looks for what is
	// due by itself; batch is its buffer. Guarded by Mu.
	sampling bool
	batch    []itemSample
	// samplerRuns is the number of sampler callbacks in flight (for tests).
	samplerRuns atomic.Int32
	// aggItems counts the items with an AggregateFilter, so that a
	// publishing cycle without one does not take Mu to look for them.
	aggItems atomic.Int64
}

// DeleteMonitoredItem removes all references to a specific monitored item by ID.
func (s *MonitoredItemService) DeleteMonitoredItem(id uint32) {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	s.deleteMonitoredItemNeedsLock(id)
}

// deleteMonitoredItemNeedsLock is DeleteMonitoredItem for callers that hold
// s.Mu.
func (s *MonitoredItemService) deleteMonitoredItemNeedsLock(id uint32) {
	if item, ok := s.Items[id]; ok {
		s.removeItemsNeedsLock([]*MonitoredItem{item})
	}
}

// removeItemsNeedsLock removes items from all indexes. Every node and
// subscription list the items are on is compacted once, so removing n items
// costs O(n) plus the length of the lists they were on, not O(n²).
// Caller must hold s.Mu.
func (s *MonitoredItemService) removeItemsNeedsLock(items []*MonitoredItem) {
	if len(items) == 0 {
		return
	}
	gone := make(map[*MonitoredItem]struct{}, len(items))
	nodes := make(map[string]struct{})
	subs := make(map[uint32]struct{})
	for _, item := range items {
		if item == nil || s.Items[item.ID] != item {
			continue
		}
		delete(s.Items, item.ID)
		gone[item] = struct{}{}
		if item.agg != nil {
			s.aggItems.Add(-1)
		}
		s.diagnostics().untrackItem(item)
		// A postponed sample dies with the item, and the sampler timer with
		// the last postponed sample.
		s.cancelDeferredSample(item)
		if item.isEvent && s.SubService != nil && s.SubService.srv != nil && s.SubService.srv.eventItems != nil {
			s.SubService.srv.eventItems.unregister(item.ID)
		}
		if item.Sub != nil {
			// The events of the item are discarded with it, and so are its
			// links.
			item.Sub.dropEventQueue(item)
			item.Sub.chargeTriggerLinks(-len(item.triggers))
			item.triggers = nil
		}
		item.release()
		if item.pooled {
			item.Sub.poolCharge(-monitoredItemBytes)
		}
		if item.Req != nil && item.Req.ItemToMonitor != nil && item.Req.ItemToMonitor.NodeID != nil {
			nodes[item.Req.ItemToMonitor.NodeID.String()] = struct{}{}
		}
		if item.Sub != nil {
			subs[item.Sub.ID] = struct{}{}
		}
	}
	if len(gone) == 0 {
		return
	}
	// The links of a deleted item went with it, and so do the links of other
	// items to it: "When a MonitoredItem is deleted, its triggered item links
	// are also deleted" (Part 4 §5.13.6.1), and when an item to report is
	// deleted "the triggering link is also deleted" (§5.13.1.6).
	for k := range subs {
		for _, m := range s.Subs[k] {
			if m == nil || len(m.triggers) == 0 {
				continue
			}
			for g := range gone {
				if _, ok := m.triggers[g.ID]; ok {
					delete(m.triggers, g.ID)
					m.Sub.chargeTriggerLinks(-1)
				}
			}
		}
	}
	isGone := func(m *MonitoredItem) bool {
		_, ok := gone[m]
		return m == nil || ok
	}
	for k := range nodes {
		if l := slices.DeleteFunc(s.Nodes[k], isGone); len(l) > 0 {
			s.Nodes[k] = l
		} else {
			delete(s.Nodes, k)
		}
	}
	for k := range subs {
		if l, ok := s.Subs[k]; ok {
			if l = slices.DeleteFunc(l, isGone); len(l) > 0 {
				s.Subs[k] = l
			} else {
				delete(s.Subs, k)
			}
		}
	}
}

// DeleteSub deletes all monitored items associated with a specific subscription ID.
func (s *MonitoredItemService) DeleteSub(id uint32) {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	items, ok := s.Subs[id]
	delete(s.Subs, id)
	if !ok {
		return
	}
	s.removeItemsNeedsLock(items)
}

const maxMonitoredItemQueueSize = 100

func reviseQueueSize(requested uint32) uint32 {
	if requested == 0 {
		return 1
	}
	if requested > maxMonitoredItemQueueSize {
		return maxMonitoredItemQueueSize
	}
	return requested
}

// enqueue applies Part 4 MonitoringParameters queue semantics, and the budgets
// of value_budget.go. Caller must hold s.Mu.
func (item *MonitoredItem) enqueue(n *ua.MonitoredItemNotification) {
	defer item.settle()
	item.markSemantics(n)
	if item.starves(n.Value) {
		n.Value = starvedValue(n.Value)
		item.Sub.limitHit(limQueueStarved)
	}
	size := max(intOfUint32(item.queueSize), 1)
	w := dataNotificationWeight + valueWeight(n.Value)
	full := func() bool { return len(item.queue) >= size || !item.hasRoom(w, 0) }
	if len(item.queue) == 0 || !full() {
		item.push(n)
		return
	}
	if size == 1 {
		dropSemantics(item.queue[0], n)
		item.drop(0, 1)
		item.push(n)
		return
	}
	// Queue full — apply discard policy and set Overflow InfoBit.
	item.Sub.countSub(func(c *subscriptionCounters) *atomic.Uint32 { return &c.queueOverflows })
	item.Sub.limitHit(limQueueOverflow)
	marked := n
	if item.discardOldest {
		for len(item.queue) > 0 && full() {
			next := n
			if len(item.queue) > 1 {
				next = item.queue[1]
			}
			dropSemantics(item.queue[0], next)
			item.drop(0, 1)
		}
		item.push(n)
		marked = item.queue[0]
	} else {
		for len(item.queue) > 0 && full() {
			dropSemantics(item.queue[len(item.queue)-1], n)
			item.drop(len(item.queue)-1, 1)
		}
		item.push(n)
	}
	markOverflow(marked)
}

// markOverflow sets the Overflow InfoBit of the value of n.
func markOverflow(n *ua.MonitoredItemNotification) {
	if n.Value != nil {
		n.Value.Status = n.Value.Status.WithOverflow()
		n.Value.EncodingMask |= ua.DataValueStatusCode
	}
}

// trimQueue discards the notifications beyond a new QueueSize by the configured
// discard policy (Part 4 §5.13.3.2): the queue is then as if they had met that
// size when they were queued (enqueue). With a size of 1 it has the newest one,
// without the Overflow bit (§5.13.1.5). Caller must hold s.Mu.
func (item *MonitoredItem) trimQueue() {
	size := max(intOfUint32(item.queueSize), 1)
	excess := len(item.queue) - size
	if excess <= 0 {
		return
	}
	defer item.settle()
	at := 0 // the first of those discarded; the one after them tells of the loss
	if size > 1 && !item.discardOldest {
		at = size - 1
	}
	next := item.queue[at+excess]
	for _, n := range item.queue[at : at+excess] {
		dropSemantics(n, next)
	}
	item.drop(at, excess)
	if size == 1 {
		return
	}
	item.Sub.countSub(func(c *subscriptionCounters) *atomic.Uint32 { return &c.queueOverflows })
	item.Sub.limitHit(limQueueOverflow)
	markOverflow(next)
}

// DrainQueuedNotifications removes and returns queued notifications for
// the items of the subscription in Reporting mode and for the triggered ones
// in Sampling mode (Part 4 §5.13.1.6), in monitored-item registration order.
// Same ClientHandle may appear multiple times when QueueSize > 1.
//
// max limits how many notifications are returned in this Publish (0 = unlimited).
// more is true when Reporting queues still hold samples after this drain.
// The notifications of an item whose access rights are gone are replaced by
// one that tells so; the AccessController is asked.
func (s *MonitoredItemService) DrainQueuedNotifications(subID uint32, max uint32) (out []*ua.MonitoredItemNotification, more bool) {
	out, _, more = s.drainReadable(subID, max, messageLimits{})
	return out, more
}

// drainReadable is DrainQueuedNotifications that also returns the items of
// the notifications, as many as l has room for: from[i] is the item of out[i].
func (s *MonitoredItemService) drainReadable(subID uint32, max uint32, l messageLimits) (out []*ua.MonitoredItemNotification, from []*MonitoredItem, more bool) {
	out, from, more = s.drain(subID, max, l)
	out, from = s.withoutDenied(out, from)
	return out, from, more
}

// drain takes the notifications of drainReadable from the queues.
func (s *MonitoredItemService) drain(subID uint32, max uint32, l messageLimits) (out []*ua.MonitoredItemNotification, from []*MonitoredItem, more bool) {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	items := s.Subs[subID]
	limit := math.MaxInt
	if max != 0 {
		limit = intOfUint32(max)
	}
	ready := 0
	for _, item := range items {
		if item != nil && item.reportable() {
			ready += len(item.queue)
		}
	}
	if ready == 0 {
		return nil, nil, false
	}
	// The limits of the bytes may allow fewer.
	room := min(ready, limit)
	if l.total > 0 {
		room = min(room, l.total/minNotificationSize+1)
	}
	out, from = make([]*ua.MonitoredItemNotification, 0, room), make([]*MonitoredItem, 0, room)
	used := 0
	for _, item := range items {
		if item == nil || !item.reportable() {
			continue
		}
		for len(item.queue) > 0 {
			n := item.queue[0]
			if len(out) < limit {
				used = l.add(used, notificationSize(n))
			}
			if len(out) >= limit || used < 0 {
				item.settle()
				return out, from, true
			}
			out, from = append(out, n), append(from, item)
			item.lastSent, item.lastSentWeight = n, valueWeight(n.Value)
			item.drop(0, 1)
		}
		item.settle()
	}
	return out, from, false
}

// reportable reports whether item has queued notifications for the next
// Publish response. Caller must hold s.Mu.
func (item *MonitoredItem) reportable() bool {
	return len(item.queue) > 0 && (item.Mode == ua.MonitoringModeReporting || item.triggered)
}

// trigger tells that a notification was queued for item, as triggerLocked.
// Caller must not hold s.Mu.
func (s *MonitoredItemService) trigger(item *MonitoredItem) {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	s.triggerLocked(item)
}

// triggerLocked tells that a notification was queued for item: it triggers
// the items it is linked to (Part 4 §5.13.1.6). "If the monitoring mode of
// the item to report is SAMPLING, then it is reported when the triggering
// item triggers"; one in Reporting mode reports by itself, a Disabled one has
// nothing. The triggering item triggers in Sampling mode too, without being
// reported, "If the monitoring mode of the triggering item is DISABLED, then
// the triggering item does not trigger". "All notifications of the items to
// report are sent after the publishing interval expires": what a triggered
// item queues until the Publish response goes with it (endTriggers). Caller
// must hold s.Mu.
func (s *MonitoredItemService) triggerLocked(item *MonitoredItem) {
	if item.Mode == ua.MonitoringModeDisabled {
		return
	}
	for id := range item.triggers {
		linked := s.Items[id]
		if linked == nil || linked.Sub != item.Sub || linked.Mode != ua.MonitoringModeSampling {
			continue
		}
		linked.setTriggered(true)
	}
}

// setTriggered records whether an item that triggers item did. Caller must
// hold s.Mu.
func (item *MonitoredItem) setTriggered(triggered bool) {
	if !item.isEvent {
		item.triggered = triggered
		return
	}
	item.Sub.evMu.Lock()
	defer item.Sub.evMu.Unlock()
	item.evTriggered = triggered
}

// endTriggers ends, at a publishing cycle of the Subscription subID, what
// triggered its items, as far as nothing they queued is left to report.
func (s *MonitoredItemService) endTriggers(subID uint32) {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	for _, item := range s.Subs[subID] {
		switch {
		case item == nil:
		case item.isEvent:
			item.Sub.evMu.Lock()
			item.evTriggered = item.evTriggered && len(item.events) > 0
			item.Sub.evMu.Unlock()
		default:
			item.triggered = item.triggered && len(item.queue) > 0
		}
	}
}

// PendingQueuedNotifications reports whether any monitored item for subID
// currently has queued notifications (any MonitoringMode).
func (s *MonitoredItemService) PendingQueuedNotifications(subID uint32) bool {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	for _, item := range s.Subs[subID] {
		if item != nil && len(item.queue) > 0 {
			return true
		}
	}
	return false
}

// PendingReportableNotifications reports whether any item for subID, in
// Reporting mode or triggered, currently has queued notifications ready for
// Publish.
func (s *MonitoredItemService) PendingReportableNotifications(subID uint32) bool {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	for _, item := range s.Subs[subID] {
		if item != nil && item.reportable() {
			return true
		}
	}
	return false
}

// ChangeNotification tells the service that the node changed. Every enabled
// data item on the node is sampled, subject to its sampling interval, and the
// sample is queued when the item's DataChangeFilter lets it through; see
// monitored_item_filter.go.
func (s *MonitoredItemService) ChangeNotification(n *ua.NodeID) {
	var buf [4]itemSample
	due := s.beginSamples(n, buf[:0])
	if len(due) == 0 {
		return
	}
	if own := !s.asksApplication(due[0].item) && !s.SubService.srv.asksApplication(); own {
		s.takeChange(due)
		return
	}
	taken := 0
	// A panic of a value function ends the call; the items left are not
	// sampled, but must not count as being read.
	defer func() { s.abandonSamples(due[taken:]) }()
	for _, p := range due {
		taken++
		s.takeSample(p)
	}
}

// takeChange takes the samples ps of the items of one Node, whose Value is the
// server's, and that ask nothing of the application: they are ended together. A
// panic ends the call with the values read before it.
func (s *MonitoredItemService) takeChange(ps []itemSample) {
	read := 0
	defer func() {
		s.endBatch(ps[:read])
		s.abandonSamples(ps[read:])
	}()
	for ; read < len(ps); read++ {
		s.readItem(&ps[read])
	}
}

// beginSamples begins the samples a change of the node n makes due now, and
// appends them to due.
func (s *MonitoredItemService) beginSamples(n *ua.NodeID, due []itemSample) []itemSample {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	if len(s.Nodes) == 0 {
		return due
	}
	var buf [nodeKeySize]byte
	items, ok := s.Nodes[string(nodeKey(buf[:0], n))]
	if !ok {
		// this node isn't monitored - don't have to do anything.
		return due
	}

	now := time.Now()
	for i := range items {
		item := items[i]
		// Event items are fed by EmitEvent, not by data changes.
		if item == nil || item.isEvent {
			continue
		}
		// Disabled: do not sample or enqueue (Part 4 §5.13.1.3).
		if item.Mode == ua.MonitoringModeDisabled {
			continue
		}
		if item.samplingInterval > 0 {
			// At most one sample per sampling interval: a change inside the
			// current interval is picked up when the interval ends.
			if due := item.lastSampled.Add(item.samplingInterval); now.Before(due) {
				s.deferSample(item, due)
				continue
			}
			if item.reading > 0 {
				// The interval counts from the sample that is being read.
				item.resample = true
				continue
			}
		}
		due = append(due, s.beginRead(item, now, false))
	}
	return due
}

// nodeExists reports whether the given node id resolves to a node in a
// registered namespace.
func (s *MonitoredItemService) nodeExists(nodeid *ua.NodeID) bool {
	if nodeid == nil {
		return false
	}
	ns, err := s.SubService.srv.space(int(nodeid.Namespace()))
	if err != nil {
		return false
	}
	if ns.Node(nodeid) != nil {
		return true
	}
	// Not every namespace is backed by Node objects: MapNamespace serves its
	// keys through Attribute only and has no Node for them. Such a variable
	// exists if its Value can be read; otherwise none of its keys could ever
	// be monitored.
	if dv := ns.Attribute(nodeid, ua.AttributeIDValue); dv != nil && dv.Status == ua.StatusOK {
		return true
	}
	return false
}

func (s *MonitoredItemService) NextID() uint32 {
	i := atomic.AddUint32(&s.id, 1)
	if i == 0 {
		i = atomic.AddUint32(&s.id, 1)
	}
	return i
}

type MonitoredItem struct {
	ID  uint32
	Sub *Subscription
	Req *ua.MonitoredItemCreateRequest

	// Mode controls sampling and Publish delivery (Part 4 §5.13.1.3):
	// Disabled = no enqueue; Sampling = enqueue only; Reporting = enqueue + Publish.
	Mode ua.MonitoringMode

	// exited is set when application code asked about the item (the
	// AccessController, a value function) ended its goroutine
	// (runtime.Goexit): the item is not asked about any more and reports
	// Bad_InternalError (itemFailed).
	exited atomic.Bool
	// kept is the last decision about the access to what a data item
	// monitors, nil if none is kept (access_cache.go).
	kept atomic.Pointer[keptAccess]

	queueSize          uint32
	discardOldest      bool
	timestampsToReturn ua.TimestampsToReturn
	queue              []*ua.MonitoredItemNotification
	// lastSent is the last notification of the item a Publish response
	// took, which ResendData repeats (server_methods.go).
	lastSent *ua.MonitoredItemNotification
	// What queue, lastSent and last take of the budgets, and what the item has
	// been charged for them (value_budget.go).
	queueWeight, lastSentWeight, lastWeight int64
	charged                                 int64
	// pooled is set once the item takes monitoredItemBytes of the memory
	// budget of the server (queue_pool.go).
	pooled bool

	// isEvent marks an item on the EventNotifier attribute.
	isEvent bool
	// The event queue of an event item, its revised QueueSize and its
	// DiscardOldest, guarded by Sub.evMu (event_queue.go).
	events      []queuedEvent
	evQueueSize uint32
	// since is the position of the journal of the server when the event
	// item was created: it gets the events committed after it, not those
	// committed before and delivered later (model_journal.go).
	since           uint64
	evDiscardOldest bool
	// What becomes of the events, and whether an item that triggers this one
	// did: events queued in Sampling mode are then for the next Publish
	// response. Guarded by Sub.evMu.
	evMode      eventMode
	evTriggered bool
	// Data-change sampling state, see monitored_item_filter.go.
	filter           dataChangeFilter
	indexRange       string
	samplingInterval time.Duration // 0 = exception based
	lastSampled      time.Time
	sampleDue        time.Time // non-zero while a postponed sample is pending
	dueIn            *dueGroup // its group in MonitoredItemService.due and its place there
	dueShort         bool      // its sampling interval was below minSlackInterval then
	dueSlot          int
	// sampleSeq numbers the samples begun, sampleDone is the latest ended;
	// see itemSample.
	sampleSeq, sampleDone uint64
	// reading counts the samples whose value is being read without Mu;
	// resample says that a sample became due meanwhile.
	reading  int
	resample bool
	last     sampleState
	hasLast  bool
	// denied is why the item may not be read, StatusOK if it may, at its
	// last sample or Publish response; see monitored_item_access.go.
	denied ua.StatusCode
	// agg is the state of an item with an AggregateFilter, nil for any
	// other item; see monitored_item_aggregate.go.
	agg *aggregateItem
	// triggers are the ids of the items this item triggers (SetTriggering,
	// Part 4 §5.13.1.6): when a notification is queued for this item, those
	// in Sampling mode are triggered.
	triggers map[uint32]struct{}
	// triggered: what a data item has queued in Sampling mode is for the next
	// Publish response (trigger).
	triggered bool
	// semanticsPending: the next data change Notification carries the
	// SemanticsChanged bit (model_change.go). Guarded by
	// MonitoredItemService.Mu.
	semanticsPending bool
}

// CreateMonitoredItems implements the OPC UA CreateMonitoredItems service.
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.13.2
func (s *MonitoredItemService) CreateMonitoredItems(ctx context.Context, sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
	s.SubService.srv.cfg.logger.Debug("handling request", "type", fmt.Sprintf("%T", r))

	req, err := safeReq[*ua.CreateMonitoredItemsRequest](r)
	if err != nil {
		return nil, err
	}
	// The aggregate configuration comes from the history provider, which
	// is not called with Mu held; nor are the AccessController, the value
	// functions of the items and the NameSpaces that check their filters, nor
	// any of them with the lock of the request.
	var cfgs map[int]aggregate.Config
	var checks []itemCheck
	outside(ctx, func(ctx context.Context) {
		cfgs = s.createAggregateConfigs(req.ItemsToCreate)
		checks = s.checkItemsToCreate(ctx, sc, req)
	})
	resp, initial, err := s.createItems(req, cfgs, checks)
	answerSampled(ctx, resp, err)
	outside(ctx, func(context.Context) {
		// A data item reports its current value first (Part 4 §7.25.2); an
		// aggregate item keeps it as its first raw value. Only the new items
		// are sampled: their siblings have nothing new to report.
		s.takeSamples(initial, "sampling the initial value of a monitored item")
	})
	return resp, err
}

// answerSampled makes resp the answer of a request whose items are created
// or changed when application code ends the goroutine (runtime.Goexit) while
// the samples are taken: the items are there, and the item it ended for
// reports Bad_InternalError.
func answerSampled(ctx context.Context, resp ua.Response, err error) {
	if err == nil && resp != nil {
		answerOnExit(ctx, resp)
	}
}

// itemCheck is what checkItemsToCreate finds about an item to create: the
// status that refuses it, whether the user may not read the node of one
// that is created all the same, and its filter.
type itemCheck struct {
	status ua.StatusCode
	denied bool
	filter itemFilter
}

// itemFilter is the filter of a MonitoredItem to create or modify, checked
// against the address space before MonitoredItemService.Mu is taken: the
// check of a deadband reads the Variable (its DataType, Value and EURange,
// which a value function or a NameSpace of the application may give), and
// that of an EventFilter the types of the NameSpaces. An AggregateFilter is
// checked with the lock held, without code of the application.
type itemFilter struct {
	// data is the DataChangeFilter of a data item.
	data dataChangeFilter
	// event and result are the EventFilter of an event item and its
	// EventFilterResult.
	event  *EventMonitoredItem
	result *ua.ExtensionObject
	// status refuses the filter.
	status ua.StatusCode
}

// checkFilter checks the filter of params for an item of rv, an event item or
// a data item whose deadband is checked when the user may read it (not
// denied). It calls code of the application: the caller holds no lock.
func (s *MonitoredItemService) checkFilter(rv *ua.ReadValueID, params *ua.MonitoringParameters, isEvent, denied bool) itemFilter {
	var eo *ua.ExtensionObject
	if params != nil {
		eo = params.Filter
	}
	var f itemFilter
	switch {
	case isEvent:
		f.event, f.result, f.status = s.parseEventFilter(eo)
	case aggregateFilterOf(eo) == nil:
		f.data, f.status = s.parseDataChangeFilter(rv, eo, denied)
	}
	return f
}

// checkItemsToCreate tells for each item to create whether its node exists
// and the session may monitor it.
func (s *MonitoredItemService) checkItemsToCreate(ctx context.Context, sc *uasc.SecureChannel, req *ua.CreateMonitoredItemsRequest) []itemCheck {
	checks := make([]itemCheck, len(req.ItemsToCreate))
	sess := s.SubService.srv.session(req.RequestHeader)
	if sess == nil {
		return checks // createItems refuses the request
	}
	for i, it := range req.ItemsToCreate {
		if it == nil || it.ItemToMonitor == nil {
			continue // createItems refuses the item
		}
		// Validate the node exists. Reject unknown nodes individually so a
		// single bad node id does not fail the whole batch (Part 4 §5.13.2).
		if !s.nodeExists(it.ItemToMonitor.NodeID) {
			checks[i].status = ua.StatusBadNodeIDUnknown
			continue
		}
		// The diagnostics of other sessions cannot be monitored either; a data
		// item needs what Read needs, but is created all the same when the
		// user may not read the node (monitored_item_access.go).
		st := s.SubService.srv.monitorAccess(ctx, sc, sess, it.ItemToMonitor)
		if st == ua.StatusOK {
			st = s.SubService.srv.stillAsked(ctx, sess)
		}
		if deniedInPublish(it.ItemToMonitor, st) {
			checks[i].denied = true
		} else {
			checks[i].status = st
		}
		isEvent := it.ItemToMonitor.AttributeID == ua.AttributeIDEventNotifier
		if checks[i].status == ua.StatusOK && isEvent {
			checks[i].status = s.SubService.srv.eventNotifierStatus(it.ItemToMonitor.NodeID)
		}
		if checks[i].status == ua.StatusOK {
			checks[i].filter = s.checkFilter(it.ItemToMonitor, it.RequestedParameters, isEvent, checks[i].denied)
		}
	}
	return checks
}

// createItems creates the items of req, given their aggregate configurations
// and checks, and begins the samples of their initial values.
func (s *MonitoredItemService) createItems(req *ua.CreateMonitoredItemsRequest, cfgs map[int]aggregate.Config, checks []itemCheck) (_ ua.Response, initial []itemSample, _ error) {
	hits := map[limitID]int{}
	defer func() {
		// after s.Mu
		for limit, n := range hits {
			s.SubService.srv.limitHit(limit, "", n)
		}
	}()
	s.Mu.Lock()
	defer s.Mu.Unlock()

	count := len(req.ItemsToCreate)

	res := make([]*ua.MonitoredItemCreateResult, count)

	subID := req.SubscriptionID
	s.SubService.srv.cfg.logger.Debug("creating monitored items", "sub_id", subID)
	s.SubService.Mu.Lock()
	sub, ok := s.SubService.Subs[subID]
	s.SubService.Mu.Unlock()
	if !ok {
		// Part 4 §5.13.2.3: an unknown subscription is a service-level
		// BadSubscriptionIdInvalid, not an internal error.
		return nil, nil, ua.StatusBadSubscriptionIDInvalid
	}
	// Session and timing may be changed concurrently by TransferSubscriptions
	// and ModifySubscription.
	subSess, _ := sub.sessionChannel()
	pubInterval, _, _ := sub.timing()

	sess := s.SubService.srv.session(req.RequestHeader)
	if sess == nil || subSess == nil || subSess.AuthTokenID == nil ||
		sess.AuthTokenID == nil || !subSess.AuthTokenID.Equal(sess.AuthTokenID) {
		// Wrong/missing session must not become BadUnexpectedError via a plain error.
		return &ua.CreateMonitoredItemsResponse{
			ResponseHeader: &ua.ResponseHeader{
				Timestamp:          time.Now(),
				RequestHandle:      req.RequestHeader.RequestHandle,
				ServiceResult:      ua.StatusBadSubscriptionIDInvalid,
				ServiceDiagnostics: &ua.DiagnosticInfo{},
				StringTable:        []string{},
				AdditionalHeader:   ua.NewExtensionObject(nil),
			},
			Results:         res,
			DiagnosticInfos: []*ua.DiagnosticInfo{},
		}, nil, nil
	}
	sub.resetLifetime()

	ts := req.TimestampsToReturn
	if sc := ua.ApplyTimestampsToReturn(&ua.DataValue{}, ts); sc != ua.StatusOK {
		return &ua.CreateMonitoredItemsResponse{
			ResponseHeader: &ua.ResponseHeader{
				Timestamp:          time.Now(),
				RequestHandle:      req.RequestHeader.RequestHandle,
				ServiceResult:      sc,
				ServiceDiagnostics: &ua.DiagnosticInfo{},
				StringTable:        []string{},
				AdditionalHeader:   ua.NewExtensionObject(nil),
			},
			Results:         res,
			DiagnosticInfos: []*ua.DiagnosticInfo{},
		}, nil, nil
	}

	counts := s.itemCountsLocked(sess, subID)
	for i := range req.ItemsToCreate {
		itemreq := req.ItemsToCreate[i]
		full, sourceFull := counts.full(s.SubService.srv.cfg), counts.sourceFull(s.SubService.srv.cfg)
		if full || sourceFull {
			// Part 4 §5.13.2: Bad_TooManyMonitoredItems.
			res[i] = &ua.MonitoredItemCreateResult{
				StatusCode:   ua.StatusBadTooManyMonitoredItems,
				FilterResult: ua.NewExtensionObject(nil),
			}
			if full {
				hits[limMonitoredItemRejected]++
			} else {
				hits[limMonitoredItemSourceRefused]++
			}
			continue
		}
		if limit, ok := s.SubService.srv.admission(sess); !ok {
			// The memory of the subscriptions is used up (WithMaxQueuedBytes,
			// queue_pool.go): Bad_OutOfMemory (Part 4 §7.38.2, Table 178).
			res[i] = &ua.MonitoredItemCreateResult{
				StatusCode:   ua.StatusBadOutOfMemory,
				FilterResult: ua.NewExtensionObject(nil),
			}
			hits[limit]++
			continue
		}
		if itemreq == nil || itemreq.ItemToMonitor == nil {
			res[i] = &ua.MonitoredItemCreateResult{
				StatusCode:   ua.StatusBadNodeIDInvalid,
				FilterResult: ua.NewExtensionObject(nil),
			}
			continue
		}
		nodeid := itemreq.ItemToMonitor.NodeID

		if !monitoringModeValid(itemreq.MonitoringMode) {
			// Part 4 §5.13.2.4, Table 65.
			res[i] = &ua.MonitoredItemCreateResult{
				StatusCode:   ua.StatusBadMonitoringModeInvalid,
				FilterResult: ua.NewExtensionObject(nil),
			}
			continue
		}
		if st := checks[i].status; st != ua.StatusOK {
			s.SubService.srv.cfg.logger.Debug("rejecting monitored item", "node_id", nodeid, "sub_id", subID, "status", st)
			res[i] = &ua.MonitoredItemCreateResult{StatusCode: st, FilterResult: ua.NewExtensionObject(nil)}
			continue
		}

		if itemreq.RequestedParameters == nil {
			itemreq.RequestedParameters = &ua.MonitoringParameters{DiscardOldest: true}
		}
		discardOldest := itemreq.RequestedParameters.DiscardOldest
		isEventItem := itemreq.ItemToMonitor.AttributeID == ua.AttributeIDEventNotifier
		qsize := s.SubService.srv.cfg.reviseItemQueueSize(sub, itemreq.RequestedParameters.QueueSize, isEventItem)

		// Data items: validate the IndexRange and the DataChangeFilter and
		// revise the sampling interval before anything is registered.
		// Events are not sampled (Part 4 §5.13.1.2), their interval is 0.
		filter := defaultDataChangeFilter()
		var agg *aggregateItem
		samplingMS := 0.0
		if !isEventItem {
			if r := itemreq.ItemToMonitor.IndexRange; r != "" {
				if _, err := ua.ParseNumericRanges(r); err != nil {
					res[i] = &ua.MonitoredItemCreateResult{
						StatusCode:   ua.StatusBadIndexRangeInvalid,
						FilterResult: ua.NewExtensionObject(nil),
					}
					continue
				}
			}
			pubMS := float64(pubInterval) / float64(time.Millisecond)
			samplingMS = reviseSamplingInterval(itemreq.RequestedParameters.SamplingInterval, pubMS)
			var st ua.StatusCode
			if af := aggregateFilterOf(itemreq.RequestedParameters.Filter); af != nil {
				agg, st = newAggregateItem(itemreq.ItemToMonitor, af, cfgs[i], ts, samplingMS, pubMS, time.Now())
			} else {
				filter, st = checks[i].filter.data, checks[i].filter.status
			}
			if st != ua.StatusOK {
				res[i] = &ua.MonitoredItemCreateResult{
					StatusCode:   st,
					FilterResult: ua.NewExtensionObject(nil),
				}
				continue
			}
		}

		item := MonitoredItem{
			ID:                 s.NextID(),
			Sub:                sub,
			Req:                itemreq,
			Mode:               itemreq.MonitoringMode,
			queueSize:          qsize,
			discardOldest:      discardOldest,
			timestampsToReturn: ts,
			queue:              make([]*ua.MonitoredItemNotification, 0, min(qsize, maxMonitoredItemQueueSize)),
			isEvent:            isEventItem,
			evQueueSize:        qsize,
			evDiscardOldest:    discardOldest,
			evMode:             eventModeOf(itemreq.MonitoringMode),
			filter:             filter,
			agg:                agg,
			indexRange:         itemreq.ItemToMonitor.IndexRange,
			samplingInterval:   time.Duration(samplingMS * float64(time.Millisecond)),
		}

		// Check for event monitoring (AttributeIDEventNotifier with EventFilter).
		var filterResult *ua.ExtensionObject
		if isEventItem {
			emi, efr, st := checks[i].filter.event, checks[i].filter.result, checks[i].filter.status
			if st != ua.StatusOK {
				res[i] = &ua.MonitoredItemCreateResult{
					StatusCode:   st,
					FilterResult: efr,
				}
				continue
			}
			s.SubService.srv.eventItems.register(item.ID, emi)
			item.since = s.SubService.srv.modelJournal().position()
			filterResult = efr
			qsize = min(qsize, s.SubService.srv.cfg.eventQueueLimit(sub, len(emi.SelectClauses)))
			item.queueSize, item.evQueueSize = qsize, qsize
		} else if agg != nil {
			filterResult = agg.filterResult()
			s.aggItems.Add(1)
		} else {
			filterResult = ua.NewExtensionObject(nil)
		}

		// book keeping of the new item
		s.Items[item.ID] = &item
		item.pooled = true
		sub.poolCharge(monitoredItemBytes)
		s.diagnostics().trackItem(&item)
		list, ok := s.Nodes[item.Req.ItemToMonitor.NodeID.String()]
		if !ok {
			list = make([]*MonitoredItem, 0, 1)
		}
		s.Nodes[item.Req.ItemToMonitor.NodeID.String()] = append(list, &item)

		list, ok = s.Subs[item.Sub.ID]
		if !ok {
			list = make([]*MonitoredItem, 0, 1)
		}
		s.Subs[item.Sub.ID] = append(list, &item)
		counts.total++
		counts.session++
		counts.subscription++
		counts.source++

		s.SubService.srv.cfg.logger.Debug("adding monitored item", "node_id", nodeid.String(), "sub_id", subID, "item_id", item.ID, "client_handle", itemreq.RequestedParameters.ClientHandle, "queue_size", qsize)
		res[i] = &ua.MonitoredItemCreateResult{
			StatusCode:              ua.StatusOK,
			MonitoredItemID:         item.ID,
			RevisedSamplingInterval: samplingMS,
			RevisedQueueSize:        qsize,
			FilterResult:            filterResult,
		}
		if !isEventItem && item.Mode != ua.MonitoringModeDisabled {
			initial = append(initial, s.beginRead(&item, time.Now(), true))
		}

	}

	resp := &ua.CreateMonitoredItemsResponse{
		ResponseHeader: &ua.ResponseHeader{
			Timestamp:          time.Now(),
			RequestHandle:      req.RequestHeader.RequestHandle,
			ServiceResult:      ua.StatusOK,
			ServiceDiagnostics: &ua.DiagnosticInfo{},
			StringTable:        []string{},
			AdditionalHeader:   ua.NewExtensionObject(nil),
		},
		Results:         res,                    //                  []StatusCode
		DiagnosticInfos: []*ua.DiagnosticInfo{}, //          []*DiagnosticInfo
	}

	return resp, initial, nil

}

// ModifyMonitoredItems implements the OPC UA ModifyMonitoredItems service.
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.13.3
func (s *MonitoredItemService) ModifyMonitoredItems(ctx context.Context, sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
	s.SubService.srv.cfg.logger.Debug("handling request", "type", fmt.Sprintf("%T", r))

	req, err := safeReq[*ua.ModifyMonitoredItemsRequest](r)
	if err != nil {
		return nil, err
	}

	// Part 4 §5.13.3.3, Table 67.
	if st := ua.ApplyTimestampsToReturn(&ua.DataValue{}, req.TimestampsToReturn); st != ua.StatusOK {
		return nil, st
	}

	sub, err := s.ownSubscription(req.RequestHeader, req.SubscriptionID)
	if err != nil {
		return nil, err
	}

	var cfgs map[uint32]aggregate.Config
	var checks []modifyCheck
	outside(ctx, func(context.Context) {
		cfgs = s.modifyAggregateConfigs(sub, req.ItemsToModify)
		checks = s.checkItemsToModify(sub, req.ItemsToModify)
	})
	resp, samples, err := s.modifyItems(req, cfgs, checks)
	answerSampled(ctx, resp, err)
	outside(ctx, func(context.Context) { s.takeSamples(samples, "sampling a monitored item for a request") })
	return resp, err
}

// ownSubscription returns the Subscription id, which "qualif[ies] the
// monitoredItemId" of the MonitoredItem services. It is
// Bad_SubscriptionIdInvalid when it "is not known or is not valid in the
// context of the Session" of the request (Part 4 §5.13.3.3, §5.13.4.3,
// §5.13.5.3, §5.13.6.3, Table 178).
func (s *MonitoredItemService) ownSubscription(h *ua.RequestHeader, id uint32) (*Subscription, error) {
	s.SubService.Mu.Lock()
	sub, ok := s.SubService.Subs[id]
	s.SubService.Mu.Unlock()
	if !ok || !sub.ownedBy(s.SubService.srv.session(h)) {
		return nil, ua.StatusBadSubscriptionIDInvalid
	}
	sub.resetLifetime()
	return sub, nil
}

// itemOf returns the item id if it is one of sub, or nil, for which the
// status is Bad_MonitoredItemIdInvalid. Caller must hold s.Mu.
func (s *MonitoredItemService) itemOf(sub *Subscription, id uint32) *MonitoredItem {
	if item := s.Items[id]; item != nil && item.Sub == sub {
		return item
	}
	return nil
}

// parseEventFilter reads the filter of an event item (Part 4 §7.22.3) and
// returns its EventFilterResult as well, which an invalid filter has too ("error
// results associated with the MonitoringFilter", §5.13.2.2).
func (s *MonitoredItemService) parseEventFilter(eo *ua.ExtensionObject) (*EventMonitoredItem, *ua.ExtensionObject, ua.StatusCode) {
	if eo == nil || eo.Value == nil {
		return nil, ua.NewExtensionObject(nil), ua.StatusBadEventFilterInvalid
	}
	var ef *ua.EventFilter
	switch v := eo.Value.(type) {
	case *ua.EventFilter:
		ef = v
	case ua.EventFilter:
		ef = &v
	case *ua.DataChangeFilter, ua.DataChangeFilter, *ua.AggregateFilter, ua.AggregateFilter:
		// "A monitoring filter cannot be used in combination with the
		// attribute specified" (Part 4 Table 178).
		return nil, ua.NewExtensionObject(nil), ua.StatusBadFilterNotAllowed
	default:
		return nil, ua.NewExtensionObject(nil), ua.StatusBadMonitoredItemFilterInvalid
	}
	emi, efr, st := s.SubService.srv.validateEventFilter(ef)
	if efr == nil {
		return nil, ua.NewExtensionObject(nil), st
	}
	return emi, ua.NewExtensionObject(efr), st
}

// takeSamples takes the samples that were begun; what says why, for the log.
// Application code that ends the goroutine (runtime.Goexit) leaves the
// samples after the one it was called for begun: they are taken again by the
// sampler.
func (s *MonitoredItemService) takeSamples(samples []itemSample, what string) {
	taken := 0
	defer func() {
		if taken < len(samples) {
			s.resumeSamples(nil, samples[taken+1:])
		}
	}()
	for _, p := range samples {
		s.takeSampleSafe(p, what)
		taken++
	}
}

// modifyItems modifies the items of req, given their aggregate
// configurations and checks, and begins the samples of those that start to
// report values or to calculate them. An item that was deleted since it was
// checked is Bad_MonitoredItemIdInvalid.
func (s *MonitoredItemService) modifyItems(req *ua.ModifyMonitoredItemsRequest, cfgs map[uint32]aggregate.Config, checks []modifyCheck) (_ ua.Response, samples []itemSample, _ error) {
	s.Mu.Lock()
	defer s.Mu.Unlock()

	sub, err := s.ownSubscription(req.RequestHeader, req.SubscriptionID)
	if err != nil {
		return nil, nil, err
	}

	results := make([]*ua.MonitoredItemModifyResult, len(req.ItemsToModify))
	for i, item := range req.ItemsToModify {
		var mi *MonitoredItem
		if item != nil && i < len(checks) && s.itemOf(sub, item.MonitoredItemID) == checks[i].item {
			mi = checks[i].item
		}
		if mi == nil {
			results[i] = &ua.MonitoredItemModifyResult{
				StatusCode:   ua.StatusBadMonitoredItemIDInvalid,
				FilterResult: ua.NewExtensionObject(nil),
			}
			continue
		}

		ts := req.TimestampsToReturn
		if mi.agg != nil && item.RequestedParameters == nil && ts != ua.TimestampsToReturnSource && ts != ua.TimestampsToReturnBoth {
			// Part 13 §5.4.3.1, see newAggregateItem.
			results[i] = &ua.MonitoredItemModifyResult{StatusCode: ua.StatusBadTimestampsToReturnInvalid, FilterResult: ua.NewExtensionObject(nil)}
			continue
		}

		// The new filter is validated first: an item whose filter is rejected
		// keeps all its current parameters.
		revisedSampling := float64(mi.samplingInterval) / float64(time.Millisecond)
		filterResult := ua.NewExtensionObject(nil)
		sample := false
		var queueLimit uint32
		if item.RequestedParameters != nil && mi.isEvent {
			emi, efr, st := checks[i].filter.event, checks[i].filter.result, checks[i].filter.status
			if st != ua.StatusOK {
				results[i] = &ua.MonitoredItemModifyResult{
					StatusCode:   st,
					FilterResult: efr,
				}
				continue
			}
			s.SubService.srv.eventItems.register(mi.ID, emi)
			filterResult = efr
			queueLimit = s.SubService.srv.cfg.eventQueueLimit(mi.Sub, len(emi.SelectClauses))
		}
		if item.RequestedParameters != nil && !mi.isEvent {
			pubInterval, _, _ := mi.Sub.timing()
			pubMS := float64(pubInterval) / float64(time.Millisecond)
			sampling := reviseSamplingInterval(item.RequestedParameters.SamplingInterval, pubMS)
			filter := defaultDataChangeFilter()
			var agg *aggregateItem
			var st ua.StatusCode
			if af := aggregateFilterOf(item.RequestedParameters.Filter); af != nil {
				agg, st = newAggregateItem(mi.Req.ItemToMonitor, af, cfgs[mi.ID], ts, sampling, pubMS, time.Now())
			} else {
				filter, st = checks[i].filter.data, checks[i].filter.status
			}
			if st != ua.StatusOK {
				results[i] = &ua.MonitoredItemModifyResult{
					StatusCode:   st,
					FilterResult: ua.NewExtensionObject(nil),
				}
				continue
			}
			// The new filter and sampling interval apply to the samples
			// taken from now on; the last queued value stays the reference.
			mi.filter = filter
			revisedSampling = sampling
			mi.samplingInterval = time.Duration(revisedSampling * float64(time.Millisecond))
			mi.timestampsToReturn = ts
			sample = s.setAggregate(mi, agg)
			if agg != nil {
				filterResult = agg.filterResult()
			}
			s.diagnostics().trackItem(mi)
			// A sample that was postponed under the old interval becomes
			// due under the new one.
			if s.due.has(mi) {
				s.due.move(mi, mi.lastSampled.Add(mi.samplingInterval))
				s.armSampler(mi.sampleDue)
			}
		}

		// Update the monitored item's parameters.
		if item.RequestedParameters != nil {
			mi.Req.RequestedParameters = item.RequestedParameters
			mi.discardOldest = item.RequestedParameters.DiscardOldest
			mi.queueSize = s.SubService.srv.cfg.reviseItemQueueSize(mi.Sub, item.RequestedParameters.QueueSize, mi.isEvent)
			if mi.isEvent {
				mi.queueSize = min(mi.queueSize, queueLimit)
				mi.setEventQueue(mi.queueSize, mi.discardOldest)
			}
			mi.trimQueue()
		}
		mi.timestampsToReturn = ts
		if sample {
			samples = append(samples, s.beginRead(mi, time.Now(), true))
		}

		results[i] = &ua.MonitoredItemModifyResult{
			StatusCode:              ua.StatusOK,
			RevisedSamplingInterval: revisedSampling,
			RevisedQueueSize:        mi.queueSize,
			FilterResult:            filterResult,
		}
	}

	return &ua.ModifyMonitoredItemsResponse{
		ResponseHeader: &ua.ResponseHeader{
			Timestamp:          time.Now(),
			RequestHandle:      req.RequestHeader.RequestHandle,
			ServiceResult:      ua.StatusOK,
			ServiceDiagnostics: &ua.DiagnosticInfo{},
			StringTable:        []string{},
			AdditionalHeader:   ua.NewExtensionObject(nil),
		},
		Results:         results,
		DiagnosticInfos: []*ua.DiagnosticInfo{},
	}, samples, nil
}

// monitoringModeValid reports whether mode is one of the enumeration (Part 4
// §7.23).
func monitoringModeValid(mode ua.MonitoringMode) bool {
	return mode == ua.MonitoringModeDisabled || mode == ua.MonitoringModeSampling || mode == ua.MonitoringModeReporting
}

// SetMonitoringMode implements the OPC UA SetMonitoringMode service.
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.13.4
func (s *MonitoredItemService) SetMonitoringMode(ctx context.Context, sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
	s.SubService.srv.cfg.logger.Debug("handling request", "type", fmt.Sprintf("%T", r))

	req, err := safeReq[*ua.SetMonitoringModeRequest](r)
	if err != nil {
		return nil, err
	}
	// Part 4 §5.13.4.3, Table 70.
	if !monitoringModeValid(req.MonitoringMode) {
		return nil, ua.StatusBadMonitoringModeInvalid
	}
	resp, samples, err := s.setModes(req)
	answerSampled(ctx, resp, err)
	outside(ctx, func(context.Context) { s.takeSamples(samples, "sampling a monitored item for a request") })
	return resp, err
}

// setModes sets the mode of the items of req and begins the samples of those
// whose calculation starts again.
func (s *MonitoredItemService) setModes(req *ua.SetMonitoringModeRequest) (_ ua.Response, samples []itemSample, _ error) {
	s.Mu.Lock()
	defer s.Mu.Unlock()

	sub, err := s.ownSubscription(req.RequestHeader, req.SubscriptionID)
	if err != nil {
		return nil, nil, err
	}

	results := make([]ua.StatusCode, len(req.MonitoredItemIDs))
	for i, id := range req.MonitoredItemIDs {
		item := s.itemOf(sub, id)
		if item == nil {
			results[i] = ua.StatusBadMonitoredItemIDInvalid
			continue
		}

		prev := item.Mode
		item.Mode = req.MonitoringMode
		if item.isEvent {
			item.setEventMode(eventModeOf(item.Mode))
			if prev == ua.MonitoringModeDisabled && item.Mode != ua.MonitoringModeDisabled {
				// A disabled item queues no events (Part 4 §7.23): not
				// those committed before it was enabled and delivered later.
				item.since = s.SubService.srv.modelJournal().position()
			}
		}
		s.diagnostics().trackItem(item)
		if req.MonitoringMode == ua.MonitoringModeDisabled {
			item.triggered = false
			if item.agg != nil {
				item.agg.drop(len(item.agg.raw))
			}
			item.clearQueue()
			// Nothing is cached while disabled: the first change after the
			// item is enabled again is reported whatever the filter.
			item.forgetLast()
			// Nor is a sample that was begun before.
			item.sampleDone = item.sampleSeq
			// A disabled item is not sampled, so nothing stays postponed.
			s.cancelDeferredSample(item)
			item.resample = false
		} else {
			if prev == ua.MonitoringModeDisabled && !item.isEvent {
				// "When a MonitoredItem is enabled (i.e. when the
				// MonitoringMode is changed from DISABLED to SAMPLING or
				// REPORTING) ... the Server shall report the first sample as
				// soon as possible" (Part 4 §5.13.1.3). An aggregate's
				// intervals start again after the time the item was not
				// sampled, from the current value.
				now := time.Now()
				if item.agg != nil {
					item.agg.restart(now)
				}
				samples = append(samples, s.beginRead(item, now, true))
			}
			if prev != ua.MonitoringModeReporting && req.MonitoringMode == ua.MonitoringModeReporting {
				// Wake Publish so already-queued Sampling samples can be delivered.
				if len(item.queue) > 0 && item.Sub != nil {
					select {
					case item.Sub.NotifyChannel <- &ua.MonitoredItemNotification{}:
					default:
					}
				}
			}
		}
		results[i] = ua.StatusOK
	}

	return &ua.SetMonitoringModeResponse{
		ResponseHeader: &ua.ResponseHeader{
			Timestamp:          time.Now(),
			RequestHandle:      req.RequestHeader.RequestHandle,
			ServiceResult:      ua.StatusOK,
			ServiceDiagnostics: &ua.DiagnosticInfo{},
			StringTable:        []string{},
			AdditionalHeader:   ua.NewExtensionObject(nil),
		},
		Results:         results,
		DiagnosticInfos: []*ua.DiagnosticInfo{},
	}, samples, nil

}

// SetTriggering implements the OPC UA SetTriggering service.
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.13.5
func (s *MonitoredItemService) SetTriggering(ctx context.Context, sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
	s.SubService.srv.cfg.logger.Debug("handling request", "type", fmt.Sprintf("%T", r))

	req, err := safeReq[*ua.SetTriggeringRequest](r)
	if err != nil {
		return nil, err
	}

	s.Mu.Lock()
	defer s.Mu.Unlock()

	sub, err := s.ownSubscription(req.RequestHeader, req.SubscriptionID)
	if err != nil {
		return nil, err
	}
	// Part 4 §5.13.5.3: nothing to add or remove is Bad_NothingToDo.
	if len(req.LinksToAdd) == 0 && len(req.LinksToRemove) == 0 {
		return &ua.SetTriggeringResponse{
			ResponseHeader: responseHeader(req.RequestHeader.RequestHandle, ua.StatusBadNothingToDo),
		}, nil
	}
	// The triggering item is one of the subscription the request names.
	triggerItem := s.itemOf(sub, req.TriggeringItemID)
	if triggerItem == nil {
		return &ua.SetTriggeringResponse{
			ResponseHeader: responseHeader(req.RequestHeader.RequestHandle, ua.StatusBadMonitoredItemIDInvalid),
		}, nil
	}

	// A linked item must be one of the same subscription (Part 4 §5.13.5.1;
	// Bad_MonitoredItemIdInvalid otherwise, §5.13.5.4). "The list of linksToRemove is
	// processed before the linksToAdd" (§5.13.5.2, Table 72), so a link
	// named in both lists exists afterwards. Each list of results has "the
	// size and order" of its own list in the request.
	//
	// The links are worked out before any is changed: a request after which
	// the subscription would have more links than
	// WithMaxTriggeringLinksPerSubscription allows is refused as a whole
	// with Bad_TooManyOperations, "The request could not be processed because
	// it specified too many operations" (Part 4 §5.13.5.3, Table 73; §7.38.2,
	// Table 178), and so is one that adds links while the memory of the
	// subscriptions is used up, with Bad_OutOfMemory ("Not enough memory to
	// complete the operation", Table 178; "Common StatusCodes are defined in
	// 7.38", §5.13.5.3). Neither changes a link. Table 74 has no result of an
	// operation for a link that is refused for a limit.
	linked := func(id uint32) bool { return s.itemOf(sub, id) != nil }
	removed := map[uint32]struct{}{}
	removeResults := make([]ua.StatusCode, len(req.LinksToRemove))
	for i, linkID := range req.LinksToRemove {
		_, ok := triggerItem.triggers[linkID]
		if _, twice := removed[linkID]; !ok || twice || !linked(linkID) {
			removeResults[i] = ua.StatusBadMonitoredItemIDInvalid
			continue
		}
		removed[linkID] = struct{}{}
		removeResults[i] = ua.StatusOK
	}
	added := map[uint32]struct{}{}
	addResults := make([]ua.StatusCode, len(req.LinksToAdd))
	for i, linkID := range req.LinksToAdd {
		if !linked(linkID) {
			addResults[i] = ua.StatusBadMonitoredItemIDInvalid
			continue
		}
		_, has := triggerItem.triggers[linkID]
		if _, gone := removed[linkID]; !has || gone {
			added[linkID] = struct{}{}
		}
		addResults[i] = ua.StatusOK
	}
	if more := len(added) - len(removed); more > 0 {
		srv, st := s.SubService.srv, ua.StatusOK
		sess, _ := sub.sessionChannel()
		switch {
		case sub.triggerLinks+more > srv.cfg.triggeringLinksPerSubscriptionLimit():
			st = ua.StatusBadTooManyOperations
			srv.limitHit(limTriggeringLinkRejected, "", len(added))
		default:
			if limit, ok := srv.admission(sess); !ok {
				st = ua.StatusBadOutOfMemory
				srv.limitHit(limit, "", len(added))
			}
		}
		if st != ua.StatusOK {
			return &ua.SetTriggeringResponse{
				ResponseHeader: responseHeader(req.RequestHeader.RequestHandle, st),
			}, nil
		}
	}
	for linkID := range removed {
		delete(triggerItem.triggers, linkID)
	}
	if len(added) > 0 && triggerItem.triggers == nil {
		triggerItem.triggers = make(map[uint32]struct{}, len(added))
	}
	for linkID := range added {
		triggerItem.triggers[linkID] = struct{}{}
	}
	sub.chargeTriggerLinks(len(added) - len(removed))
	// A triggered item that already holds samples is reported with the next
	// notification of its trigger: wake Publish if the trigger has one queued.
	if len(triggerItem.queue) > 0 && triggerItem.Mode == ua.MonitoringModeReporting {
		select {
		case sub.NotifyChannel <- &ua.MonitoredItemNotification{}:
		default:
		}
	}

	return &ua.SetTriggeringResponse{
		ResponseHeader:        responseHeader(req.RequestHeader.RequestHandle, ua.StatusOK),
		AddResults:            addResults,
		AddDiagnosticInfos:    []*ua.DiagnosticInfo{},
		RemoveResults:         removeResults,
		RemoveDiagnosticInfos: []*ua.DiagnosticInfo{},
	}, nil
}

// chargeTriggerLinks adds n, which may be negative, to the triggering links
// of the subscription and to what it holds of the memory budget (about
// triggeringLinkBytes each). Caller must hold MonitoredItemService.Mu.
func (s *Subscription) chargeTriggerLinks(n int) {
	s.triggerLinks += n
	s.poolCharge(int64(n) * triggeringLinkBytes)
}

// DeleteMonitoredItems implements the OPC UA DeleteMonitoredItems service.
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.13.6
func (s *MonitoredItemService) DeleteMonitoredItems(ctx context.Context, sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
	s.SubService.srv.cfg.logger.Debug("handling request", "type", fmt.Sprintf("%T", r))

	req, err := safeReq[*ua.DeleteMonitoredItemsRequest](r)
	if err != nil {
		return nil, err
	}

	s.Mu.Lock()
	defer s.Mu.Unlock()

	sub, err := s.ownSubscription(req.RequestHeader, req.SubscriptionID)
	if err != nil {
		return nil, err
	}

	results := make([]ua.StatusCode, len(req.MonitoredItemIDs))
	for i, id := range req.MonitoredItemIDs {
		if s.itemOf(sub, id) == nil {
			results[i] = ua.StatusBadMonitoredItemIDInvalid
			continue
		}

		// The item is gone when the response is sent: a second delete of the
		// same id answers BadMonitoredItemIdInvalid, and nothing is sampled
		// for it any more.
		s.deleteMonitoredItemNeedsLock(id)
		results[i] = ua.StatusOK
	}

	response := &ua.DeleteMonitoredItemsResponse{
		ResponseHeader: &ua.ResponseHeader{
			Timestamp:          time.Now(),
			RequestHandle:      req.RequestHeader.RequestHandle,
			ServiceResult:      ua.StatusOK,
			ServiceDiagnostics: &ua.DiagnosticInfo{},
			StringTable:        []string{},
			AdditionalHeader:   ua.NewExtensionObject(nil),
		},
		Results:         results,
		DiagnosticInfos: []*ua.DiagnosticInfo{},
	}
	return response, nil

}
