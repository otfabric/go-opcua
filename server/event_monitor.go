// SPDX-License-Identifier: MIT

package server

import (
	"bytes"
	"context"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// EventMonitoredItem extends MonitoredItem with event-specific state: the
// SelectClauses, nil for one that has an error, the WhereClause, and the type of
// an OfType element of it, which applies to an item without a WhereClause only.
type EventMonitoredItem struct {
	SelectClauses []*ua.SimpleAttributeOperand
	OfTypeNodeID  *ua.NodeID        // nil means accept all event types
	WhereClause   *ua.ContentFilter // nil means no additional filtering
	like          likePatterns      // those of WhereClause
}

// eventItemRegistry tracks event-monitored-items and their filters.
type eventItemRegistry struct {
	mu    sync.Mutex
	items map[uint32]*EventMonitoredItem // keyed by MonitoredItem.ID
}

func newEventItemRegistry() *eventItemRegistry {
	return &eventItemRegistry{items: make(map[uint32]*EventMonitoredItem)}
}

func (r *eventItemRegistry) register(itemID uint32, emi *EventMonitoredItem) {
	r.mu.Lock()
	r.items[itemID] = emi
	r.mu.Unlock()
}

func (r *eventItemRegistry) unregister(itemID uint32) {
	r.mu.Lock()
	delete(r.items, itemID)
	r.mu.Unlock()
}

func (r *eventItemRegistry) get(itemID uint32) *EventMonitoredItem {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.items[itemID]
}

// isKnownEventType checks if the NodeID is a recognized event type.
// For namespace 0, it checks the set of well-known OPC UA event types.
// For user namespaces (ns > 0), it accepts any ObjectType node that is
// present in the server address space, enabling custom event subtypes.
func (s *Server) isKnownEventType(nodeID *ua.NodeID) bool {
	if nodeID == nil {
		return false
	}
	if nodeID.Namespace() == 0 {
		intID := nodeID.IntID()
		switch intID {
		case id.BaseEventType,
			id.AuditEventType,
			id.AuditSecurityEventType,
			id.AuditChannelEventType,
			id.AuditSessionEventType,
			id.SystemEventType,
			id.BaseModelChangeEventType,
			id.SemanticChangeEventType,
			id.ConditionType,
			id.TransitionEventType,
			id.ProgressEventType:
			return true
		}
		// Every other event type of namespace 0 (the condition and alarm
		// types of Part 9, the refresh events, ...).
		return s != nil && s.isSubtypeOf(nodeID, ua.NewNumericNodeID(0, id.BaseEventType))
	}
	// For user-defined namespaces, accept any ObjectType node present in the
	// address space. This allows custom event subtypes registered via AddNode.
	if s == nil {
		return false
	}
	ns, err := s.space(int(nodeID.Namespace()))
	if err != nil {
		return false
	}
	if ns.Node(nodeID) == nil {
		return false
	}
	dv := ns.Attribute(nodeID, ua.AttributeIDNodeClass)
	if dv == nil || dv.Value == nil {
		return false
	}
	// The NodeClass attribute is exposed as Int32 (Part 3 §5.2.1) although
	// nodes store it as uint32, so accept both representations. Checking for
	// uint32 only made every user-defined event type look unknown.
	switch nc := dv.Value.Value().(type) {
	case int32:
		return ua.NodeClass(nc) == ua.NodeClassObjectType
	case uint32:
		return ua.NodeClass(nc) == ua.NodeClassObjectType
	}
	return false
}

// BaseEvent contains fields for a BaseEventType event.
// Set Fields to include user-defined properties that clients can select
// via custom BrowsePath names in their EventFilter SelectClauses.
//
// The server provides what an event always has (Part 5 §6.4.2) and the
// application leaves unset, without changing the BaseEvent: the EventId, the
// EventType (BaseEventType), the Time and the ReceiveTime (the time of the
// report), the Message (the BrowseName of the SourceNode, or of the node the
// event is reported on) and the Severity (1, the lowest; one above 1000, the
// highest, is reported as 1000). An application that receives an event from
// another server sets its EventID and Time, and ReceiveTime, when it is not
// the time of the report, in Fields.
type BaseEvent struct {
	EventID    []byte
	EventType  *ua.NodeID
	SourceNode *ua.NodeID
	SourceName string
	Time       interface{} // time.Time
	Message    *ua.LocalizedText
	Severity   uint16
	// Fields holds additional user-defined event properties. Keys match the
	// BrowsePath of the client's SelectClause, its names joined with "/"
	// (e.g. "AlarmLevel", "AckedState/Id").
	Fields map[string]*ua.Variant

	// conditionID is the ConditionId of a condition event.
	conditionID *ua.NodeID
	// audit marks an audit event: only the sessions an
	// EventAccessController allows receive it.
	audit bool
	// native marks an audit the server generates itself (not one of
	// ReportAuditEvent): mandatory, it has capacity of its own and is never
	// dropped for the bound of the events (audit_capacity.go).
	native bool
	// receiveTime is the ReceiveTime of an event whose Fields have none;
	// completeEvent sets it.
	receiveTime time.Time
	// values are those that the queued fields of an audit event have of a node
	// (accessFields), nil for none.
	values *auditValues
	// gone are the Nodes of the Changes that the update deleted.
	gone []*Node
	// class is what the event is to the event history and the event queues:
	// whose events displace whose (eventClass). Zero is classOrdinary, or
	// classAudit for an audit event.
	class eventClass
}

// fieldReceiveTime is the BrowseName of the ReceiveTime of BaseEventType.
const fieldReceiveTime = "ReceiveTime"

// completeEvent returns event, reported on notifier, with the fields the
// server provides for what is unset (Part 5 §6.4.2):
//
//   - EventId: "generated by the Server to uniquely identify a particular
//     Event Notification", and "shall always be returned as value", as are
//     the EventType and the ReceiveTime;
//   - Time: "the time the Event occurred. This value is set as close to the
//     event generator as possible";
//   - ReceiveTime: "each Server applies its own ReceiveTime";
//   - Message: "A null string is not a valid value; if the Server does not
//     have a description, it shall return the string part of the BrowseName
//     of the Node associated with the Event";
//   - Severity: "Values will range from 1 to 1 000". One that is not set is 1,
//     "an Event which is informational in nature", one above 1 000 is 1 000.
//
// A field the application set is not changed, the Severity out of range
// excepted, and neither is event: what is unset is set in a copy. An event that
// is complete is returned as it is.
func (s *Server) completeEvent(notifier *ua.NodeID, event *BaseEvent) *BaseEvent {
	e := *event
	changed := false
	if len(e.EventID) == 0 {
		e.EventID, changed = newEventID(), true
	}
	if e.EventType == nil {
		e.EventType, changed = ua.NewNumericNodeID(0, id.BaseEventType), true
	}
	now := time.Time{}
	if t, ok := e.Time.(time.Time); !ok || t.IsZero() {
		now = s.now()
		e.Time, changed = now, true
	}
	if e.receiveTime.IsZero() && isNullField(e.Fields[fieldReceiveTime]) {
		if now.IsZero() {
			now = s.now()
		}
		e.receiveTime, changed = now, true
	}
	if e.Message == nil || e.Message.Text == "" {
		for _, nid := range []*ua.NodeID{e.SourceNode, notifier} {
			if nid == nil {
				continue
			}
			if n := s.Node(nid); n != nil && n.BrowseName() != nil && n.BrowseName().Name != "" {
				e.Message, changed = ua.NewLocalizedText(n.BrowseName().Name), true
				break
			}
		}
	}
	if sev := min(max(e.Severity, 1), maxSeverity); sev != e.Severity {
		e.Severity, changed = sev, true
	}
	if !changed {
		return event
	}
	return &e
}

// isNullField reports whether the field v of an event has no value.
func isNullField(v *ua.Variant) bool { return v == nil || v.Value() == nil }

// resolveEventClause resolves a SimpleAttributeOperand against an event. The
// BrowsePath names are joined with "/" ("AckedState/Id"); an empty
// BrowsePath with AttributeId NodeId selects the ConditionId of a condition
// event (Part 9 §5.5.2).
func resolveEventClause(event *BaseEvent, clause *ua.SimpleAttributeOperand) *ua.Variant {
	if clause == nil {
		return nullField
	}
	if len(clause.BrowsePath) == 0 && clause.AttributeID == ua.AttributeIDNodeID {
		if event.conditionID != nil {
			return ua.MustVariant(event.conditionID)
		}
		return nullField
	}
	return resolveBaseEventField(event, eventFieldPath(clause.BrowsePath))
}

// eventFieldPath joins the names of a BrowsePath with "/".
func eventFieldPath(path []*ua.QualifiedName) string {
	names := make([]string, len(path))
	for i, q := range path {
		if q != nil {
			names[i] = q.Name
		}
	}
	return strings.Join(names, "/")
}

func resolveBaseEventField(event *BaseEvent, name string) *ua.Variant {
	switch name {
	case "EventId":
		return ua.MustVariant(event.EventID)
	case "EventType":
		return ua.MustVariant(event.EventType)
	case "SourceNode":
		return ua.MustVariant(event.SourceNode)
	case "SourceName":
		return ua.MustVariant(event.SourceName)
	case "Time":
		return ua.MustVariant(event.Time)
	case "Message":
		return ua.MustVariant(event.Message)
	case "Severity":
		return ua.MustVariant(event.Severity)
	case fieldReceiveTime:
		if v := event.Fields[name]; !isNullField(v) {
			return v
		}
		if !event.receiveTime.IsZero() {
			return ua.MustVariant(event.receiveTime)
		}
		// An event the server built itself (a ConditionRefresh, an
		// overflow of the event queue): received when it occurred.
		return ua.MustVariant(event.Time)
	default:
		if event.Fields != nil {
			if v, ok := event.Fields[name]; ok {
				return v
			}
		}
		return nullField
	}
}

// eventView is what the WhereClause evaluator reads of an event: a live
// *BaseEvent or a *HistoricalEvent of the event history.
type eventView interface {
	// eventField resolves a SimpleAttributeOperand against the event.
	eventField(clause *ua.SimpleAttributeOperand) *ua.Variant
	// eventTypeID is the EventType of the event (nil if unknown).
	eventTypeID() *ua.NodeID
}

func (event *BaseEvent) eventField(clause *ua.SimpleAttributeOperand) *ua.Variant {
	return resolveEventClause(event, clause)
}

func (event *BaseEvent) eventTypeID() *ua.NodeID { return event.EventType }

// eventTypeMatches reports whether actual is the same as or a subtype of expected.
// When expected is BaseEventType (ns=0, i=2041) it matches everything.
// Otherwise it uses the type hierarchy to walk the HasSubtype chain.
func (s *Server) eventTypeMatches(actual, expected *ua.NodeID) bool {
	if expected == nil {
		return false
	}
	if expected.IntID() == id.BaseEventType && expected.Namespace() == 0 {
		return true
	}
	if actual == nil {
		return false
	}
	if actual.String() == expected.String() {
		return true
	}
	if s == nil {
		return false
	}
	// The supertypes are few, the subtypes of expected may be many.
	t := actual
	for range maxTypeDepth {
		super := s.superType(t)
		switch {
		case super == nil:
			// A type without an inverse HasSubtype Reference.
			return s.isSubtypeOf(actual, expected)
		case super.Equal(expected):
			return true
		case standardID(super) == id.BaseObjectType:
			return false
		}
		t = super
	}
	return false
}

// EmitBaseEvent emits a BaseEventType event to all event-monitored items watching nodeID.
// It applies each item's OfType check and full WhereClause before selecting fields.
//
// The event gets the fields of [BaseEvent] the application leaves unset. It
// goes to the items of nodeID, and of the Views that have it and support Events
// if it is an Object used as EventNotifier (Part 3 §5.4): an application whose
// events are to be "accessible subscribing to the Events of the Server Object" (Part 5
// §8.3.2) uses [Server.ReportEvent], or emits the event at the Server Object
// too, then with an EventID of its own, the same at every node.
//
// The event is delivered after EmitBaseEvent returned, in the order the
// events of the server were committed, by a goroutine of the server that
// holds no lock of the caller (docs/design/callback-isolation.md §6.6).
func (s *Server) EmitBaseEvent(nodeID *ua.NodeID, event *BaseEvent) error {
	if event == nil {
		return nil
	}
	event = s.completeEvent(nodeID, ownEvent(event))
	s.emitAt(append([]*ua.NodeID{nodeID}, s.viewsOfNotifiers([]*ua.NodeID{nodeID})...), event)
	return nil
}

// ownEvent returns a copy of the event of the application that the server
// owns: it is delivered after the call returned, and the application may
// reuse ev, its Fields and its EventID meanwhile.
func ownEvent(ev *BaseEvent) *BaseEvent {
	e := *ev
	e.EventID = bytes.Clone(ev.EventID)
	e.Fields = maps.Clone(ev.Fields)
	if ev.Message != nil {
		m := *ev.Message
		e.Message = &m
	}
	return &e
}

// ReportEvent reports an event at the Server Object, "the root notifier of a
// Server", through which "All Events of the Server shall be accessible"
// (Part 5 §8.3.2, Part 3 §7.17), at its SourceNode, at the notifiers given,
// and at the notifiers above them: those that refer to one of them with
// HasEventSource, HasNotifier or a subtype, directly or through others ("If
// the TargetNode of a Reference of this type generates an Event, then this
// Event shall also be provided in the SourceNode of the Reference", Part 3
// §7.18). It is one event, with the same EventId, Time and ReceiveTime at
// every notifier, and it is reported once at each. The event gets the fields
// of [BaseEvent] the application leaves unset. [Server.ReportAuditEvent]
// reports audit events.
//
// Clients subscribe to the notifiers whose EventNotifier attribute has the
// SubscribeToEvents bit (Part 3 §5.5.1, §8.59), which the application sets.
//
// The event is delivered after ReportEvent returned, in the order the events
// of the server were committed, as [Server.EmitBaseEvent].
func (s *Server) ReportEvent(ev *BaseEvent, notifiers ...*ua.NodeID) {
	if ev == nil {
		return
	}
	if !ev.audit && ev.SourceNode != nil {
		// "SourceNode identifies the Node that the Event originated from"
		// (Part 5 §6.4.2). That of an audit event is set by the clause of its
		// type, the event is one of the Server.
		notifiers = append(slices.Clone(notifiers), ev.SourceNode)
	}
	targets := s.notifierChain(notifiers)
	// The node of a Message that is unset: the first notifier named, the
	// Server Object without one.
	e := s.completeEvent(targets[min(1, len(targets)-1)], ownEvent(ev))
	s.emitAt(targets, e)
}

// notifierChain returns the Server Object, notifiers and the nodes above
// them: those that refer to them with HasEventSource or a subtype, as
// HasNotifier, directly or through others (Part 3 §7.17, §7.18), each once.
// "It is permitted that, following the References, there may be more than one
// path leading to another Node"; a loop, which is not, ends at the node it
// returns to. The Views of these Objects (viewsOfNotifiers) follow.
func (s *Server) notifierChain(notifiers []*ua.NodeID) []*ua.NodeID {
	serverObj := ua.NewNumericNodeID(0, id.Server)
	seen := map[string]bool{serverObj.String(): true}
	out := []*ua.NodeID{serverObj}
	add := func(n *ua.NodeID) {
		if n != nil && !seen[n.String()] {
			seen[n.String()] = true
			out = append(out, n)
		}
	}
	for _, n := range notifiers {
		add(n)
	}
	for i := 1; i < len(out); i++ {
		if n := s.Node(out[i]); n != nil {
			for _, p := range s.notifiersOf(n) {
				add(p)
			}
		}
	}
	for _, view := range s.viewsOfNotifiers(out[1:]) {
		add(view)
	}
	return out
}

// viewsOfNotifiers returns the Views that support Events and have one of nodes
// that is an Object used as EventNotifier: such a View "shall provide all Events
// that occur in any Object used as EventNotifier that is part of the content of
// the View" (Part 3 §5.4).
func (s *Server) viewsOfNotifiers(nodes []*ua.NodeID) []*ua.NodeID {
	objects := slices.DeleteFunc(slices.Clone(nodes), func(n *ua.NodeID) bool { return s.isView(n) || !s.reportsEvents(n) })
	if len(objects) == 0 {
		return nil
	}
	return s.viewsWith(func(c *viewContent) bool { return slices.ContainsFunc(objects, c.hasNode) })
}

// notifiersOf returns the nodes that refer to n with HasEventSource or a
// subtype.
func (s *Server) notifiersOf(n *Node) []*ua.NodeID {
	var out []*ua.NodeID
	var others []*ua.ReferenceDescription // of the types of other namespaces
	n.mu.RLock()
	for _, r := range n.refs {
		if r == nil || r.IsForward || r.ReferenceTypeID == nil || r.NodeID == nil {
			continue
		}
		if r.ReferenceTypeID.Namespace() != 0 {
			others = append(others, r)
			continue
		}
		if t := standardID(r.ReferenceTypeID); t == id.HasEventSource || t == id.HasNotifier {
			out = append(out, r.NodeID.NodeID)
		}
	}
	n.mu.RUnlock()
	for _, r := range others {
		if s.isSubtypeOf(r.ReferenceTypeID, ua.NewNumericNodeID(0, id.HasEventSource)) {
			out = append(out, r.NodeID.NodeID)
		}
	}
	return out
}

// hasEventNotifier reports whether n has the EventNotifier attribute:
// Objects and Views have it (Part 3 §5.4, §5.5.1).
func hasEventNotifier(n *Node) bool {
	nc := n.NodeClass()
	return nc == ua.NodeClassObject || nc == ua.NodeClassView
}

// eventNotifierStatus returns whether the node can be used to subscribe to
// events: Bad_AttributeIdInvalid ("The attribute is not supported for the
// specified node") without the EventNotifier attribute, Bad_NotSupported ("The
// requested operation is not supported") if its SubscribeToEvents bit is not
// set: "0 means cannot be used to subscribe to Events" (Part 3 §8.59, Part 4
// Table 179).
func (s *Server) eventNotifierStatus(nodeID *ua.NodeID) ua.StatusCode {
	ns, err := s.space(int(nodeID.Namespace()))
	if err != nil {
		return ua.StatusBadNodeIDUnknown
	}
	dv := ns.Attribute(nodeID, ua.AttributeIDEventNotifier)
	switch {
	case dv == nil || isBad(dv.Status):
		return ua.StatusBadAttributeIDInvalid
	case eventNotifierBits(dv)&byte(ua.EventNotifierTypeSubscribeToEvents) == 0:
		return ua.StatusBadNotSupported
	}
	return ua.StatusOK
}

// makeEventNotifier sets the SubscribeToEvents bit of the Object or View
// nodeID; the history bits stay as they are (Part 11 §5.4.4).
func (s *Server) makeEventNotifier(nodeID *ua.NodeID) {
	n := s.Node(nodeID)
	if n != nil && nodeID.Namespace() == 0 {
		// Namespace 0 nodes are shared between servers.
		n = s.ownNode(nodeID.IntID())
	}
	if n == nil || !hasEventNotifier(n) {
		return
	}
	if bits := eventNotifierOf(n); bits&byte(ua.EventNotifierTypeSubscribeToEvents) == 0 {
		_ = n.SetAttribute(ua.AttributeIDEventNotifier, DataValueFromValue(bits|byte(ua.EventNotifierTypeSubscribeToEvents)))
	}
}

// emitEvent delivers event to the event items watching nodeID. wait has no
// effect any more: the event queues of the items never block (see
// deliverToItem).
func (s *Server) emitEvent(nodeID *ua.NodeID, event *BaseEvent, wait bool) {
	_ = wait
	s.emitAt([]*ua.NodeID{nodeID}, s.completeEvent(nodeID, event))
}

// emitAt is emitEvent for an event that is complete, at each of nodes. It
// commits the event to the journal of the server, which delivers it after
// the caller released its locks, in commit order (model_journal.go): to the
// event history, to PubSub and to the event queues of the monitored items.
func (s *Server) emitAt(nodes []*ua.NodeID, event *BaseEvent) {
	s.modelJournal().commitEvent(&eventRecord{nodes: nodes, event: event})
}

// deliverToItem applies the filter of an event item to event and queues the
// selected fields in the event queue of the item. bypassWhere skips the
// OfType and WhereClause checks (RefreshStart/RefreshEnd events, Part 9
// §5.5.7). The queue is bounded by the QueueSize of the item (Part 4
// §5.13.1.5), so queueing never blocks. refresh marks the events of a
// ConditionRefresh: the client asked for all of them at once, so they may
// exceed QueueSize up to maxEventQueueSize. budget has the steps the filter may
// take. A panic is logged and drops the event for this item.
func (s *Server) deliverToItem(item *MonitoredItem, event *BaseEvent, bypassWhere, refresh bool, budget *filterBudget) {
	s.deliverToItemCtx(context.Background(), item, event, bypassWhere, refresh, budget)
}

// deliverToItemCtx is deliverToItem with the decisions of the application
// under ctx: the authorization stage of the model change events passes its
// execution limit, so a decision that does not return within it denies.
func (s *Server) deliverToItemCtx(ctx context.Context, item *MonitoredItem, event *BaseEvent, bypassWhere, refresh bool, budget *filterBudget) {
	defer func() {
		if r := recover(); r != nil {
			logPanic(s.cfg.logger, "delivering an event", r, "item_id", item.ID)
		}
	}()
	s.cfg.stopAt("event item", nil)
	emi := s.eventItems.get(item.ID)
	if emi == nil || item.Sub == nil || !s.mayReceiveNowCtx(ctx, item, event) {
		return
	}
	sess, sc := item.Sub.access()
	visible, ok := s.seesChanges(event, changesAccess{ctx: ctx, sc: sc, sess: sess, gone: event.gone})
	if !ok {
		return
	}
	values := s.auditValuesOf(event)
	seen := s.seenBy(ctx, sess, visible, values)
	if ctx.Err() != nil {
		// A decision made after its limit or after the subscription was
		// deleted does not authorize: the event is denied.
		return
	}
	left := budget.of(sess)
	if !bypassWhere {
		if emi.WhereClause != nil {
			pass, ok := s.passes(seen, emi.WhereClause, &emi.like, left)
			if !ok {
				item.Sub.loseEvent(item)
			}
			if !pass {
				return
			}
		} else if emi.OfTypeNodeID != nil && event.EventType != nil && !s.eventTypeMatches(event.EventType, emi.OfTypeNodeID) {
			return
		}
	}

	fields, ok := s.selectWithin(seen, emi.SelectClauses, left)
	if !ok {
		item.Sub.loseEvent(item)
		return
	}
	item.Sub.queueEvent(item, &ua.EventFieldList{
		ClientHandle: item.Req.RequestedParameters.ClientHandle,
		EventFields:  fields,
	}, refresh, event.accessFields(values.shownFields(seen, emi.SelectClauses), changesOf(visible)))
	s.MonitoredItemService.trigger(item)
}
