// SPDX-License-Identifier: MIT

package server

import (
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// EventMonitoredItem extends MonitoredItem with event-specific state:
// the validated SelectClauses, the OfType filter (if any), and the full
// WhereClause stored for runtime evaluation during emission.
type EventMonitoredItem struct {
	SelectClauses []*ua.SimpleAttributeOperand
	OfTypeNodeID  *ua.NodeID        // nil means accept all event types
	WhereClause   *ua.ContentFilter // nil means no additional filtering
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

// validateEventFilter validates an EventFilter for CreateMonitoredItems and
// ModifyMonitoredItems.
// Returns (EventMonitoredItem, EventFilterResult, StatusCode).
// If StatusCode is not OK, the filter is rejected.
//
// Supported WhereClause operators: OfType, Equals, GreaterThan, LessThan,
// GreaterThanOrEqual, LessThanOrEqual, And, Or, Not. Unsupported operators are
// accepted with BadFilterOperatorUnsupported in the element result and are
// treated as pass-through (TRUE) at runtime so existing clients are not broken.
func (s *Server) validateEventFilter(ef *ua.EventFilter) (*EventMonitoredItem, *ua.EventFilterResult, ua.StatusCode) {
	emi := &EventMonitoredItem{}

	if ef == nil {
		return nil, nil, ua.StatusBadEventFilterInvalid
	}

	// Validate SelectClauses — at minimum one clause required.
	if len(ef.SelectClauses) == 0 {
		return nil, nil, ua.StatusBadEventFilterInvalid
	}
	emi.SelectClauses = ef.SelectClauses

	selectResults := make([]ua.StatusCode, len(ef.SelectClauses))
	for i := range ef.SelectClauses {
		selectResults[i] = ua.StatusOK
	}

	// Validate WhereClause: one with more elements than this server processes
	// is rejected (see maxFilterElements).
	if ef.WhereClause != nil && len(ef.WhereClause.Elements) > maxFilterElements {
		return nil, nil, ua.StatusBadEventFilterInvalid
	}
	var whereResult *ua.ContentFilterResult
	if ef.WhereClause != nil && len(ef.WhereClause.Elements) > 0 {
		elemResults := make([]*ua.ContentFilterElementResult, len(ef.WhereClause.Elements))
		for i, elem := range ef.WhereClause.Elements {
			elemResults[i] = &ua.ContentFilterElementResult{
				StatusCode:         ua.StatusOK,
				OperandStatusCodes: make([]ua.StatusCode, len(elem.FilterOperands)),
			}
			for j := range elemResults[i].OperandStatusCodes {
				elemResults[i].OperandStatusCodes[j] = ua.StatusOK
			}
			switch elem.FilterOperator {
			case ua.FilterOperatorOfType:
				if len(elem.FilterOperands) != 1 {
					elemResults[i].StatusCode = ua.StatusBadFilterOperandCountMismatch
					continue
				}
				typeNodeID := extractNodeIDFromOperand(elem.FilterOperands[0])
				if typeNodeID == nil {
					elemResults[i].StatusCode = ua.StatusBadFilterOperandInvalid
					elemResults[i].OperandStatusCodes[0] = ua.StatusBadFilterOperandInvalid
					continue
				}
				if s != nil && !s.isKnownEventType(typeNodeID) {
					elemResults[i].StatusCode = ua.StatusBadFilterOperandInvalid
					elemResults[i].OperandStatusCodes[0] = ua.StatusBadFilterOperandInvalid
					continue
				}
				emi.OfTypeNodeID = typeNodeID

			case ua.FilterOperatorEquals,
				ua.FilterOperatorGreaterThan,
				ua.FilterOperatorLessThan,
				ua.FilterOperatorGreaterThanOrEqual,
				ua.FilterOperatorLessThanOrEqual:
				if len(elem.FilterOperands) != 2 {
					elemResults[i].StatusCode = ua.StatusBadFilterOperandCountMismatch
					continue
				}
				for j, op := range elem.FilterOperands {
					if op == nil || op.Value == nil {
						elemResults[i].OperandStatusCodes[j] = ua.StatusBadFilterOperandInvalid
						elemResults[i].StatusCode = ua.StatusBadFilterOperandInvalid
					}
				}

			case ua.FilterOperatorAnd, ua.FilterOperatorOr:
				if len(elem.FilterOperands) != 2 {
					elemResults[i].StatusCode = ua.StatusBadFilterOperandCountMismatch
				}

			case ua.FilterOperatorNot:
				if len(elem.FilterOperands) != 1 {
					elemResults[i].StatusCode = ua.StatusBadFilterOperandCountMismatch
				}

			default:
				// Unsupported operators are noted but do not fail filter creation —
				// they are treated as pass-through (TRUE) at emission time.
				elemResults[i].StatusCode = ua.StatusBadFilterOperatorUnsupported
			}
		}
		whereResult = &ua.ContentFilterResult{ElementResults: elemResults}
		// Store the full WhereClause for runtime evaluation.
		emi.WhereClause = ef.WhereClause
	} else {
		whereResult = &ua.ContentFilterResult{}
	}

	filterResult := &ua.EventFilterResult{
		SelectClauseResults:         selectResults,
		SelectClauseDiagnosticInfos: []*ua.DiagnosticInfo{},
		WhereClauseResult:           whereResult,
	}

	return emi, filterResult, ua.StatusOK
}

// extractNodeIDFromOperand extracts a NodeID from a LiteralOperand extension object.
func extractNodeIDFromOperand(eo *ua.ExtensionObject) *ua.NodeID {
	if eo == nil || eo.Value == nil {
		return nil
	}
	switch v := eo.Value.(type) {
	case ua.LiteralOperand:
		if v.Value == nil {
			return nil
		}
		nid, ok := v.Value.Value().(*ua.NodeID)
		if !ok {
			return nil
		}
		return nid
	case *ua.LiteralOperand:
		if v == nil || v.Value == nil {
			return nil
		}
		nid, ok := v.Value.Value().(*ua.NodeID)
		if !ok {
			return nil
		}
		return nid
	}
	return nil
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
	ns, err := s.Namespace(int(nodeID.Namespace()))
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
	// receiveTime is the ReceiveTime of an event whose Fields have none;
	// completeEvent sets it.
	receiveTime time.Time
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

// selectEventFields applies SelectClauses to a BaseEvent, returning the event
// field values in order. Unknown fields resolve to null.
func selectEventFields(event *BaseEvent, clauses []*ua.SimpleAttributeOperand) []*ua.Variant {
	fields := make([]*ua.Variant, len(clauses))
	for i, clause := range clauses {
		fields[i] = resolveEventClause(event, clause)
	}
	return fields
}

// resolveEventClause resolves a SimpleAttributeOperand against an event. The
// BrowsePath names are joined with "/" ("AckedState/Id"); an empty
// BrowsePath with AttributeId NodeId selects the ConditionId of a condition
// event (Part 9 §5.5.2).
func resolveEventClause(event *BaseEvent, clause *ua.SimpleAttributeOperand) *ua.Variant {
	if clause == nil {
		return ua.MustVariant(nil)
	}
	if len(clause.BrowsePath) == 0 && clause.AttributeID == ua.AttributeIDNodeID {
		if event.conditionID != nil {
			return ua.MustVariant(event.conditionID)
		}
		return ua.MustVariant(nil)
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
		return ua.MustVariant(nil)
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

// evalEventFilter evaluates the WhereClause of an EventFilter against an event.
// Returns true when the event passes the filter (should be delivered).
// A NULL result (undefined / unsupported operator) is treated as pass-through
// so that clients using operators not yet modelled here still receive events.
func (s *Server) evalEventFilter(event eventView, clause *ua.ContentFilter) bool {
	if clause == nil || len(clause.Elements) == 0 {
		return true
	}
	n := len(clause.Elements)
	st := &eventEvalState{visiting: make([]bool, n), done: make([]bool, n), memo: make([]tvl, n)}
	result := s.evalEventElement(event, clause.Elements, 0, st)
	return result != tvlFalse
}

// eventEvalState is the state of one WhereClause evaluation: the cycle
// guard and the result of each element evaluated so far, so that an element
// referenced by several operands is evaluated once.
type eventEvalState struct {
	visiting []bool
	done     []bool
	memo     []tvl
}

func (s *Server) evalEventElement(event eventView, elements []*ua.ContentFilterElement, idx int, st *eventEvalState) tvl {
	if idx < 0 || idx >= len(elements) {
		return tvlNull
	}
	if st.done[idx] {
		return st.memo[idx]
	}
	if st.visiting[idx] {
		return tvlNull
	}
	st.visiting[idx] = true
	r := s.evalEventElementOnce(event, elements, idx, st)
	st.visiting[idx] = false
	st.done[idx], st.memo[idx] = true, r
	return r
}

// evalEventElementOnce evaluates element idx; evalEventElement memoises its
// result.
func (s *Server) evalEventElementOnce(event eventView, elements []*ua.ContentFilterElement, idx int, st *eventEvalState) tvl {
	el := elements[idx]

	switch el.FilterOperator {
	case ua.FilterOperatorOfType:
		if len(el.FilterOperands) != 1 {
			return tvlNull
		}
		typeNodeID := extractNodeIDFromOperand(el.FilterOperands[0])
		eventType := event.eventTypeID()
		if typeNodeID == nil || eventType == nil {
			return tvlNull
		}
		return boolTVL(s.eventTypeMatches(eventType, typeNodeID))

	case ua.FilterOperatorEquals:
		a := s.resolveEventOperand(event, elements, el, 0, st)
		b := s.resolveEventOperand(event, elements, el, 1, st)
		eq, ok := variantEquals(a, b)
		if !ok {
			return tvlNull
		}
		return boolTVL(eq)

	case ua.FilterOperatorGreaterThan:
		a := s.resolveEventOperand(event, elements, el, 0, st)
		b := s.resolveEventOperand(event, elements, el, 1, st)
		c, ok := variantOrder(a, b)
		if !ok {
			return tvlNull
		}
		return boolTVL(c > 0)

	case ua.FilterOperatorLessThan:
		a := s.resolveEventOperand(event, elements, el, 0, st)
		b := s.resolveEventOperand(event, elements, el, 1, st)
		c, ok := variantOrder(a, b)
		if !ok {
			return tvlNull
		}
		return boolTVL(c < 0)

	case ua.FilterOperatorGreaterThanOrEqual:
		a := s.resolveEventOperand(event, elements, el, 0, st)
		b := s.resolveEventOperand(event, elements, el, 1, st)
		c, ok := variantOrder(a, b)
		if !ok {
			return tvlNull
		}
		return boolTVL(c >= 0)

	case ua.FilterOperatorLessThanOrEqual:
		a := s.resolveEventOperand(event, elements, el, 0, st)
		b := s.resolveEventOperand(event, elements, el, 1, st)
		c, ok := variantOrder(a, b)
		if !ok {
			return tvlNull
		}
		return boolTVL(c <= 0)

	case ua.FilterOperatorAnd:
		a := variantTVL(s.resolveEventOperand(event, elements, el, 0, st))
		b := variantTVL(s.resolveEventOperand(event, elements, el, 1, st))
		return andTVL(a, b)

	case ua.FilterOperatorOr:
		a := variantTVL(s.resolveEventOperand(event, elements, el, 0, st))
		b := variantTVL(s.resolveEventOperand(event, elements, el, 1, st))
		return orTVL(a, b)

	case ua.FilterOperatorNot:
		a := variantTVL(s.resolveEventOperand(event, elements, el, 0, st))
		return notTVL(a)

	default:
		// Unsupported operators pass through so existing clients are not broken.
		return tvlTrue
	}
}

// resolveEventOperand resolves operand j of a filter element to a *ua.Variant.
// SimpleAttributeOperand BrowsePath names are resolved against the event fields.
func (s *Server) resolveEventOperand(event eventView, elements []*ua.ContentFilterElement, el *ua.ContentFilterElement, j int, st *eventEvalState) *ua.Variant {
	if j >= len(el.FilterOperands) {
		return nil
	}
	op := el.FilterOperands[j]
	if op == nil {
		return nil
	}
	switch v := operandConcrete(op).(type) {
	case *ua.LiteralOperand:
		return v.Value
	case *ua.SimpleAttributeOperand:
		return event.eventField(v)
	case *ua.ElementOperand:
		vv := s.evalEventElement(event, elements, int(v.Index), st)
		return tvlVariant(vv)
	default:
		return nil
	}
}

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
	return s.isSubtypeOf(actual, expected)
}

// EmitBaseEvent emits a BaseEventType event to all event-monitored items watching nodeID.
// It applies each item's OfType check and full WhereClause before selecting fields.
//
// The event gets the fields of [BaseEvent] the application leaves unset. It
// goes to the items of nodeID only: an application whose events are to be
// "accessible subscribing to the Events of the Server Object" (Part 5
// §8.3.2) uses [Server.ReportEvent], or emits the event at the Server Object
// too, then with an EventID of its own, the same at every node.
func (s *Server) EmitBaseEvent(nodeID *ua.NodeID, event *BaseEvent) error {
	if event != nil {
		s.emitEvent(nodeID, event, false)
	}
	return nil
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
	e := s.completeEvent(targets[min(1, len(targets)-1)], ev)
	for _, n := range targets {
		s.emitEvent(n, e, true)
	}
}

// notifierChain returns the Server Object, notifiers and the nodes above
// them: those that refer to them with HasEventSource or a subtype, as
// HasNotifier, directly or through others (Part 3 §7.17, §7.18), each once.
// "It is permitted that, following the References, there may be more than one
// path leading to another Node"; a loop, which is not, ends at the node it
// returns to.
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
	return out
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
	ns, err := s.Namespace(int(nodeID.Namespace()))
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
	event = s.completeEvent(nodeID, event)
	// PublishedEvents of the PubSub runtime see the event too.
	s.forwardPubSubEvent(nodeID, event)
	// So does the event history of a HistoricalEventNode (Part 11 §5.4).
	s.recordEventHistory(nodeID, event)

	if s.monitoredItems() == nil || s.eventItems == nil {
		return
	}

	s.MonitoredItemService.Mu.Lock()
	items := s.MonitoredItemService.Nodes[nodeID.String()]
	targets := make([]*MonitoredItem, 0, len(items))
	for _, item := range items {
		// An item in Sampling mode queues the event, a disabled one does not
		// (Part 4 §7.23).
		if item != nil && item.Sub != nil && item.Mode != ua.MonitoringModeDisabled {
			targets = append(targets, item)
		}
	}
	s.MonitoredItemService.Mu.Unlock()

	for _, item := range targets {
		s.deliverToItem(item, event, false, false)
	}
}

// deliverToItem applies the filter of an event item to event and queues the
// selected fields in the event queue of the item. bypassWhere skips the
// OfType and WhereClause checks (RefreshStart/RefreshEnd events, Part 9
// §5.5.7). The queue is bounded by the QueueSize of the item (Part 4
// §5.13.1.5), so queueing never blocks. refresh marks the events of a
// ConditionRefresh: the client asked for all of them at once, so they may
// exceed QueueSize up to maxEventQueueSize.
func (s *Server) deliverToItem(item *MonitoredItem, event *BaseEvent, bypassWhere, refresh bool) {
	emi := s.eventItems.get(item.ID)
	if emi == nil || item.Sub == nil || !s.mayReceiveNow(item, event) {
		return
	}
	if !bypassWhere {
		// Apply OfType filter (fast path from the validated OfTypeNodeID shortcut).
		if emi.OfTypeNodeID != nil && event.EventType != nil {
			if !s.eventTypeMatches(event.EventType, emi.OfTypeNodeID) {
				return
			}
		}
		// Evaluate the full WhereClause if present (covers comparison operators).
		if emi.WhereClause != nil && len(emi.WhereClause.Elements) > 0 {
			if !s.evalEventFilter(event, emi.WhereClause) {
				return
			}
		}
	}

	item.Sub.queueEvent(item, &ua.EventFieldList{
		ClientHandle: item.Req.RequestedParameters.ClientHandle,
		EventFields:  selectEventFields(event, emi.SelectClauses),
	}, refresh, event.accessFields())
	s.MonitoredItemService.trigger(item)
}
