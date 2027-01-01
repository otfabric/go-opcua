// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"maps"
	"math"
	"slices"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/channelsec"
	"github.com/otfabric/go-opcua/server/attrs"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// Historical events (Part 11 §5.4, §6.5.2, §6.9.4, §6.9.7).
//
// An Object or View whose EventNotifier attribute has the HistoryRead bit
// (Part 3 §5.4, Part 11 §5.4.4) is a HistoricalEventNode: the server hands
// every event reported on it to the [EventHistoryProvider] of the server,
// the events reported on the Server object and the other notifiers of a
// condition or an audit event included, as the event items of those
// notifiers receive them. Its HistoricalEventFilter Property (Part 11
// §5.4.2) selects what is stored: the events its WhereClause passes, with
// the fields of its SelectClauses. HistoryRead ReadEventDetails reads the
// history, HistoryUpdate UpdateEventDetails and DeleteEventDetails change it
// when the HistoryWrite bit is set too.

// HistoricalEvent is an event in the event history of a notifier. Fields
// holds its fields by their BrowsePath, the names joined with "/"
// ("EventId", "Time", "AckedState/Id"); the key "" holds the ConditionId of
// a condition event (the SelectClause with an empty BrowsePath and
// AttributeId NodeId, Part 9 §5.5.2). A field that is not there is null.
// Providers treat a HistoricalEvent as immutable.
type HistoricalEvent struct {
	Fields map[string]*ua.Variant
	// Audit is set for an event that was reported as an audit event
	// ([Server.ReportAuditEvent]), whatever its EventType, and for one whose
	// EventType is an AuditEventType: who may read it, and which of its values,
	// depends on that. A provider stores it with the Fields.
	Audit bool

	// class is what the event is to the Historian: whose events displace
	// whose (Historian.RecordEvent).
	class eventClass
}

// historicalConditionIDKey is the key of the ConditionId in
// HistoricalEvent.Fields.
const historicalConditionIDKey = ""

// baseEventFields are the fields of a BaseEvent outside its Fields map.
var baseEventFields = []string{"EventId", "EventType", "SourceNode", "SourceName", "Time", "Message", "Severity"}

// keptEventFields are the fields the server always stores: the history needs
// them to order and to find the events and to tell who may read them, whatever the
// HistoricalEventFilter selects.
var keptEventFields = []string{"EventId", "EventType", "SourceNode", "Time", "ReceiveTime"}

// NewHistoricalEvent returns the fields of ev as a HistoricalEvent, as a
// SelectClause of an event item would see them.
func NewHistoricalEvent(ev *BaseEvent) *HistoricalEvent {
	f := make(map[string]*ua.Variant, len(ev.Fields)+len(baseEventFields)+1)
	for k, v := range ev.Fields {
		if v != nil {
			f[k] = v
		}
	}
	for _, name := range baseEventFields {
		f[name] = resolveBaseEventField(ev, name)
	}
	if isNullField(f[fieldReceiveTime]) && !ev.receiveTime.IsZero() {
		f[fieldReceiveTime] = ua.MustVariant(ev.receiveTime)
	}
	if ev.conditionID != nil {
		f[historicalConditionIDKey] = ua.MustVariant(ev.conditionID)
	}
	return &HistoricalEvent{Fields: f, Audit: ev.audit}
}

// field returns the value of a field, nil if the event has none.
func (e *HistoricalEvent) field(name string) any {
	if e == nil {
		return nil
	}
	if v := e.Fields[name]; v != nil {
		return v.Value()
	}
	return nil
}

// EventID returns the EventId of the event (nil if it has none).
func (e *HistoricalEvent) EventID() []byte {
	b, _ := e.field("EventId").([]byte)
	return b
}

// Time returns the Time of the event (zero if it has none).
func (e *HistoricalEvent) Time() time.Time {
	t, _ := e.field("Time").(time.Time)
	return t
}

// EventType returns the EventType of the event (nil if it has none).
func (e *HistoricalEvent) EventType() *ua.NodeID {
	t, _ := e.field("EventType").(*ua.NodeID)
	return t
}

// sourceNode returns the SourceNode of the event, nil for a null one or none.
func (e *HistoricalEvent) sourceNode() *ua.NodeID {
	n, _ := e.field("SourceNode").(*ua.NodeID)
	if isNullNodeID(n) {
		return nil
	}
	return n
}

func (e *HistoricalEvent) eventField(clause *ua.SimpleAttributeOperand) *ua.Variant {
	if clause == nil {
		return nullField
	}
	if v := e.Fields[clauseKey(clause)]; v != nil {
		return v
	}
	return nullField
}

func (e *HistoricalEvent) eventTypeID() *ua.NodeID { return e.EventType() }

// replacing returns e as the replacement of old. A Replace replaces the fields
// that e gives (Part 11 §6.9.4.3); an Update replaces the event (§6.9.4.4), with
// the EventId, EventType and Time of old that e does not give. An audit event keeps
// its EventType, SourceNode and AttributeId, or has none of them as before.
func (e *HistoricalEvent) replacing(old *HistoricalEvent, perform ua.PerformUpdateType) *HistoricalEvent {
	f := make(map[string]*ua.Variant, len(e.Fields)+len(old.Fields))
	if perform == ua.PerformUpdateTypeReplace {
		maps.Copy(f, old.Fields)
	}
	for k, v := range e.Fields {
		f[k] = v
	}
	for _, name := range []string{"EventId", "EventType", "Time"} {
		if v := old.Fields[name]; f[name] == nil && v != nil {
			f[name] = v
		}
	}
	if old.Audit {
		// Who may read an audit event and the values in it (auditValuesOf) does
		// not change.
		for _, name := range []string{"EventType", "SourceNode", "AttributeId"} {
			if v := old.Fields[name]; v != nil {
				f[name] = v
			} else {
				delete(f, name)
			}
		}
	}
	return &HistoricalEvent{Fields: f, Audit: old.Audit}
}

// clauseKey is the HistoricalEvent.Fields key a SelectClause refers to.
func clauseKey(clause *ua.SimpleAttributeOperand) string {
	if len(clause.BrowsePath) == 0 && clause.AttributeID == ua.AttributeIDNodeID {
		return historicalConditionIDKey
	}
	return eventFieldPath(clause.BrowsePath)
}

// EventHistoryOptions configure the event history of a notifier
// ([Server.EnableEventHistory]).
type EventHistoryOptions struct {
	// Writable sets the HistoryWrite bit of the EventNotifier: HistoryUpdate
	// may insert, replace, update and delete the events of the notifier.
	Writable bool
	// Filter is the HistoricalEventFilter Property (Part 11 §5.4.2): its
	// WhereClause selects the events stored, its SelectClauses the fields
	// stored (EventId, EventType, Time and ReceiveTime are always stored).
	// A client that reads a field the filter does not select gets
	// Bad_NoData for it (Part 11 §6.5.2.2). Nil stores whole events; the
	// Property then lists the fields of BaseEventType, as a guideline of
	// what the history holds.
	Filter *ua.EventFilter
}

// EnableEventHistory makes the Object or View notifier a HistoricalEventNode
// (Part 11 §5.4): it sets the SubscribeToEvents and HistoryRead bits of its
// EventNotifier attribute (and HistoryWrite with opts.Writable) and adds
// the HistoricalEventFilter Property. The events reported on the notifier
// from then on go to the [EventHistoryProvider] of the server; the default
// [*Historian] keeps them once EnableEvents was called for the notifier.
func (s *Server) EnableEventHistory(notifier *ua.NodeID, opts EventHistoryOptions) error {
	if notifier == nil {
		return ua.StatusBadNodeIDInvalid
	}
	n := s.Node(notifier)
	if n == nil {
		return ua.StatusBadNodeIDUnknown
	}
	if notifier.Namespace() == 0 {
		// Namespace 0 nodes are shared between servers.
		if own := s.ownNode(notifier.IntID()); own != nil {
			n = own
		}
	}
	if !hasEventNotifier(n) {
		return ua.StatusBadNodeClassInvalid
	}
	old := eventNotifierOf(n)
	if old&byte(ua.EventNotifierTypeHistoryRead) == 0 {
		// The history keeps the events committed after it was enabled. The
		// position is stored before the HistoryRead bit is set: a delivery
		// that sees the bit sees the position.
		s.histEventsSince.Store(notifier.String(), s.modelJournal().position())
	}
	bits := old | byte(ua.EventNotifierTypeSubscribeToEvents|ua.EventNotifierTypeHistoryRead)
	if opts.Writable {
		bits |= byte(ua.EventNotifierTypeHistoryWrite)
	} else {
		bits &^= byte(ua.EventNotifierTypeHistoryWrite)
	}
	if err := n.SetAttribute(ua.AttributeIDEventNotifier, DataValueFromValue(bits)); err != nil {
		return err
	}
	s.histEventsAll.Store(notifier.String(), opts.Filter == nil)
	filter := opts.Filter
	if filter == nil {
		filter = ua.NewEventFilter().Select(baseEventFields...).Select("ReceiveTime").Build()
	}
	return s.setHistoricalEventFilter(n, filter)
}

// historicalEventFilterName is the BrowseName of the HistoricalEventFilter
// Property (Part 11 §5.4.2).
const historicalEventFilterName = "HistoricalEventFilter"

// setHistoricalEventFilter sets the HistoricalEventFilter Property of n,
// adding it if n has none.
func (s *Server) setHistoricalEventFilter(n *Node, filter *ua.EventFilter) error {
	val := func() *ua.DataValue { return DataValueFromValue(ua.NewExtensionObject(filter)) }
	if p := s.historicalEventFilterNode(n); p != nil {
		p.mu.Lock()
		p.setValueFuncLocked(val, p.appVal)
		p.mu.Unlock()
		return nil
	}
	ns, err := s.space(int(n.ID().Namespace()))
	if err != nil {
		return err
	}
	// "<id>.HistoricalEventFilter" in the namespace of the notifier, as the
	// other Properties the server generates (childPropertyID).
	pid := childPropertyID(n.ID(), historicalEventFilterName)
	p := NewNode(pid, Attributes{
		ua.AttributeIDNodeClass:       DataValueFromValue(uint32(ua.NodeClassVariable)),
		ua.AttributeIDBrowseName:      DataValueFromValue(&ua.QualifiedName{Name: historicalEventFilterName}),
		ua.AttributeIDDisplayName:     DataValueFromValue(attrs.DisplayName(historicalEventFilterName, "")),
		ua.AttributeIDDescription:     DataValueFromValue(&ua.LocalizedText{}),
		ua.AttributeIDDataType:        DataValueFromValue(ua.NewNumericExpandedNodeID(0, id.EventFilter)),
		ua.AttributeIDValueRank:       DataValueFromValue(int32(-1)),
		ua.AttributeIDAccessLevel:     DataValueFromValue(byte(ua.AccessLevelTypeCurrentRead)),
		ua.AttributeIDUserAccessLevel: DataValueFromValue(byte(ua.AccessLevelTypeCurrentRead)),
	}, nil, val)
	p = ns.AddNode(p)
	if tn := s.Node(ua.NewNumericNodeID(0, id.PropertyType)); tn != nil {
		p.AddRef(tn, RefType(id.HasTypeDefinition), true)
	}
	linkChild(n, p, id.HasProperty)
	return nil
}

// historicalEventFilterNode returns the HistoricalEventFilter Property of n
// (nil if it has none).
func (s *Server) historicalEventFilterNode(n *Node) *Node {
	for _, r := range n.refsSnapshot() {
		if r == nil || !r.IsForward || r.ReferenceTypeID == nil || standardID(r.ReferenceTypeID) != id.HasProperty ||
			r.BrowseName == nil || r.BrowseName.Name != historicalEventFilterName || r.NodeID == nil {
			continue
		}
		if p := s.Node(r.NodeID.NodeID); p != nil {
			return p
		}
	}
	return nil
}

// storageFilter returns the HistoricalEventFilter that decides what the
// history of notifier n stores; nil stores whole events.
func (s *Server) storageFilter(notifier *ua.NodeID, n *Node) *ua.EventFilter {
	if all, ok := s.histEventsAll.Load(notifier.String()); ok && all.(bool) {
		return nil
	}
	p := s.historicalEventFilterNode(n)
	if p == nil {
		return nil
	}
	dv := p.Value()
	if dv == nil || dv.Value == nil {
		return nil
	}
	eo, ok := dv.Value.Value().(*ua.ExtensionObject)
	if !ok || eo == nil {
		return nil
	}
	switch f := eo.Value.(type) {
	case *ua.EventFilter:
		return f
	case ua.EventFilter:
		return &f
	}
	return nil
}

// storedFields returns the keys of the fields a HistoricalEventFilter
// stores; nil for every field.
func storedFields(filter *ua.EventFilter) map[string]bool {
	if filter == nil {
		return nil
	}
	keys := make(map[string]bool, len(filter.SelectClauses)+len(keptEventFields))
	for _, c := range filter.SelectClauses {
		if c != nil {
			keys[clauseKey(c)] = true
		}
	}
	for _, k := range keptEventFields {
		keys[k] = true
	}
	return keys
}

// eventNotifierOf returns the EventNotifier attribute of n. The attribute is
// a Byte (Part 3 §5.5.1); an Int32 or UInt32 value outside 0..255 is not an
// EventNotifier and reads as 0 rather than as its low byte.
func eventNotifierOf(n *Node) byte {
	av, err := n.Attribute(ua.AttributeIDEventNotifier)
	if err != nil || av == nil {
		return 0
	}
	return eventNotifierBits(av.Value)
}

// eventNotifierMask are the bits of an EventNotifier that are not reserved
// (Part 3 §8.59).
const eventNotifierMask = byte(ua.EventNotifierTypeSubscribeToEvents | ua.EventNotifierTypeHistoryRead | ua.EventNotifierTypeHistoryWrite)

// eventNotifierBits returns the EventNotifier of the attribute value dv.
func eventNotifierBits(dv *ua.DataValue) byte {
	if dv == nil || dv.Value == nil {
		return 0
	}
	switch v := dv.Value.Value().(type) {
	case byte:
		return v
	case int32:
		if v >= 0 && v <= math.MaxUint8 {
			return byte(v)
		}
	case uint32:
		if v <= math.MaxUint8 {
			return byte(v)
		}
	}
	return 0
}

// recordEventHistory hands an event reported on notifier to the event
// history provider when notifier is a HistoricalEventNode. The
// HistoricalEventFilter decides whether, and with which fields, the event is
// stored. The event has its EventId, Time and ReceiveTime (completeEvent): the
// stored event is the one the event items receive. The event is recorded
// later, on a goroutine of the recorder (eventRecorder).
// seq is the sequence number of the record of the event in the journal: an
// event committed before the history of notifier was enabled is not kept.
func (s *Server) recordEventHistory(seq uint64, notifier *ua.NodeID, event *BaseEvent) {
	h, _ := s.history()
	p, ok := h.(EventHistoryProvider)
	if !ok || notifier == nil || event == nil {
		return
	}
	if since, ok := s.histEventsSince.Load(notifier.String()); ok && seq <= since.(uint64) {
		return
	}
	n := s.Node(notifier)
	if n == nil || eventNotifierOf(n)&byte(ua.EventNotifierTypeHistoryRead) == 0 {
		return
	}
	filter := s.storageFilter(notifier, n)
	if filter != nil && filter.WhereClause != nil && len(filter.WhereClause.Elements) > 0 && !s.evalEventFilter(event, filter.WhereClause, nil) {
		return
	}
	he := NewHistoricalEvent(event)
	he.Audit = he.Audit || s.isAuditEventType(he.EventType())
	if keys := storedFields(filter); keys != nil {
		for k := range he.Fields {
			if !keys[k] {
				delete(he.Fields, k)
			}
		}
	}
	he.class = classOf(event, he)
	s.recorder().add(pendingEvent{p: p, notifier: notifier, he: he, class: he.class})
}

// eventReadDetails returns the ReadEventDetails of HistoryRead details:
// ReadEventDetails, or ReadEventDetails2 without ReadModified (Part 11
// §6.5.2.3). supported is false for the event details the server does not
// serve (ReadModified, ReadEventDetailsSorted); ok is false for other
// details.
func eventReadDetails(details any) (d *ua.ReadEventDetails, supported, ok bool) {
	switch v := details.(type) {
	case *ua.ReadEventDetails:
		return v, v != nil, true
	case ua.ReadEventDetails:
		return &v, true, true
	case *ua.ReadEventDetails2:
		if v == nil || v.ReadModified {
			return nil, false, true
		}
		return &ua.ReadEventDetails{NumValuesPerNode: v.NumValuesPerNode, StartTime: v.StartTime, EndTime: v.EndTime, Filter: v.Filter}, true, true
	case ua.ReadEventDetails2:
		return eventReadDetails(&v)
	case *ua.ReadEventDetailsSorted, ua.ReadEventDetailsSorted:
		// No SortByEventFields are offered (Part 11 §5.4.3, §6.5.2.5).
		return nil, false, true
	}
	return nil, false, false
}

// timeDomainGiven reports whether a HistoryRead specifies at least two of
// numValuesPerNode, startTime and endTime (Part 11 §6.5.2.1, §6.5.3.1).
func timeDomainGiven(numValues uint32, start, end time.Time) bool {
	given := 0
	for _, ok := range []bool{numValues > 0, !start.IsZero(), !end.IsZero()} {
		if ok {
			given++
		}
	}
	return given >= 2
}

// checkReadEventDetails checks the parameters of a ReadEventDetails that
// hold for every node of the request (Part 11 §6.5.2.1 Table 29): at least
// two of NumValuesPerNode, StartTime and EndTime, and a Filter with at least
// one SelectClause that is not too large. The answers are service results (Part 4 §5.11.3 Table
// 51).
func checkReadEventDetails(d *ua.ReadEventDetails) ua.StatusCode {
	if !timeDomainGiven(d.NumValuesPerNode, d.StartTime, d.EndTime) {
		return ua.StatusBadHistoryOperationInvalid
	}
	if d.Filter == nil || len(d.Filter.SelectClauses) == 0 || largeEventFilter(d.Filter) {
		return ua.StatusBadEventFilterInvalid
	}
	return ua.StatusOK
}

// eventHistoryNode returns the node of an event history operation: a
// HistoricalEventNode whose history the session may read or, with another
// permission than ReadHistory required, change. The status of a refusal is the result of the
// operation.
func (s *Server) eventHistoryNode(ctx context.Context, sc *uasc.SecureChannel, sess *session, nodeID *ua.NodeID, required ua.PermissionType, over *operationsOver) (*Node, ua.StatusCode) {
	return s.eventHistoryNodeBound(ctx, sc, sess, nodeID, required, over, nil)
}

// eventHistoryNodeBound is eventHistoryNode; bound, if not nil, gets what its
// decision is bound to, for the service to check again where it carries the
// operation out.
func (s *Server) eventHistoryNodeBound(ctx context.Context, sc *uasc.SecureChannel, sess *session, nodeID *ua.NodeID, required ua.PermissionType, over *operationsOver, bound *decisionBinding) (*Node, ua.StatusCode) {
	if nodeID == nil {
		return nil, ua.StatusBadNodeIDInvalid
	}
	if bound == nil {
		bound = &decisionBinding{}
	}
	// The decision is about the Node n, as it is now.
	*bound = s.bindDecision(sess, required, nodeID)
	n, tracked := bound.node(0)
	if !tracked {
		n = s.Node(nodeID)
	}
	if n == nil {
		return nil, ua.StatusBadNodeIDUnknown
	}
	var pre mandated
	if s.asksApplication() {
		pre = func() ua.StatusCode { return s.checkAccessRestrictions(sc, n) }
	}
	if st := s.checkHistory(s.withServiceCheck(ctx, func() ua.StatusCode { return s.checkAccessRestrictions(sc, n) }), sess, nodeID, required, over, pre); st != ua.StatusOK {
		return nil, st
	}
	if st := s.stillAsked(ctx, sess); st != ua.StatusOK {
		return nil, st
	}
	if st := s.holds(bound, required); st != ua.StatusOK {
		return nil, st
	}
	if st := s.checkAccessRestrictions(sc, n); st != ua.StatusOK {
		return nil, st
	}
	if s.historyOfDeleted(nodeID) {
		return nil, ua.StatusBadHistoryOperationUnsupported // checkDataHistory
	}
	write := required != ua.PermissionTypeReadHistory
	bits := eventNotifierOf(n)
	switch {
	case write && bits&byte(ua.EventNotifierTypeHistoryWrite) != 0:
		return n, ua.StatusOK
	case bits&byte(ua.EventNotifierTypeHistoryRead) == 0:
		// Not a HistoricalEventNode (Part 11 §5.4.4).
		return nil, ua.StatusBadHistoryOperationUnsupported
	case write:
		return nil, ua.StatusBadNotWritable
	}
	return n, ua.StatusOK
}

// maxHistoryEventFields is how many fields the events of a node have in one
// response of a HistoryRead; the events beyond them follow with a continuation
// point: the Server "can return fewer results" than asked for (Part 11 §6.3).
const maxHistoryEventFields = 1 << 17

// maxHistoryFilterSteps is how many steps (maxFilterSteps) the WhereClause of a
// HistoryRead takes for the events of all its nodes, of which each has an equal
// share: a node that needs more is Bad_TooManyOperations. It is a limit of this
// library.
const maxHistoryFilterSteps = 1 << 28

// maxHistoryRangeBytes is about how many bytes the fields with an IndexRange
// have in one response of a HistoryRead of events. It is a limit of this
// library.
const maxHistoryRangeBytes = 16 << 20

// readEventHistory serves ReadEventDetails (Part 11 §6.5.2) for one of nodes nodes:
// the events of the provider that pass the WhereClause of the filter (and
// that the session may receive), with the fields of its
// SelectClauses. A field the HistoricalEventFilter does not store is
// Bad_NoData (Part 11 §6.5.2.2); a field the event does not have is null
// (Part 11 §5.4.1). TimestampsToReturn applies to fields of type DataValue
// only (Part 11 §6.5.2.2); the history holds none, so it is ignored.
func (s *AttributeService) readEventHistory(ctx context.Context, sc *uasc.SecureChannel, sess *session, p EventHistoryProvider, release func(cp []byte), d *ua.ReadEventDetails, nodeID *ua.NodeID, nodes int, continuationPoint []byte) *ua.HistoryReadResult {
	var bound decisionBinding
	n, st := s.srv.eventHistoryNodeBound(ctx, sc, sess, nodeID, ua.PermissionTypeReadHistory, nil, &bound)
	if st != ua.StatusOK {
		return &ua.HistoryReadResult{StatusCode: st}
	}
	stored := storedFields(s.srv.storageFilter(nodeID, n))
	where, like := d.Filter.WhereClause, &likePatterns{}
	left, enough := nodeShare(maxHistoryFilterSteps, maxHistoryFilterSteps, nodes), true
	access := changesAccess{ctx: ctx, sc: sc, sess: sess, known: true}
	match := func(e *HistoricalEvent) bool {
		visible, ok := s.srv.seesChanges(e, access)
		if !ok {
			return false
		}
		if where != nil && len(where.Elements) > 0 {
			if !enough {
				return false
			}
			var pass bool
			if pass, enough = s.srv.passes(s.srv.seenBy(ctx, sess, visible, s.srv.auditValuesOf(e)), where, like, &left); !pass || !enough {
				return false
			}
		}
		return s.srv.mayReadEvent(ctx, s.srv.requestSecurity(sess, sc), sess, e)
	}
	numValues := uint32(max(1, nodeShare(maxHistoryEventFields, maxRequestEventFields, nodes)/len(d.Filter.SelectClauses)))
	if d.NumValuesPerNode > 0 {
		numValues = min(numValues, d.NumValuesPerNode)
	}
	events, cp, st := p.ReadEvents(nodeID, d.StartTime, d.EndTime, numValues, match, continuationPoint)
	if isBad(st) {
		return &ua.HistoryReadResult{StatusCode: st}
	}
	if !enough {
		if len(cp) > 0 {
			release(cp)
		}
		return &ua.HistoryReadResult{StatusCode: ua.StatusBadTooManyOperations}
	}
	lists := s.srv.eventFieldLists(events, d.Filter.SelectClauses, stored, nodeShare(maxHistoryRangeBytes, maxHistoryRangeBytes, nodes), func(e eventView, x *auditValues) eventView {
		if visible, ok := s.srv.seesChanges(e, access); ok {
			return s.srv.seenBy(ctx, sess, visible, x)
		}
		// A provider that does not ask match, or rights that have changed since.
		return s.srv.seenBy(ctx, sess, &changesView{eventView: e}, x)
	})
	// The events were read, and checked one by one, while the decision about
	// the notifier was to hold: a change of the session, its Roles, the
	// permissions or the notifier meanwhile refuses them all.
	if st := s.srv.holdsUnlessDeleted(&bound, ua.PermissionTypeReadHistory); st != ua.StatusOK {
		if len(cp) > 0 {
			release(cp)
		}
		return &ua.HistoryReadResult{StatusCode: st}
	}
	return &ua.HistoryReadResult{
		StatusCode:        st,
		ContinuationPoint: cp,
		HistoryData:       ua.NewExtensionObject(&ua.HistoryEvent{Events: lists}),
	}
}

// eventFieldLists returns the fields of the SelectClauses of events, as seen returns
// them for their auditValues; one the history does not store (stored) is
// Bad_NoData. Those with an IndexRange are copies: once they have rangeBytes
// together the others are Bad_ResponseTooLarge.
func (s *Server) eventFieldLists(events []*HistoricalEvent, clauses []*ua.SimpleAttributeOperand, stored map[string]bool, rangeBytes int, seen func(eventView, *auditValues) eventView) []*ua.HistoryEventFieldList {
	out := make([]*ua.HistoryEventFieldList, len(events))
	for i, e := range events {
		view := seen(e, s.auditValuesOf(e))
		fields := make([]*ua.Variant, len(clauses))
		for j, c := range clauses {
			if stored != nil && c != nil && !stored[clauseKey(c)] {
				fields[j] = ua.MustVariant(ua.StatusBadNoData)
				continue
			}
			ranged := c != nil && c.IndexRange != ""
			if ranged && rangeBytes <= 0 {
				fields[j] = ua.MustVariant(ua.StatusBadResponseTooLarge)
				continue
			}
			fields[j] = s.selectField(view, c)
			if ranged {
				rangeBytes -= variantSize(fields[j])
			}
		}
		out[i] = &ua.HistoryEventFieldList{EventFields: fields}
	}
	return out
}

// mayReadEvent reports whether the session may read the event from the history:
// one that it may receive live (mayReceive). "A Client only receives an Event if
// this bit is set" on the Nodes of its EventType and SourceNode (Part 3 §8.55).
func (s *Server) mayReadEvent(ctx context.Context, ch channelsec.Security, sess *session, e *HistoricalEvent) bool {
	return s.mayReceiveEvent(ctx, sess, ch, e.EventType(), e.sourceNode(), e.Audit)
}

// updateEventHistory serves UpdateEventDetails (Part 11 §6.9.4).
//
// The details are checked as a whole (StatusCode): PerformInsertReplace
// Delete is Bad_InvalidArgument (§6.9.4.1); the filter needs SelectClauses
// and no WhereClause (Bad_EventFilterInvalid) and no IndexRange
// (Bad_IndexRangeInvalid); Insert and Update need EventType, Time and the
// mandatory fields of the EventTypes that are stored, Replace EventId
// (Bad_ArgumentsMissing, §6.9.4.2 to §6.9.4.4).
// Each event then has its OperationResult: Bad_InvalidArgument for a field
// list of the wrong length or a field of the wrong type,
// Bad_TypeDefinitionInvalid for an unknown EventType,
// Bad_SourceNodeIdInvalid for a SourceNode that is no event source, Good_DataIgnored when a
// SelectClause is no field of the EventType or the HistoricalEventFilter does
// not store it. The DiagnosticInfos name the fields that are ignored or invalid.
// Events matched by EventId; Insert and Update give an event without one a
// new EventId, and a null field a suitable default or Bad_InvalidArgument.
//
// a gets the EventIds of the events the provider inserted (Part 11 §5.8.1)
// and, when the server audits, the events before the update (§5.8.2).
func (s *AttributeService) updateEventHistory(ctx context.Context, sc *uasc.SecureChannel, sess *session, h HistoryProvider, d *ua.UpdateEventDetails, a *historyUpdateAudit, over *operationsOver) *ua.HistoryUpdateResult {
	up, ok := h.(EventHistoryUpdater)
	if !ok {
		return &ua.HistoryUpdateResult{StatusCode: ua.StatusBadHistoryOperationUnsupported}
	}
	var bound decisionBinding
	required := historyUpdatePermission(d.PerformInsertReplace)
	n, st := s.srv.eventHistoryNodeBound(ctx, sc, sess, d.NodeID, required, over, &bound)
	if st != ua.StatusOK {
		return &ua.HistoryUpdateResult{StatusCode: st}
	}
	perform := d.PerformInsertReplace
	switch perform {
	case ua.PerformUpdateTypeInsert, ua.PerformUpdateTypeReplace, ua.PerformUpdateTypeUpdate:
	default:
		return &ua.HistoryUpdateResult{StatusCode: ua.StatusBadInvalidArgument}
	}
	f := d.Filter
	if f == nil || len(f.SelectClauses) == 0 || largeEventFilter(f) || f.WhereClause != nil && len(f.WhereClause.Elements) > 0 {
		return &ua.HistoryUpdateResult{StatusCode: ua.StatusBadEventFilterInvalid}
	}
	keys := make([]string, len(f.SelectClauses))
	for i, c := range f.SelectClauses {
		if c == nil {
			return &ua.HistoryUpdateResult{StatusCode: ua.StatusBadEventFilterInvalid}
		}
		if c.IndexRange != "" {
			return &ua.HistoryUpdateResult{StatusCode: ua.StatusBadIndexRangeInvalid}
		}
		keys[i] = clauseKey(c)
	}
	filter := s.srv.storageFilter(d.NodeID, n)
	stored := storedFields(filter)
	types := s.srv.updatedEventTypes(h, d, keys)
	if s.srv.missesEventField(h, d, types, filter) {
		return &ua.HistoryUpdateResult{StatusCode: ua.StatusBadArgumentsMissing}
	}
	ops := make([]ua.StatusCode, len(d.EventData))
	fields := make([][]int, len(d.EventData))
	var events []*HistoricalEvent
	var index []int
	for i, efl := range d.EventData {
		if efl == nil || len(efl.EventFields) != len(keys) {
			ops[i] = ua.StatusBadInvalidArgument
			continue
		}
		ignored := s.srv.ignoredFields(f.SelectClauses, keys, types[i], providedFields(h, d.NodeID, types[i], stored))
		ev, invalid, st := s.srv.historicalEventOf(f.SelectClauses, keys, types[i], efl.EventFields, perform, ignored)
		if st == ua.StatusOK && perform != ua.PerformUpdateTypeReplace {
			invalid = s.srv.defaultFields(ev.Fields, d.NodeID, types[i], f.SelectClauses, keys, ignored)
			if len(invalid) > 0 {
				st = ua.StatusBadInvalidArgument
			}
		}
		if st != ua.StatusOK {
			ops[i], fields[i] = st, invalid
			continue
		}
		events = append(events, ev)
		index = append(index, i)
		fields[i] = ignored
	}
	if len(events) == 0 {
		a.fields, a.fieldNames = fields, keys
		return &ua.HistoryUpdateResult{StatusCode: ua.StatusOK, OperationResults: ops}
	}
	if perform != ua.PerformUpdateTypeInsert && s.srv.auditsChanges() {
		a.oldEvents = s.srv.oldEvents(h, d, stored, events)
	}
	if perform == ua.PerformUpdateTypeReplace && slices.ContainsFunc(keys, decidesReader) {
		if events, index = s.withoutWithheld(ctx, sc, sess, h, d.NodeID, events, index, ops, fields); len(events) == 0 {
			a.fields, a.fieldNames = fields, keys
			return &ua.HistoryUpdateResult{StatusCode: ua.StatusOK, OperationResults: ops}
		}
	}
	// The decision still holds after the events to replace were read.
	if st := s.srv.holdsUnlessDeleted(&bound, required); st != ua.StatusOK {
		return &ua.HistoryUpdateResult{StatusCode: st}
	}
	res := up.UpdateEvents(d.NodeID, perform, events)
	if res == nil {
		return &ua.HistoryUpdateResult{StatusCode: ua.StatusBadInternalError}
	}
	if isBad(res.StatusCode) {
		return &ua.HistoryUpdateResult{StatusCode: res.StatusCode}
	}
	for j, i := range index {
		op := ua.StatusBadInternalError
		if j < len(res.OperationResults) {
			op = res.OperationResults[j]
		}
		if op == ua.StatusGoodEntryInserted {
			a.inserted = append(a.inserted, events[j].EventID())
		}
		switch {
		case op.Uint32()&0xC0000000 != 0:
			fields[i] = nil
		case len(fields[i]) > 0:
			op = ua.StatusGoodDataIgnored
		}
		ops[i] = op
	}
	a.fields, a.fieldNames = fields, keys
	return &ua.HistoryUpdateResult{StatusCode: res.StatusCode, OperationResults: ops}
}

// decidesReader reports whether who may read an event depends on the field key
// (mayReadEvent, seesChanges).
func decidesReader(key string) bool {
	return key == "SourceNode" || key == "EventType" || key == "Changes"
}

// withoutWithheld returns events and their index without those that replace an
// event that HistoryRead does not give the session. They are
// Bad_NoEntryExists, as one that is not there.
func (s *AttributeService) withoutWithheld(ctx context.Context, sc *uasc.SecureChannel, sess *session, h HistoryProvider, node *ua.NodeID, events []*HistoricalEvent, index []int, ops []ua.StatusCode, fields [][]int) ([]*HistoricalEvent, []int) {
	ids := map[string]bool{}
	for _, e := range events {
		ids[string(e.EventID())] = true
	}
	old, ok := s.srv.eventsByID(h, node, func(id string) bool { return ids[id] })
	if _, reads := h.(EventHistoryProvider); !ok && !reads {
		return events, index // No client reads the events of h.
	}
	withheld := map[string]bool{}
	access := changesAccess{ctx: ctx, sc: sc, sess: sess, known: true}
	for _, e := range old {
		if _, sees := s.srv.seesChanges(e, access); !sees || !s.srv.mayReadEvent(ctx, s.srv.requestSecurity(sess, sc), sess, e) {
			withheld[string(e.EventID())] = true
		}
	}
	var keptEvents []*HistoricalEvent
	var keptIndex []int
	for j, e := range events {
		switch i := index[j]; {
		case !ok:
			ops[i], fields[i] = ua.StatusBadHistoryOperationUnsupported, nil
		case withheld[string(e.EventID())]:
			ops[i], fields[i] = ua.StatusBadNoEntryExists, nil
		default:
			keptEvents, keptIndex = append(keptEvents, e), append(keptIndex, i)
		}
	}
	return keptEvents, keptIndex
}

// oldEvents returns the events that an update replaces, read from h before it,
// with the fields of the SelectClauses: "the value that the Events contained
// before the update. It is acceptable for a Server that does not have this
// information to report a null value" (Part 11 §5.8.2).
func (s *Server) oldEvents(h HistoryProvider, d *ua.UpdateEventDetails, stored map[string]bool, events []*HistoricalEvent) []*ua.HistoryEventFieldList {
	ids := map[string]bool{}
	for _, e := range events {
		ids[string(e.EventID())] = true
	}
	old, ok := s.eventsByID(h, d.NodeID, func(id string) bool { return ids[id] })
	if !ok {
		return nil
	}
	return s.eventFieldLists(old, d.Filter.SelectClauses, stored, maxHistoryRangeBytes, func(e eventView, x *auditValues) eventView {
		// Who gets them may read this history, not the node whose values an
		// event in it has, nor the Nodes of its Changes.
		if changesOf(e) != nil {
			e = &changesView{eventView: e}
		}
		return x.redact(e)
	})
}

// eventsByID returns the events of the history of node whose EventId has
// returns true for; false where h does not give them.
func (s *Server) eventsByID(h HistoryProvider, node *ua.NodeID, has func(string) bool) ([]*HistoricalEvent, bool) {
	p, ok := h.(EventHistoryProvider)
	if !ok {
		return nil, false
	}
	match := func(e *HistoricalEvent) bool { return has(string(e.EventID())) }
	var events []*HistoricalEvent
	var cp []byte
	for range maxRawPages {
		page, next, st := p.ReadEvents(node, dateTimeEpoch, lastDateTime, 0, match, cp)
		if isBad(st) {
			return nil, false
		}
		events = append(events, page...)
		if cp = next; len(cp) == 0 {
			return events, true
		}
	}
	h.ReleaseContinuation(cp)
	return nil, false
}

// updatedEventTypes returns the EventType of each event of d, nil where it is
// not known: the one of the event, or the one of the event it replaces, which
// keeps it.
func (s *Server) updatedEventTypes(h HistoryProvider, d *ua.UpdateEventDetails, keys []string) []*ua.NodeID {
	types := make([]*ua.NodeID, len(d.EventData))
	replaced := map[string][]int{}
	for i, efl := range d.EventData {
		if efl == nil || len(efl.EventFields) != len(keys) {
			continue
		}
		var eventID string
		for j, v := range efl.EventFields {
			switch keys[j] {
			case "EventType":
				types[i] = nodeIDOperand(v)
			case "EventId":
				if v != nil {
					b, _ := v.Value().([]byte)
					eventID = string(b)
				}
			}
		}
		if types[i] != nil {
			continue
		}
		if d.PerformInsertReplace == ua.PerformUpdateTypeReplace {
			replaced[eventID] = append(replaced[eventID], i)
		}
	}
	// The history is read only for a field that not every event has.
	base := ua.NewNumericNodeID(0, id.BaseEventType)
	if _, byType := h.(EventHistoryFields); len(replaced) == 0 || !byType && len(s.ignoredFields(d.Filter.SelectClauses, keys, base, nil)) == 0 {
		return types
	}
	events, _ := s.eventsByID(h, d.NodeID, func(id string) bool { return replaced[id] != nil })
	for _, e := range events {
		for _, i := range replaced[string(e.EventID())] {
			types[i] = e.EventType()
		}
	}
	return types
}

// missesEventField reports whether the SelectClauses of d leave out a field they
// need (Bad_ArgumentsMissing). Those of an Insert and an Update need EventType and
// Time and "shall include all mandatory fields that are configured to be stored for
// the EventType" (Part 11 §6.9.4.2, §6.9.4.4), of each event. Not the EventId,
// which the server generates. SourceNode and SourceName, which §6.9.4.2 recommends,
// are needed where the provider names them ([EventHistoryFields]); a filter that
// selects them tells that they are stored, "a guideline" (§5.4.2). Those of a Replace
// need the EventId (§6.9.4.3). filter selects what is stored, nil for every field.
func (s *Server) missesEventField(h HistoryProvider, d *ua.UpdateEventDetails, types []*ua.NodeID, filter *ua.EventFilter) bool {
	has := func(path ...*ua.QualifiedName) bool {
		return slices.ContainsFunc(d.Filter.SelectClauses, func(c *ua.SimpleAttributeOperand) bool {
			return c.AttributeID == ua.AttributeIDValue && samePath(c.BrowsePath, path)
		})
	}
	if d.PerformInsertReplace == ua.PerformUpdateTypeReplace {
		return !has(&ua.QualifiedName{Name: "EventId"})
	}
	if !has(&ua.QualifiedName{Name: "EventType"}) || !has(&ua.QualifiedName{Name: "Time"}) {
		return true
	}
	for _, paths := range s.neededEventFields(h, d, types, filter) {
		for _, path := range paths {
			if !has(path...) {
				return true
			}
		}
	}
	return false
}

// neededEventFields returns the BrowsePaths of the fields that an Insert or Update of
// events of types needs (see missesEventField), by EventType, for those the server
// knows.
func (s *Server) neededEventFields(h HistoryProvider, d *ua.UpdateEventDetails, types []*ua.NodeID, filter *ua.EventFilter) map[string][][]*ua.QualifiedName {
	var configured map[string]bool
	if filter != nil {
		configured = map[string]bool{}
		for _, c := range filter.SelectClauses {
			if c != nil {
				configured[clauseKey(c)] = true
			}
		}
	}
	out := map[string][][]*ua.QualifiedName{}
	for _, typ := range types {
		if typ == nil || out[typ.String()] != nil || !s.isKnownEventType(typ) {
			continue
		}
		stored := providedFields(h, d.NodeID, typ, configured)
		declared := declaresFields(h, d.NodeID, typ)
		paths := [][]*ua.QualifiedName{}
		for _, path := range s.mandatoryEventFields(typ) {
			switch key := eventFieldPath(path); {
			case key == "EventId", stored != nil && !stored[key]:
			case !declared && (key == "SourceNode" || key == "SourceName"):
			default:
				paths = append(paths, path)
			}
		}
		out[typ.String()] = paths
	}
	return out
}

// defaultFields sets the fields of f that the values of an Insert or Update give as
// null: "A Client can instruct the Server to choose a suitable default value for a
// field by specifying a value of null" (Part 11 §6.9.4.2). It returns the clauses of
// the fields without one, Bad_InvalidArgument. The ignored fields need none, the
// EventId has its own already ("A Server shall automatically generate an EventId").
func (s *Server) defaultFields(f map[string]*ua.Variant, notifier, typ *ua.NodeID, clauses []*ua.SimpleAttributeOperand, keys []string, ignored []int) (invalid []int) {
	for i, key := range keys {
		if slices.Contains(ignored, i) || !isNullField(f[key]) && (key != "Message" || !emptyText(f[key])) {
			continue
		}
		delete(f, key)
		v, ok := s.defaultField(f, notifier, typ, clauses[i].BrowsePath)
		if v != nil {
			f[key] = v
		}
		if !ok {
			invalid = append(invalid, i)
		}
	}
	return invalid
}

// defaultField returns the suitable default of the field path, nil for NULL; false
// for none. Only what a clause gives is a default: a Time, Severity or EventType of
// the server's own would mislead about an archived event.
func (s *Server) defaultField(f map[string]*ua.Variant, notifier, typ *ua.NodeID, path []*ua.QualifiedName) (v *ua.Variant, ok bool) {
	for _, q := range path {
		if q.NamespaceIndex != 0 {
			return nil, false
		}
	}
	name := func(nodes ...*ua.NodeID) string {
		for _, nid := range nodes {
			if n := s.Node(nid); n != nil && n.BrowseName() != nil && n.BrowseName().Name != "" {
				return n.BrowseName().Name
			}
		}
		return ""
	}
	switch eventFieldPath(path) {
	case "SourceNode":
		// "If the Event is not specific to a Node the NodeId is set to null" (Part
		// 5 §6.4.2).
		return nil, true
	case "SourceName":
		// "This could be the string-part of the DisplayName of the Event source
		// using the default locale of the server, if the Event is specific to a
		// Node" (Part 5 §6.4.2).
		if n := s.Node(nodeIDOperand(f["SourceNode"])); n != nil && n.DisplayName() != nil && n.DisplayName().Text != "" {
			return ua.MustVariant(n.DisplayName().Text), true
		}
	case "Message":
		// "if the Server does not have a description, it shall return the string
		// part of the BrowseName of the Node associated with the Event" (Part 5
		// §6.4.2).
		if t := name(nodeIDOperand(f["SourceNode"]), notifier); t != "" {
			return ua.MustVariant(ua.NewLocalizedText(t)), true
		}
	case "ConditionName":
		// "the Server shall supply the name element of the BrowseName of the
		// ConditionType" (Part 9 §5.5.2).
		if t := name(typ); t != "" {
			return ua.MustVariant(t), true
		}
	case "BranchId", "InputNode":
		// "BranchId is NULL for all Event Notifications that relate to the current
		// state" (Part 9 §5.5.2); "If this Variable is not in the AddressSpace, a
		// NULL NodeId shall be provided" (Part 9 §5.8.2).
		return ua.MustVariant(ua.NewTwoByteNodeID(0)), true
	}
	return nil, false
}

// isEventSource reports whether an event of type typ can have the SourceNode nid, a
// node of the AddressSpace: an Object, View, Variable or Method. The References to
// event sources "are not required to be present for a Server to generate an Event
// from its source" (Part 3 §7.17) and do not tell. A type is no event source (§7.15:
// "instances of ObjectTypes or VariableTypes may generate and Methods"), unless
// HasEventSource leads to it ("a Node of any NodeClass", §7.17) or the event is an
// audit event, whose SourceNode is the Node that was changed (Part 5 §6.4.3 ff.).
func (s *Server) isEventSource(nid, typ *ua.NodeID) bool {
	n := s.Node(nid)
	if n == nil {
		return false
	}
	switch n.NodeClass() {
	case ua.NodeClassObject, ua.NodeClassView, ua.NodeClassVariable, ua.NodeClassMethod:
		return true
	default:
		return typ == nil || s.isSubtypeOf(typ, ua.NewNumericNodeID(0, id.AuditEventType)) || len(s.notifiersOf(n)) > 0
	}
}

// emptyText reports whether v is a LocalizedText without text; "A null string is not
// a valid value" of a Message (Part 5 §6.4.2).
func emptyText(v *ua.Variant) bool {
	lt, ok := v.Value().(*ua.LocalizedText)
	return ok && (lt == nil || lt.Text == "")
}

// samePath reports whether the BrowsePaths a and b are the same.
func samePath(a, b []*ua.QualifiedName) bool {
	return slices.EqualFunc(a, b, func(a, b *ua.QualifiedName) bool { return a != nil && b != nil && *a == *b })
}

// declaresFields reports whether the provider h names the fields that it stores of
// the events of type typ.
func declaresFields(h HistoryProvider, notifier, typ *ua.NodeID) bool {
	p, ok := h.(EventHistoryFields)
	if !ok {
		return false
	}
	_, ok = p.EventHistoryFields(notifier, typ)
	return ok
}

// providedFields returns the fields of stored, nil for every field, that the
// provider h stores of the events of type typ.
func providedFields(h HistoryProvider, notifier, typ *ua.NodeID, stored map[string]bool) map[string]bool {
	p, ok := h.(EventHistoryFields)
	if !ok || typ == nil {
		return stored
	}
	fields, ok := p.EventHistoryFields(notifier, typ)
	if !ok {
		return stored
	}
	out := make(map[string]bool, len(fields))
	for _, f := range fields {
		out[f] = stored == nil || stored[f]
	}
	return out
}

// ignoredFields returns the SelectClauses of UpdateEventDetails whose values
// are ignored for an event of type typ (nil: not known): those that "specifies
// fields which are not valid for the EventType or cannot be saved" (Part 11
// §6.9.4.2), a field the type does not declare, one the HistoricalEventFilter
// does not store, and an Attribute the history does not keep.
func (s *Server) ignoredFields(clauses []*ua.SimpleAttributeOperand, keys []string, typ *ua.NodeID, stored map[string]bool) []int {
	var ignored []int
	for i, c := range clauses {
		if slices.Contains(keptEventFields, keys[i]) {
			continue
		}
		if stored != nil && !stored[keys[i]] || s.eventOperandStatus(c) != ua.StatusOK || !s.declaresField(typ, keys[i], c.BrowsePath) {
			ignored = append(ignored, i)
		}
	}
	return ignored
}

// declaresField reports whether the EventType typ has the field; true where
// typ is not known. The ConditionId is a field of the ConditionType.
func (s *Server) declaresField(typ *ua.NodeID, key string, path []*ua.QualifiedName) bool {
	if typ == nil || !s.isKnownEventType(typ) {
		return true
	}
	if key == historicalConditionIDKey {
		return s.isSubtypeOf(typ, ua.NewNumericNodeID(0, id.ConditionType))
	}
	return s.eventDeclaration(typ, path) != nil || s.eventDeclaration(ua.NewNumericNodeID(0, id.BaseEventType), path) != nil
}

// historicalEventOf builds the event of one HistoryEventFieldList of
// UpdateEventDetails (see updateEventHistory), without the ignored fields.
// invalid are the fields of the wrong type of Bad_InvalidArgument.
func (s *Server) historicalEventOf(clauses []*ua.SimpleAttributeOperand, keys []string, typ *ua.NodeID, values []*ua.Variant, perform ua.PerformUpdateType, ignored []int) (ev *HistoricalEvent, invalid []int, st ua.StatusCode) {
	f := make(map[string]*ua.Variant, len(keys)+3)
	st = ua.StatusOK
	for i, k := range keys {
		v := values[i]
		if v == nil || v.Value() == nil || slices.Contains(ignored, i) {
			// A null field has its default (§6.9.4.2), see defaultFields.
			continue
		}
		var valid bool
		switch k {
		case "EventId":
			b, ok := v.Value().([]byte)
			valid = ok && len(b) > 0
		case "EventType":
			t, ok := v.Value().(*ua.NodeID)
			if valid = ok; ok && !s.isKnownEventType(t) {
				st = ua.StatusBadTypeDefinitionInvalid
			}
		case "SourceNode":
			n, ok := v.Value().(*ua.NodeID)
			if valid = ok; ok && isNullNodeID(n) {
				continue // "not specific to a Node" (Part 5 §6.4.2)
			}
			if ok && !s.isEventSource(n, typ) && st == ua.StatusOK {
				st = ua.StatusBadSourceNodeIDInvalid
			}
		case "Time", "ReceiveTime":
			_, valid = v.Value().(time.Time)
		case "Severity":
			_, valid = v.Value().(uint16)
		default:
			valid = s.fieldTakes(typ, clauses[i].BrowsePath, v)
		}
		if !valid {
			invalid = append(invalid, i)
		}
		f[k] = v
	}
	if len(invalid) > 0 {
		return nil, invalid, ua.StatusBadInvalidArgument
	}
	if st != ua.StatusOK {
		return nil, nil, st
	}
	ev = &HistoricalEvent{Fields: f}
	if perform == ua.PerformUpdateTypeReplace {
		if len(ev.EventID()) == 0 {
			// Nothing to replace without an EventId.
			return nil, nil, ua.StatusBadNoEntryExists
		}
		return ev, nil, ua.StatusOK
	}
	if f["EventId"] == nil {
		f["EventId"] = ua.MustVariant(newEventID())
	}
	return ev, nil, ua.StatusOK
}

// fieldTakes reports whether v has the DataType and the ValueRank that typ declares
// for the field; true where the address space does not tell.
func (s *Server) fieldTakes(typ *ua.NodeID, path []*ua.QualifiedName, v *ua.Variant) bool {
	n := s.eventDeclaration(typ, path)
	if n == nil || n.NodeClass() != ua.NodeClassVariable {
		return true
	}
	takes, known := s.takesType(n.ownDataType(), v)
	return !known || takes && n.takesRank(dimensionsOf(v))
}

// deleteEventHistory serves DeleteEventDetails (Part 11 §6.9.7).
func (s *AttributeService) deleteEventHistory(ctx context.Context, sc *uasc.SecureChannel, sess *session, h HistoryProvider, d *ua.DeleteEventDetails, over *operationsOver) *ua.HistoryUpdateResult {
	del, ok := h.(EventHistoryDeleter)
	if !ok {
		return &ua.HistoryUpdateResult{StatusCode: ua.StatusBadHistoryOperationUnsupported}
	}
	if _, st := s.srv.eventHistoryNode(ctx, sc, sess, d.NodeID, ua.PermissionTypeDeleteHistory, over); st != ua.StatusOK {
		return &ua.HistoryUpdateResult{StatusCode: st}
	}
	res := del.DeleteEvents(d.NodeID, d.EventIDs)
	if res == nil {
		return &ua.HistoryUpdateResult{StatusCode: ua.StatusBadInternalError}
	}
	return res
}

// historyCapabilities are the HistoryServerCapabilities (Part 11 §5.7.2)
// that depend on the history provider of the server.
var historyCapabilities = []struct {
	nodeID    uint32
	supported func(HistoryProvider) bool
}{
	{id.HistoryServerCapabilitiesAccessHistoryDataCapability, func(h HistoryProvider) bool { return h != nil }},
	{id.HistoryServerCapabilitiesInsertDataCapability, isA[HistoryDataUpdater]},
	{id.HistoryServerCapabilitiesReplaceDataCapability, isA[HistoryDataUpdater]},
	{id.HistoryServerCapabilitiesUpdateDataCapability, isA[HistoryDataUpdater]},
	{id.HistoryServerCapabilitiesDeleteRawCapability, isA[RawHistoryDeleter]},
	{id.HistoryServerCapabilitiesDeleteAtTimeCapability, isA[AtTimeHistoryDeleter]},
	{id.HistoryServerCapabilitiesAccessHistoryEventsCapability, isA[EventHistoryProvider]},
	{id.HistoryServerCapabilitiesInsertEventCapability, isA[EventHistoryUpdater]},
	{id.HistoryServerCapabilitiesReplaceEventCapability, isA[EventHistoryUpdater]},
	{id.HistoryServerCapabilitiesUpdateEventCapability, isA[EventHistoryUpdater]},
	{id.HistoryServerCapabilitiesDeleteEventCapability, isA[EventHistoryDeleter]},
	{id.HistoryServerCapabilitiesInsertAnnotationCapability, isA[AnnotationHistoryProvider]},
}

func isA[T any](h HistoryProvider) bool {
	_, ok := h.(T)
	return ok
}

// bindHistoryCapabilities makes the HistoryServerCapabilities report what
// the history provider of the server supports.
func (s *Server) bindHistoryCapabilities() {
	for _, c := range historyCapabilities {
		n := s.ownNode(c.nodeID)
		if n == nil {
			continue
		}
		supported := c.supported
		n.mu.Lock()
		n.setValueFuncLocked(func() *ua.DataValue {
			h, _ := s.history()
			return DataValueFromValue(supported(h))
		}, n.appVal)
		n.mu.Unlock()
	}
}

// notifyHistoryCapabilities reports the HistoryServerCapabilities to data
// change monitored items after the history provider changed.
func (s *Server) notifyHistoryCapabilities() {
	for _, c := range historyCapabilities {
		s.notifyLater(ua.NewNumericNodeID(0, c.nodeID))
	}
}
