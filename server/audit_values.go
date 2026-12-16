// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"slices"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// The values in the audit events of Write and HistoryUpdate: "the Server shall
// set the event field to Bad_UserAccessDenied if the value is not accessible to
// the user associated with the Session", and "shall use a null value if any error
// occurs when a whereClause is evaluated" (Part 4 §7.22.3); "the fields with
// sensitive or private information can instead contain an error code indicating
// access denied for users that do not have appropriate rights" (Part 2 §4.14.1).
// The rights are those to read the Attribute that was written, or the history.

// auditValues are the values that an audit event has of a node.
type auditValues struct {
	// fields are the fields that have them.
	fields []string
	node   *ua.NodeID
	// history tells that they are of its history, else of one of attrs.
	history bool
	attrs   []ua.AttributeID
	// shown are the indices of the fields in the EventFieldList that has them.
	shown []int
}

// auditValuesOf returns the values that event has, nil for one without.
func (s *Server) auditValuesOf(event eventView) *auditValues {
	field := func(name string) any {
		v := event.eventField(&ua.SimpleAttributeOperand{BrowsePath: []*ua.QualifiedName{{Name: name}}, AttributeID: ua.AttributeIDValue})
		if v == nil {
			return nil
		}
		return v.Value()
	}
	for _, x := range []auditValues{
		{fields: []string{"OldValue", "NewValue"}},
		{fields: []string{"OldValues", "NewValues"}, history: true},
	} {
		typ := ua.NewNumericNodeID(0, id.AuditWriteUpdateEventType)
		if x.history {
			typ = ua.NewNumericNodeID(0, id.AuditHistoryUpdateEventType)
		}
		if field(x.fields[0]) == nil && field(x.fields[1]) == nil {
			continue
		}
		if t := event.eventTypeID(); t != nil && !s.eventTypeMatches(t, typ) {
			continue
		}
		x.node, _ = field("SourceNode").(*ua.NodeID)
		if attr, ok := field("AttributeId").(uint32); ok {
			x.attrs = []ua.AttributeID{attributeOrValue(ua.AttributeID(attr))}
		} else {
			// One whose history does not have it: whichever it was.
			x.attrs = []ua.AttributeID{ua.AttributeIDValue, ua.AttributeIDRolePermissions, ua.AttributeIDDisplayName}
		}
		return &x
	}
	return nil
}

// maySee reports whether sess may see the values x of an event. An
// AccessController that panics denies. So does a node of an address space
// that holds its nodes (a NodeNameSpace) when it holds no such node, deleted
// since or never there: its rights cannot be checked. A node of another
// namespace, which may serve nodes it holds no Node for, is decided by the
// AccessController as a Read of it is.
func (s *Server) maySee(ctx context.Context, sess *session, x *auditValues) (ok bool) {
	if x == nil {
		return true
	}
	defer func() {
		if r := recover(); r != nil {
			logPanic(s.cfg.logger, "checking the access to the values of an audit event", r)
			ok = false
		}
	}()
	if isNullNodeID(x.node) {
		return false
	}
	// Not the AccessLevel: what nobody reads is no matter of the user's rights.
	n := s.Node(x.node)
	if x.history {
		return s.mayReadHistory(ctx, sess, x.node) == ua.StatusOK && !s.historyOfDeleted(x.node) &&
			(n == nil || historyAccessStatus(n, false) != ua.StatusBadUserAccessDenied)
	}
	if n == nil && s.holdsNodes(x.node) {
		return false
	}
	for _, attr := range x.attrs {
		if s.checkReadAttribute(ctx, sess, x.node, attr) != ua.StatusOK {
			return false
		}
		if n != nil && attr == ua.AttributeIDValue && n.AccessStatus(ua.AccessLevelTypeCurrentRead) == ua.StatusBadUserAccessDenied {
			return false
		}
	}
	return true
}

// holdsNodes reports whether the namespace of nid holds its nodes as Nodes, so
// that one it does not have is not there: a NodeNameSpace, or a namespace the
// server does not have.
func (s *Server) holdsNodes(nid *ua.NodeID) bool {
	v := s.nsView.Load()
	if v == nil || int(nid.Namespace()) >= len(*v) {
		return true
	}
	_, ok := (*v)[nid.Namespace()].(*NodeNameSpace)
	return ok
}

// redactedEvent is an event with Bad_UserAccessDenied for its fields.
type redactedEvent struct {
	eventView
	fields []string
}

// hides reports whether op selects a field that the event does not show.
func (e *redactedEvent) hides(op *ua.SimpleAttributeOperand) bool {
	return slices.Contains(e.fields, eventFieldPath(op.BrowsePath))
}

// seenBy returns event as sess may see it.
func (s *Server) seenBy(ctx context.Context, sess *session, event eventView, x *auditValues) eventView {
	if s.maySee(ctx, sess, x) {
		return event
	}
	return x.redact(event)
}

// redact returns event without the values x.
func (x *auditValues) redact(event eventView) eventView {
	if x == nil {
		return event
	}
	return &redactedEvent{eventView: event, fields: x.fields}
}

// shownFields returns x with the indices of the clauses that select its fields,
// nil if there are none: if event is redacted, they have not been shown.
func (x *auditValues) shownFields(event eventView, clauses []*ua.SimpleAttributeOperand) *auditValues {
	if _, redacted := event.(*redactedEvent); x == nil || redacted {
		return nil
	}
	cp := *x
	for i, c := range clauses {
		if c != nil && slices.Contains(x.fields, eventFieldPath(c.BrowsePath)) {
			cp.shown = append(cp.shown, i)
		}
	}
	if len(cp.shown) == 0 {
		return nil
	}
	return &cp
}

// maySeeNow reports whether the session of item may still see the values that
// the queued or sent event has.
func (s *Server) maySeeNow(ctx context.Context, item *MonitoredItem, event *BaseEvent) bool {
	sess, _ := item.Sub.access()
	return s.maySee(ctx, sess, event.values)
}

// withoutValues returns the queued event without the values that it has.
func (e queuedEvent) withoutValues() queuedEvent {
	ef := *e.ef
	ef.EventFields = slices.Clone(ef.EventFields)
	for _, i := range e.event.values.shown {
		ef.EventFields[i] = ua.MustVariant(ua.StatusBadUserAccessDenied)
	}
	event := *e.event
	event.values = nil
	e.ef, e.event = &ef, &event
	return e
}
