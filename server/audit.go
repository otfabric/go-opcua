// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"strings"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/channelsec"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uamethod"
)

// Audit events (Part 5 §6.4.3, Part 9 §5.10).
//
// With auditing on ([WithAuditing], [Server.SetAuditing]) every call of a
// condition method reports an audit event of the AuditConditionEventType
// subtype of the method (AuditConditionEnableEventType,
// AuditConditionCommentEventType, AuditConditionAcknowledgeEventType,
// AuditConditionConfirmEventType, AuditConditionShelvingEventType,
// AuditConditionSuppressionEventType, AuditConditionOutOfServiceEventType,
// AuditConditionSilenceEventType, AuditConditionResetEventType,
// AuditConditionRespondEventType), refused calls too (Status false). The
// SourceNode of the event is the ConditionId; it is reported to the
// notifiers of the condition, as its events are. A change that the server or
// the application makes without a call reports the event of the method of the
// same function (Part 9 §5.10.1). The Server object's Auditing Property tells
// whether auditing is on.
//
// Audit events carry the user and the arguments of the call: a session
// receives those whose event type gives it the ReceiveEvents permission, which
// namespace 0 grants to SecurityAdmin only (Part 3 §8.55). An AccessController
// that implements [EventAccessController] may withhold more.

// WithAuditing turns the audit events on or off (default off).
func WithAuditing(enabled bool) Option {
	return func(c *serverConfig) error {
		c.auditing = enabled
		return nil
	}
}

// SetAuditing turns the audit events on or off.
func (s *Server) SetAuditing(enabled bool) {
	s.auditing.Store(enabled)
	s.ChangeNotification(ua.NewNumericNodeID(0, id.ServerAuditing))
}

// Auditing reports whether the server reports audit events.
func (s *Server) Auditing() bool { return s.auditing.Load() }

// bindAuditing makes the Server object's Auditing Property report the
// auditing setting.
func (s *Server) bindAuditing() {
	s.auditing.Store(s.cfg.auditing)
	if n := s.ownNode(id.ServerAuditing); n != nil {
		n.mu.Lock()
		n.val = func() *ua.DataValue { return DataValueFromValue(s.auditing.Load()) }
		n.mu.Unlock()
	}
}

// EventAccessController is an [AccessController] that also decides which
// sessions receive the events of a type. The server asks it for the audit
// events that the RolePermissions give the session. An [EventSourceAccessController] decides about every event.
type EventAccessController interface {
	CheckReceiveEvents(ctx context.Context, session *Session, eventType *ua.NodeID) ua.StatusCode
}

// EventSourceAccessController is an [AccessController] that decides which
// sessions receive an event by its EventType and its SourceNode, as the
// ReceiveEvents permission does (Part 3 §8.55). The server asks it for every
// event of a Subscription, audit events included: when the event occurs, when
// it is put into a Publish response and when that is sent again. It is
// called outside of a request and concurrently; sourceNode is nil for an
// event that is not specific to a Node (Part 5 §6.4.2). An audit event needs
// what an [EventAccessController] tells, too.
type EventSourceAccessController interface {
	CheckReceiveEventsFrom(ctx context.Context, session *Session, eventType, sourceNode *ua.NodeID) ua.StatusCode
}

// CheckReceiveEvents grants the audit events of eventType to the sessions with the
// ReceiveEvents permission of the event type node, and of the nearest supertype
// with RolePermissions of its own if it has none: "the ability to subscribe for
// Audit Events is restricted to appropriate users and/or applications" (Part 2
// §4.14.1).
func (ac *RBACAccessController) CheckReceiveEvents(_ context.Context, sess *Session, eventType *ua.NodeID) ua.StatusCode {
	return ac.srv.checkReceiveAudit(sess.internal(), eventType)
}

// checkReceiveAudit checks the RolePermissions for an audit event of eventType.
func (s *Server) checkReceiveAudit(sess *session, eventType *ua.NodeID) ua.StatusCode {
	if st := s.checkRolePermission(sess, eventType, ua.PermissionTypeReceiveEvents); st != ua.StatusOK {
		return st
	}
	t := eventType
	for range maxTypeDepth {
		n := s.Node(t)
		if n == nil {
			break
		}
		n.mu.RLock()
		own := len(n.rolePermissions) > 0 || len(n.minPermissions) > 0
		n.mu.RUnlock()
		if own {
			return s.checkRolePermission(sess, t, ua.PermissionTypeReceiveEvents)
		}
		t = supertypeOf(n)
	}
	return s.checkRolePermission(sess, ua.NewNumericNodeID(0, id.AuditEventType), ua.PermissionTypeReceiveEvents)
}

// CheckReceiveEventsFrom grants an event to the sessions with the
// ReceiveEvents permission of both its EventType and its SourceNode: "A Client
// only receives an Event if this bit is set on the Node identified by the
// EventTypeId field and on the Node identified by the SourceNode field" (Part
// 3 §8.55). A node without RolePermissions, also by the defaults of its
// namespace, grants it, as does one that is not in the address space.
func (ac *RBACAccessController) CheckReceiveEventsFrom(_ context.Context, sess *Session, eventType, sourceNode *ua.NodeID) ua.StatusCode {
	if st := ac.checkPermission(sess, eventType, ua.PermissionTypeReceiveEvents); st != ua.StatusOK {
		return st
	}
	return ac.checkPermission(sess, sourceNode, ua.PermissionTypeReceiveEvents)
}

// mayReceive reports whether the session of an event item may receive an
// event: by the AccessController and, for the channel it uses, by the
// AccessRestrictions of the notifier, the EventType and the SourceNode.
func (s *Server) mayReceive(item *MonitoredItem, event *BaseEvent) bool {
	return s.mayReceiveCtx(context.Background(), item, event)
}

// mayReceiveCtx is mayReceive with the AccessController asked under ctx.
func (s *Server) mayReceiveCtx(ctx context.Context, item *MonitoredItem, event *BaseEvent) bool {
	sess, sc := item.Sub.access()
	ch := s.requestSecurity(sess, sc)
	if item.Req != nil && item.Req.ItemToMonitor != nil && s.restrictionsOf(ch, item.Req.ItemToMonitor.NodeID) != ua.StatusOK {
		return false
	}
	return s.mayReceiveEvent(ctx, sess, ch, event.EventType, event.SourceNode, event.audit)
}

// mayReceiveEvent asks the AccessController whether sess may receive an event
// of eventType and sourceNode; audit tells that it is an audit event, whatever
// its type. The AccessRestrictions of both nodes apply to the channel of sess,
// which has the security ch. This is a deliberate interpretation: the
// permission ReceiveEvents is one of the nodes that the EventType and SourceNode
// fields identify (Part 3 §8.55), the restrictions of a node apply to all its
// permissions but Browse (§8.56), and "Operations can only be performed on a Node
// if the Client has the necessary Permissions and has satisfied all of the
// AccessRestrictions" (Part 2 §3.1.1). A null SourceNode restricts nothing.
//
// The decision is bound to the session, its Roles, the permissions and the
// Nodes of eventType and sourceNode (decisionBinding): one that a change of
// them overtook is made again, with what holds then.
func (s *Server) mayReceiveEvent(ctx context.Context, sess *session, ch channelsec.Security, eventType, sourceNode *ua.NodeID, audit bool) bool {
	for range maxRedecisions {
		b := s.bindDecision(s.liveSession(sess), ua.PermissionTypeReceiveEvents, eventType, sourceNode)
		if !s.decideReceiveEvent(ctx, sess, ch, eventType, sourceNode, audit) {
			return false
		}
		switch s.holds(&b, ua.PermissionTypeReceiveEvents) {
		case ua.StatusOK:
			return true
		case ua.StatusBadSessionClosed:
			return false
		default: // overtaken: decided again
		}
	}
	return false
}

// decideReceiveEvent is the decision of mayReceiveEvent.
func (s *Server) decideReceiveEvent(ctx context.Context, sess *session, ch channelsec.Security, eventType, sourceNode *ua.NodeID, audit bool) bool {
	for _, nid := range []*ua.NodeID{eventType, sourceNode} {
		if n := s.Node(nid); n != nil && accessRestrictionsFor(ch, n) != ua.StatusOK {
			return false
		}
	}
	for _, nid := range []*ua.NodeID{eventType, sourceNode} {
		if s.checkRolePermission(sess, nid, ua.PermissionTypeReceiveEvents) != ua.StatusOK {
			return false
		}
	}
	if audit || s.isAuditEventType(eventType) {
		if s.checkReceiveAudit(sess, eventType) != ua.StatusOK {
			return false
		}
		if eac, ok := s.cfg.accessController.(EventAccessController); ok {
			if sess == nil || eac.CheckReceiveEvents(ctx, sess.handle(), eventType) != ua.StatusOK {
				return false
			}
		}
	}
	if esac, ok := s.cfg.accessController.(EventSourceAccessController); ok {
		return sess != nil && esac.CheckReceiveEventsFrom(ctx, sess.handle(), eventType, sourceNode) == ua.StatusOK
	}
	return true
}

// isAuditEventType reports whether t is the AuditEventType or a subtype.
func (s *Server) isAuditEventType(t *ua.NodeID) bool {
	audit, base := ua.NewNumericNodeID(0, id.AuditEventType), ua.NewNumericNodeID(0, id.BaseEventType)
	nid := t
	for range maxTypeDepth {
		switch {
		case nid.Equal(audit):
			return true
		case nid.Equal(base):
			return false
		}
		n := s.Node(nid)
		if n == nil {
			break
		}
		nid = supertypeOf(n)
	}
	// A type that does not have the inverse References.
	return s.isSubtypeOf(t, audit)
}

// accessFields returns what mayReceive and mayStillSee read of event, which the
// application may use again, with the values and the Changes that the session was
// shown.
func (event *BaseEvent) accessFields(values *auditValues, changes []*ua.ExtensionObject) *BaseEvent {
	e := &BaseEvent{EventType: event.EventType, SourceNode: event.SourceNode, audit: event.audit, values: values, class: event.class}
	if len(changes) > 0 {
		e.Fields, e.gone = map[string]*ua.Variant{changesField: ua.MustVariant(changes)}, event.gone
	}
	return e
}

// audited wraps the handler of a condition method with the contract m so
// that the call reports the events the Method always generates
// (uamethod.Method.Events), its audit event.
func (c *Condition) audited(m *uamethod.Method, h MethodHandler) MethodHandler {
	if len(m.Events) == 0 {
		return h
	}
	return func(ctx context.Context, objectID, methodID *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		out, sc := h(ctx, objectID, methodID, args)
		if c.srv.auditing.Load() {
			c.auditCall(ctx, m, methodID, args, out, sc)
		}
		return out, sc
	}
}

// auditCall reports the audit events of a call of the method methodID with
// the contract m.
func (c *Condition) auditCall(ctx context.Context, m *uamethod.Method, methodID *ua.NodeID, args, out []*ua.Variant, sc ua.StatusCode) {
	for _, e := range m.Events {
		c.deliverAudit(c.auditEvent(ctx, m, e.ID, methodID, args, out, sc))
	}
}

// conditionAudit is an action on a condition that no client requested: the
// functionality of the method m, with the arguments of the audit event.
type conditionAudit struct {
	m    *uamethod.Method
	args []*ua.Variant
}

// actedLocked records an action of the server or of the application, to be
// audited after the change. mu must be held.
func (c *Condition) actedLocked(m *uamethod.Method, args ...*ua.Variant) {
	c.actions = append(c.actions, conditionAudit{m, args})
}

// reportActions reports the audit events of the actions: they "shall also be
// notified if the functionality of such a Method is performed by some other
// Server-specific means. In this case, the SourceName Property shall contain a
// proper description of this internal means" (Part 9 §5.10.1), as
// "Internal/Enable" (§5.10.3).
func (c *Condition) reportActions(actions []conditionAudit) {
	if !c.srv.auditing.Load() {
		return
	}
	for _, a := range actions {
		for _, e := range a.m.Events {
			ev := c.auditEvent(context.Background(), a.m, e.ID, a.m.NodeID(0), a.args, nil, ua.StatusOK)
			ev.SourceName = "Internal/" + calledMethodName(a.m.NodeID(0))
			c.deliverAudit(ev)
		}
	}
}

// acted reports an action of the application.
func (c *Condition) acted(m *uamethod.Method) { c.reportActions([]conditionAudit{{m: m}}) }

// methodOf returns yes or, for a state that is off, no.
func methodOf(on bool, yes, no *uamethod.Method) *uamethod.Method {
	if on {
		return yes
	}
	return no
}

// eventArgs are the arguments of an Acknowledge or Confirm of the last event
// of st without a Comment.
func (st *conditionState) eventArgs() []*ua.Variant {
	return []*ua.Variant{ua.MustVariant(st.eventID), ua.MustVariant(&ua.LocalizedText{})}
}

// deliverAudit reports an audit event to the notifiers of the condition.
func (c *Condition) deliverAudit(ev *BaseEvent) {
	ev = c.srv.completeEvent(c.id, boundedAudit(ev))
	c.srv.emitAt(c.targets(), ev)
}

// auditEvent builds the audit event of type auditType of a call of the
// condition method methodID, which has the contract m.
func (c *Condition) auditEvent(ctx context.Context, m *uamethod.Method, auditType uint32, methodID *ua.NodeID, args, out []*ua.Variant, sc ua.StatusCode) *BaseEvent {
	ev := c.srv.methodAuditEvent(ctx, auditType, methodID, c.id, c.cfg.Name, args, out, sc)
	// "Method/" and the name of the Service (Part 9 §5.10.2).
	ev.SourceName = "Method/" + calledMethodName(methodID)
	f := ev.Fields
	arg := func(i int) *ua.Variant {
		if i < len(args) && args[i] != nil {
			return args[i]
		}
		return ua.MustVariant(nil)
	}
	if isBad(sc) {
		args = boundedArguments(args)
	}
	// The fields of the subtypes (Part 9 §5.10).
	switch auditType {
	case id.AuditConditionCommentEventType, id.AuditConditionAcknowledgeEventType, id.AuditConditionConfirmEventType:
		f["ConditionEventId"] = arg(0)
		f["Comment"] = arg(1)
	case id.AuditConditionRespondEventType:
		f["SelectedResponse"] = selectedResponse(arg(0))
	case id.AuditConditionShelvingEventType:
		if m == uamethod.ShelvedStateMachineTypeTimedShelve || m == uamethod.ShelvedStateMachineTypeTimedShelve2 {
			f["ShelvingTime"] = arg(0)
		}
	}
	return ev
}

// selectedResponse returns the SelectedResponse of an
// AuditConditionRespondEventType, a UInt32 (Part 9 §5.10.5, Table 125), for
// that of Respond, an Int32 (§5.6.3). A negative one, which no dialog has, is
// null; the InputArguments have it.
func selectedResponse(v *ua.Variant) *ua.Variant {
	if x, ok := v.Value().(int32); ok && x >= 0 {
		return ua.MustVariant(uint32(x))
	}
	return ua.MustVariant(nil)
}

// sourceCall is the SourceName of AuditUpdateMethodEventType events (Part 5
// §6.4.27) and of their subtypes that define no other.
const sourceCall = "Attribute/Call"

// calledMethodName returns the BrowseName of a method of namespace 0: the
// generated names carry the type ("AcknowledgeableConditionType_Acknowledge").
func calledMethodName(methodID *ua.NodeID) string {
	name := id.MethodName(methodID.IntID())
	if i := strings.LastIndexByte(name, '_'); i >= 0 {
		name = name[i+1:]
	}
	return name
}

// methodAuditEvent builds the AuditUpdateMethodEventType event (Part 5
// §6.4.27) of type auditType for a call of methodID on object, which is
// named subject in the Message.
func (s *Server) methodAuditEvent(ctx context.Context, auditType uint32, methodID, object *ua.NodeID, subject string, args, out []*ua.Variant, sc ua.StatusCode) *BaseEvent {
	now := s.now()
	name := calledMethodName(methodID)
	auditEntry := ""
	if caller, ok := callerOf(ctx); ok && caller != nil {
		auditEntry = caller.AuditEntryID
	}
	if args == nil {
		args = []*ua.Variant{}
	}
	if out == nil {
		out = []*ua.Variant{}
	}
	ok := sc.Uint32()&0xC0000000 == 0
	msg := name + " of " + subject
	if !ok {
		msg += ": " + sc.Error()
	}
	return &BaseEvent{
		EventID:    newEventID(),
		EventType:  ua.NewNumericNodeID(0, auditType),
		SourceNode: object,
		SourceName: sourceCall,
		Time:       now,
		Message:    ua.NewLocalizedTextWithLocale(msg, "en"),
		Severity:   100,
		Fields: map[string]*ua.Variant{
			// AuditEventType (Part 5 §6.4.3)
			"ActionTimeStamp":    ua.MustVariant(now),
			"Status":             ua.MustVariant(ok),
			"ServerId":           ua.MustVariant(s.cfg.applicationURI),
			"ClientAuditEntryId": ua.MustVariant(auditEntry),
			"ClientUserId":       ua.MustVariant(clientUserID(ctx)),
			// AuditUpdateMethodEventType (Part 5 §6.4.27)
			"MethodId":        ua.MustVariant(methodID),
			"StatusCodeId":    ua.MustVariant(sc),
			"InputArguments":  ua.MustVariant(args),
			"OutputArguments": ua.MustVariant(out),
		},
		audit:  true,
		native: true,
	}
}
