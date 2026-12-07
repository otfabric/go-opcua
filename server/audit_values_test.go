// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// auditValueClauses select the fields of an audit event that the tests look at.
func auditValueClauses(names ...string) []*ua.SimpleAttributeOperand {
	var out []*ua.SimpleAttributeOperand
	for _, name := range names {
		out = append(out, &ua.SimpleAttributeOperand{
			TypeDefinitionID: ua.NewNumericNodeID(0, id.BaseEventType), AttributeID: ua.AttributeIDValue,
			BrowsePath: []*ua.QualifiedName{{Name: name}},
		})
	}
	return append(out, nil)
}

// auditorRoles are those that receive audit events, and Operator.
func auditorRoles() []*ua.NodeID {
	return []*ua.NodeID{ua.RoleSecurityAdmin.NodeID(), ua.RoleOperator.NodeID()}
}

// fieldValues returns the values of fields.
func fieldValues(fields []*ua.Variant) []any {
	out := make([]any, len(fields))
	for i, f := range fields {
		if f != nil {
			out[i] = f.Value()
		}
	}
	return out
}

// auditWriteEvent is the event of a Write of the Attribute attr of node.
func auditWriteEvent(node *ua.NodeID, attr ua.AttributeID) *BaseEvent {
	return &BaseEvent{
		EventType: ua.NewNumericNodeID(0, id.AuditWriteUpdateEventType), SourceNode: node, audit: true,
		Fields: map[string]*ua.Variant{
			"AttributeId": ua.MustVariant(uint32(attr)), "OldValue": ua.MustVariant(int32(1)), "NewValue": ua.MustVariant(int32(2)),
		},
	}
}

// "the Server shall set the event field to Bad_UserAccessDenied if the value is
// not accessible to the user associated with the Session" (Part 4 §7.22.3): the
// values of an audit event of a Write, for who may not read what was written.
func TestAuditValues_Write(t *testing.T) {
	denied := ua.StatusBadUserAccessDenied
	f, ac, item := eventAccessFixture(t)
	f.sub.Session.setRoles(auditorRoles())
	node := f.node("rw_int32")
	n := f.srv.Node(node)
	emi := &EventMonitoredItem{SelectClauses: auditValueClauses("AttributeId", "OldValue", "NewValue")}
	f.srv.eventItems.register(item.ID, emi)
	queue := func(e *BaseEvent) { f.srv.emitEvent(ua.NewNumericNodeID(0, id.Server), e, false) }
	take := func() []any {
		t.Helper()
		evs, sent, _ := f.sub.takeAll()
		require.Len(t, evs, 1)
		require.Len(t, sent, 1)
		return fieldValues(evs[0].EventFields)
	}
	got := func(e *BaseEvent) []any {
		t.Helper()
		queue(e)
		return take()
	}
	value := uint32(ua.AttributeIDValue)
	require.Equal(t, []any{value, int32(1), int32(2), nil}, got(auditWriteEvent(node, ua.AttributeIDValue)))
	require.Equal(t, []any{uint32(0), int32(1), int32(2), nil}, got(auditWriteEvent(node, 0)), "a Value of SetAttribute")

	ac.set(denied)
	require.Equal(t, []any{value, denied, denied, nil}, got(auditWriteEvent(node, ua.AttributeIDValue)))
	require.Equal(t, []any{uint32(0), denied, denied, nil}, got(auditWriteEvent(node, 0)))
	// One without values, and one that is not of a Write.
	e := auditWriteEvent(node, ua.AttributeIDValue)
	e.Fields["OldValue"], e.Fields["NewValue"] = nil, nil
	require.Equal(t, []any{value, nil, nil, nil}, got(e))
	e = auditWriteEvent(node, ua.AttributeIDValue)
	e.EventType = ua.NewNumericNodeID(0, id.SystemEventType)
	require.Equal(t, []any{value, int32(1), int32(2), nil}, got(e))
	// One whose node is not known to be readable: none, or one the address
	// space does not hold (deleted, or never there), or one of a namespace
	// the server does not have.
	ac.set(ua.StatusOK)
	require.Equal(t, []any{value, denied, denied, nil}, got(auditWriteEvent(nil, ua.AttributeIDValue)))
	require.Equal(t, []any{value, denied, denied, nil}, got(auditWriteEvent(f.node("nosuch"), ua.AttributeIDValue)))
	require.Equal(t, []any{value, denied, denied, nil}, got(auditWriteEvent(ua.NewStringNodeID(999, "x"), ua.AttributeIDValue)))

	// The UserAccessLevel, but not the AccessLevel, is the user's. It is of the
	// Value only.
	level := func(attr ua.AttributeID, l ua.AccessLevelType) {
		n.mu.Lock()
		n.attr[attr] = DataValueFromValue(byte(l))
		n.mu.Unlock()
	}
	level(ua.AttributeIDUserAccessLevel, ua.AccessLevelTypeCurrentWrite)
	require.Equal(t, []any{value, denied, denied, nil}, got(auditWriteEvent(node, ua.AttributeIDValue)))
	require.Equal(t, int32(1), got(auditWriteEvent(node, ua.AttributeIDDisplayName))[1])
	level(ua.AttributeIDAccessLevel, ua.AccessLevelTypeCurrentWrite)
	require.Equal(t, int32(1), got(auditWriteEvent(node, ua.AttributeIDValue))[1])
	level(ua.AttributeIDAccessLevel, ua.AccessLevelTypeCurrentRead)
	level(ua.AttributeIDUserAccessLevel, ua.AccessLevelTypeCurrentRead)

	// The permissions of the Attribute that was written.
	grant := func(p ua.PermissionType) {
		n.mu.Lock()
		n.rolePermissions = []*ua.RolePermissionType{{RoleID: ua.RoleOperator.NodeID(), Permissions: p}}
		n.mu.Unlock()
	}
	for attr, p := range map[ua.AttributeID]ua.PermissionType{
		ua.AttributeIDValue: ua.PermissionTypeRead, ua.AttributeIDDisplayName: ua.PermissionTypeBrowse, ua.AttributeIDRolePermissions: ua.PermissionTypeReadRolePermissions,
	} {
		grant(ua.PermissionTypeReceiveEvents | p)
		require.Equal(t, []any{uint32(attr), int32(1), int32(2), nil}, got(auditWriteEvent(node, attr)))
		grant(^ua.PermissionType(0) &^ p)
		require.Equal(t, []any{uint32(attr), denied, denied, nil}, got(auditWriteEvent(node, attr)))
	}
	grant(^ua.PermissionType(0))

	// Rights that are lost or given before the event is published.
	queue(auditWriteEvent(node, ua.AttributeIDValue))
	ac.set(denied)
	require.Equal(t, []any{value, denied, denied, nil}, take())
	queue(auditWriteEvent(node, ua.AttributeIDValue))
	ac.set(ua.StatusOK)
	require.Equal(t, []any{value, denied, denied, nil}, take())

	// And before it is sent again: one without the values may be.
	evs := func() []sentItem {
		queue(auditWriteEvent(node, ua.AttributeIDValue))
		_, sent, _ := f.sub.takeAll()
		return sent
	}
	f.sub.storeSentMessage(&ua.NotificationMessage{SequenceNumber: 1}, evs())
	require.NotNil(t, f.sub.resendable(1))
	queue(auditWriteEvent(node, ua.AttributeIDValue))
	ac.set(denied)
	_, sent, _ := f.sub.takeAll()
	f.sub.storeSentMessage(&ua.NotificationMessage{SequenceNumber: 2}, sent)
	require.NotNil(t, f.sub.resendable(2))
	require.Nil(t, f.sub.resendable(1))
	ac.set(ua.StatusOK)

	// An event whose values were not selected is sent again.
	emi.SelectClauses = auditValueClauses("AttributeId")
	f.sub.storeSentMessage(&ua.NotificationMessage{SequenceNumber: 3}, evs())
	ac.set(denied)
	require.NotNil(t, f.sub.resendable(3))
	ac.set(ua.StatusOK)

	// "The Server shall use a null value if any error occurs when a whereClause
	// is evaluated".
	filter := ua.NewEventFilter().Select("AttributeId").Where(ua.Field("OldValue").Equals(int32(1))).Build()
	emi.SelectClauses, emi.WhereClause = filter.SelectClauses, filter.WhereClause
	require.Len(t, got(auditWriteEvent(node, ua.AttributeIDValue)), 1)
	ac.set(denied)
	queue(auditWriteEvent(node, ua.AttributeIDValue))
	out, _, _ := f.sub.takeAll()
	require.Empty(t, out)
}

// An AccessController that panics denies.
func TestAuditValues_Panic(t *testing.T) {
	s := newTestServer()
	ac := &accessSwitch{}
	ac.panics.Store(true)
	s.cfg.accessController = ac
	ns, _ := addTestNamespace(s)
	values := s.auditValuesOf(auditWriteEvent(ua.NewStringNodeID(ns.ID(), "rw_int32"), ua.AttributeIDValue))
	require.NotNil(t, values)
	require.False(t, s.maySee(context.Background(), nil, values))
	require.True(t, s.maySee(context.Background(), nil, nil))
}

// The values of the audit event of a HistoryUpdate, for who may not read the
// history.
func TestAuditValues_HistoryUpdate(t *testing.T) {
	f, _, item := eventAccessFixture(t)
	node := f.node("rw_int32")
	n := f.srv.Node(node)
	f.srv.eventItems.register(item.ID, &EventMonitoredItem{SelectClauses: auditValueClauses("OldValues", "NewValues")})
	f.sub.Session.setRoles(auditorRoles())
	values := ua.MustVariant([]*ua.DataValue{DataValueFromValue(int32(1))})
	check := func(visible bool) {
		t.Helper()
		f.srv.emitEvent(ua.NewNumericNodeID(0, id.Server), &BaseEvent{
			EventType: ua.NewNumericNodeID(0, id.AuditHistoryValueUpdateEventType), SourceNode: node, audit: true,
			Fields: map[string]*ua.Variant{"OldValues": values, "NewValues": values},
		}, false)
		evs, _, _ := f.sub.takeAll()
		require.Len(t, evs, 1)
		want := []any{ua.StatusBadUserAccessDenied, ua.StatusBadUserAccessDenied, nil}
		if visible {
			want = []any{values.Value(), values.Value(), nil}
		}
		require.Equal(t, want, fieldValues(evs[0].EventFields))
	}
	grant := func(p ua.PermissionType) {
		n.mu.Lock()
		n.rolePermissions = []*ua.RolePermissionType{{RoleID: ua.RoleOperator.NodeID(), Permissions: p}}
		n.mu.Unlock()
	}
	check(true)
	grant(^ua.PermissionType(0) &^ ua.PermissionTypeReadHistory)
	check(false)
	grant(ua.PermissionTypeReceiveEvents | ua.PermissionTypeReadHistory)
	check(true)
	n.mu.Lock()
	n.attr[ua.AttributeIDAccessLevel] = DataValueFromValue(byte(ua.AccessLevelTypeHistoryRead))
	n.attr[ua.AttributeIDUserAccessLevel] = DataValueFromValue(byte(ua.AccessLevelTypeHistoryWrite))
	n.mu.Unlock()
	check(false)
}

// The values of audit events in an event history: as live; those of an event
// that a HistoryUpdate replaces are not in its audit event.
func TestAuditValues_EventHistory(t *testing.T) {
	denied := ua.StatusBadUserAccessDenied
	s, svc, h, src := eventHistoryServer(t)
	ac := &accessSwitch{}
	s.cfg.accessController = ac
	ns, _ := addTestNamespace(s)
	node := ua.NewStringNodeID(ns.ID(), "rw_int32")
	e := auditWriteEvent(node, ua.AttributeIDValue)
	e.EventID, e.Time = []byte("write"), evAt(1)
	require.NoError(t, s.EmitBaseEvent(src.ID(), e))
	settle(s)
	sess, _ := activatedSession(t, s)
	n := s.Node(node)
	n.rolePermissions = []*ua.RolePermissionType{{RoleID: ua.RoleOperator.NodeID(), Permissions: ^ua.PermissionType(0)}}
	read := func(where *ua.ContentFilter) [][]any {
		t.Helper()
		res := svc.readEventHistory(context.Background(), nil, sess, h, h.ReleaseContinuation, &ua.ReadEventDetails{
			StartTime: evAt(0), EndTime: evAt(100), Filter: &ua.EventFilter{SelectClauses: auditValueClauses("OldValue", "NewValue"), WhereClause: where},
		}, src.ID(), 1, nil)
		require.False(t, isBad(res.StatusCode), res.StatusCode)
		var out [][]any
		for _, l := range res.HistoryData.Value.(*ua.HistoryEvent).Events {
			out = append(out, fieldValues(l.EventFields))
		}
		return out
	}
	where := ua.NewEventFilter().Select("EventId").Where(ua.Field("NewValue").Equals(int32(2))).Build().WhereClause
	sess.setRoles(auditorRoles())
	require.Equal(t, [][]any{{int32(1), int32(2), nil}}, read(nil))
	require.Equal(t, [][]any{{int32(1), int32(2), nil}}, read(where))
	n.rolePermissions[0].Permissions = ua.PermissionTypeReceiveEvents
	require.Equal(t, [][]any{{denied, denied, nil}}, read(nil))
	require.Empty(t, read(where))

	old := s.oldEvents(h, &ua.UpdateEventDetails{NodeID: src.ID(), Filter: &ua.EventFilter{SelectClauses: auditValueClauses("OldValue")}}, nil,
		[]*HistoricalEvent{{Fields: map[string]*ua.Variant{"EventId": ua.MustVariant([]byte("write"))}}})
	require.Len(t, old, 1)
	require.Equal(t, []any{denied, nil}, fieldValues(old[0].EventFields))

	// What a history without the AttributeId, or the EventType, has.
	stored := &HistoricalEvent{Fields: map[string]*ua.Variant{"NewValue": ua.MustVariant(int32(2)), "SourceNode": ua.MustVariant(node), "Time": ua.MustVariant(time.Now())}}
	values := s.auditValuesOf(stored)
	require.Equal(t, []ua.AttributeID{ua.AttributeIDValue, ua.AttributeIDRolePermissions, ua.AttributeIDDisplayName}, values.attrs)
	for _, p := range []ua.PermissionType{ua.PermissionTypeRead, ua.PermissionTypeBrowse, ua.PermissionTypeReadRolePermissions} {
		n.rolePermissions[0].Permissions = ^p
		require.False(t, s.maySee(context.Background(), sess, values), p)
	}
	n.rolePermissions[0].Permissions = ^ua.PermissionType(0)
	require.True(t, s.maySee(context.Background(), sess, values))
}

// The values of the audit event of a Write of a Node that was deleted since:
// its rights are unknown, so nobody sees them. Those of a node of a namespace
// that holds no Nodes are the AccessController's to decide.
func TestAuditValues_DeletedNode(t *testing.T) {
	s := newTestServer()
	ac := &accessSwitch{}
	s.cfg.accessController = ac
	ns, _ := addTestNamespace(s)
	n := ns.Node(ua.NewStringNodeID(ns.ID(), "rw_int32"))
	require.NotNil(t, n)
	n.mu.Lock()
	n.rolePermissions = []*ua.RolePermissionType{{RoleID: ua.RoleSecurityAdmin.NodeID(), Permissions: ^ua.PermissionType(0)}}
	n.mu.Unlock()
	reader, auditor := s.sb.NewSession(), s.sb.NewSession()
	reader.setRoles([]*ua.NodeID{ua.RoleSecurityAdmin.NodeID()})
	auditor.setRoles(auditorRoles()[1:]) // Operator: no Read of n
	values := s.auditValuesOf(auditWriteEvent(n.ID(), ua.AttributeIDValue))
	ctx := context.Background()
	require.True(t, s.maySee(ctx, reader, values))
	require.False(t, s.maySee(ctx, auditor, values))

	require.Equal(t, ua.StatusOK, ns.DeleteNode(n.ID()))
	require.False(t, s.maySee(ctx, auditor, values), "the node was deleted")
	require.False(t, s.maySee(ctx, reader, values), "the node was deleted")

	m := NewMapNamespace(s, "urn:test:map")
	values = s.auditValuesOf(auditWriteEvent(ua.NewStringNodeID(m.ID(), "x"), ua.AttributeIDValue))
	require.True(t, s.maySee(ctx, auditor, values))
	ac.set(ua.StatusBadUserAccessDenied)
	require.False(t, s.maySee(ctx, auditor, values))
}
