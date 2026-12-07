// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// modelChangeOf is a change of the node nid.
func modelChangeOf(nid *ua.NodeID) *ua.ExtensionObject {
	return ua.NewExtensionObject(&ua.ModelChangeStructureDataType{Affected: nid, Verb: uint8(ua.ModelChangeStructureVerbMaskReferenceAdded)})
}

// affectedNodes returns the names of the nodes of Changes.
func affectedNodes(v any) []string {
	out := []string{}
	list, _ := v.([]*ua.ExtensionObject)
	for _, c := range list {
		if nid, ok := affected(c); ok {
			out = append(out, nid.StringID())
		}
	}
	return out
}

// noSecondChange is a WhereClause that an event with one of the Changes passes.
func noSecondChange() *ua.ContentFilter {
	return &ua.ContentFilter{Elements: []*ua.ContentFilterElement{{FilterOperator: ua.FilterOperatorIsNull, FilterOperands: []*ua.ExtensionObject{
		ua.NewExtensionObject(&ua.SimpleAttributeOperand{TypeDefinitionID: ua.NewNumericNodeID(0, id.BaseEventType),
			BrowsePath: []*ua.QualifiedName{{Name: "Changes"}}, AttributeID: ua.AttributeIDValue, IndexRange: "1"}),
	}}}}
}

// browseOnly grants the Roles nothing but Browse for the node nid to role.
func (f *samplerFixture) browseOnly(nid *ua.NodeID, role ua.WellKnownRole) {
	n := f.srv.Node(nid)
	n.mu.Lock()
	n.rolePermissions = []*ua.RolePermissionType{{RoleID: role.NodeID(), Permissions: ua.PermissionTypeBrowse}}
	n.mu.Unlock()
}

// The Changes of an event are those of the Nodes that the session may browse when
// it occurs, when it is published and when it is sent again.
func TestEventChanges_Browse(t *testing.T) {
	f, ac, item := eventAccessFixture(t)
	f.sub.Session.setRoles([]*ua.NodeID{ua.RoleAnonymous.NodeID(), ua.RoleOperator.NodeID()})
	open, closed := f.node("rw_int32"), f.ns.AddNewVariableStringNode("rw_bool", true).ID()
	require.NotNil(t, f.srv.Node(closed))
	f.browseOnly(open, ua.RoleOperator)
	f.browseOnly(closed, ua.RoleSecurityAdmin)
	emi := &EventMonitoredItem{SelectClauses: auditValueClauses("Changes", "SourceName")}
	f.srv.eventItems.register(item.ID, emi)
	emit := func(changes []*ua.ExtensionObject, gone ...*Node) {
		f.srv.emitEvent(ua.NewNumericNodeID(0, id.Server), modelChangeEvent(changes, gone, false), false)
	}
	// take returns the Nodes of the Changes of the events.
	take := func() [][]string {
		t.Helper()
		evs, sent, _ := f.sub.takeAll()
		require.Len(t, sent, len(evs))
		out := [][]string{}
		for _, e := range evs {
			out = append(out, affectedNodes(e.EventFields[0].Value()))
		}
		return out
	}
	semantic := ua.NewExtensionObject(&ua.SemanticChangeStructureDataType{Affected: closed})
	both := []*ua.ExtensionObject{modelChangeOf(closed), modelChangeOf(open), semantic}
	emit(both)
	require.Equal(t, [][]string{{"rw_int32"}}, take())
	emit([]*ua.ExtensionObject{modelChangeOf(closed)})
	emit([]*ua.ExtensionObject{semantic})
	require.Empty(t, take(), "an event without others")
	// Those that name no node.
	emit([]*ua.ExtensionObject{nil, modelChangeOf(nil), ua.NewExtensionObject(&ua.Argument{}), {Value: (*ua.ModelChangeStructureDataType)(nil)}, {Value: (*ua.SemanticChangeStructureDataType)(nil)}})
	require.Equal(t, [][]string{{}}, take())

	e := modelChangeEvent(nil, nil, false)
	e.Fields["Changes"] = nil
	f.srv.emitEvent(ua.NewNumericNodeID(0, id.Server), e, false)
	require.Equal(t, [][]string{{}}, take(), "a null field")

	// A node that the update deleted has the rights it had.
	gone := f.srv.Node(closed)
	require.Equal(t, ua.StatusOK, f.ns.DeleteNode(closed))
	_, _, _ = f.sub.takeAll()
	emit(both, gone)
	require.Equal(t, [][]string{{"rw_int32"}}, take())
	gone.rolePermissions[0].RoleID = ua.RoleOperator.NodeID()
	emit(both, gone)
	require.Equal(t, [][]string{{"rw_bool", "rw_int32", "rw_bool"}}, take())
	require.NoError(t, gone.SetAttribute(ua.AttributeIDAccessRestrictions, DataValueFromValue(uint16(
		ua.AccessRestrictionTypeSigningRequired|ua.AccessRestrictionTypeApplyRestrictionsToBrowse))))
	emit(both, gone)
	require.Equal(t, [][]string{{"rw_int32"}}, take())

	// The WhereClause is evaluated with the Changes that are shown.
	emi.WhereClause = noSecondChange()
	emit(both, gone)
	require.Equal(t, [][]string{{"rw_int32"}}, take())
	emi.WhereClause = nil

	// Rights that are lost before the event is published, or sent again.
	one := []*ua.ExtensionObject{modelChangeOf(open)}
	emit(one)
	emit(one)
	f.browseOnly(open, ua.RoleSecurityAdmin)
	require.Empty(t, take())
	f.browseOnly(open, ua.RoleOperator)
	emit(one)
	_, sent, _ := f.sub.takeAll()
	f.sub.storeSentMessage(&ua.NotificationMessage{SequenceNumber: 1}, sent)
	require.NotNil(t, f.sub.resendable(1))
	f.browseOnly(open, ua.RoleSecurityAdmin)
	require.Nil(t, f.sub.resendable(1))
	f.browseOnly(open, ua.RoleOperator)

	// An AccessController that panics denies.
	f.srv.cfg.accessController = browsePanics{ac}
	emit(one)
	require.Empty(t, take())
}

type browsePanics struct{ *accessSwitch }

func (browsePanics) CheckBrowse(context.Context, *Session, *ua.NodeID) ua.StatusCode { panic("boom") }

// In a history the Changes are those of the Nodes that the session may browse; one
// that is not in the address space has no rights any more.
func TestEventChanges_History(t *testing.T) {
	s, svc, h, src := eventHistoryServer(t)
	ns, _ := addTestNamespace(s)
	node := func(name string, role ua.WellKnownRole) *ua.NodeID {
		n := ns.AddNewVariableStringNode(name, int32(1))
		n.rolePermissions = []*ua.RolePermissionType{{RoleID: role.NodeID(), Permissions: ua.PermissionTypeBrowse}}
		return n.ID()
	}
	open, closed := node("open", ua.RoleOperator), node("closed", ua.RoleSecurityAdmin)
	emit := func(i int, name string, nodes ...*ua.NodeID) {
		var list []*ua.ExtensionObject
		for _, n := range nodes {
			list = append(list, modelChangeOf(n))
		}
		e := modelChangeEvent(list, nil, false)
		e.EventID, e.Time, e.SourceNode = []byte(name), evAt(i), src.ID()
		require.NoError(t, s.EmitBaseEvent(src.ID(), e))
	}
	emit(1, "both", open, closed)
	emit(2, "closed", closed)
	emit(3, "unknown", open, ua.NewStringNodeID(ns.ID(), "unknown"))
	settle(s)
	sess, _ := activatedSession(t, s)
	sess.setRoles([]*ua.NodeID{ua.RoleAnonymous.NodeID(), ua.RoleOperator.NodeID()})
	details := &ua.ReadEventDetails{StartTime: evAt(0), EndTime: evAt(100), Filter: &ua.EventFilter{SelectClauses: auditValueClauses("Changes")}}
	read := func(p EventHistoryProvider) [][]string {
		t.Helper()
		res := svc.readEventHistory(context.Background(), nil, sess, p, h.ReleaseContinuation, details, src.ID(), 1, nil)
		require.False(t, isBad(res.StatusCode), res.StatusCode)
		out := [][]string{}
		for _, l := range res.HistoryData.Value.(*ua.HistoryEvent).Events {
			out = append(out, affectedNodes(l.EventFields[0].Value()))
		}
		return out
	}
	require.Equal(t, [][]string{{"open"}, {"open"}}, read(h))
	// A provider that returns events it was not asked to.
	require.Equal(t, [][]string{{"open"}, {}, {"open"}}, read(unmatched{h}))
	details.Filter.WhereClause = noSecondChange()
	require.Equal(t, [][]string{{"open"}, {"open"}}, read(h))
	details.Filter.WhereClause = nil
	sess.setRoles([]*ua.NodeID{ua.RoleAnonymous.NodeID(), ua.RoleSecurityAdmin.NodeID()})
	require.Equal(t, [][]string{{"closed"}, {"closed"}}, read(h))

	// Not in the values of an audit event.
	old := s.oldEvents(h, &ua.UpdateEventDetails{NodeID: src.ID(), Filter: &ua.EventFilter{SelectClauses: auditValueClauses("Changes")}}, nil,
		[]*HistoricalEvent{{Fields: map[string]*ua.Variant{"EventId": ua.MustVariant([]byte("both"))}}})
	require.Len(t, old, 1)
	require.Empty(t, affectedNodes(old[0].EventFields[0].Value()))
}

// unmatched is a provider that does not ask which events match.
type unmatched struct{ *Historian }

func (u unmatched) ReadEvents(nodeID *ua.NodeID, start, end time.Time, n uint32, _ func(*HistoricalEvent) bool, cp []byte) ([]*HistoricalEvent, []byte, ua.StatusCode) {
	return u.Historian.ReadEvents(nodeID, start, end, n, nil, cp)
}
