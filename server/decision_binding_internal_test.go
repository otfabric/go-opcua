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

// TestNodeRefOf: the incarnation of a Node of a NodeNameSpace changes when a
// Node is added in place of it, or again; the server does not number the
// Nodes of other namespaces.
func TestNodeRefOf(t *testing.T) {
	s, ns, _, _, _ := decisionServer(t, nil)
	require.Equal(t, nodeRef{}, s.nodeRefOf(nil))
	require.Equal(t, nodeRef{}, s.nodeRefOf(ua.NewStringNodeID(60000, "x")), "a namespace the server does not have")
	require.Equal(t, nodeRef{}, (&Server{}).nodeRefOf(ua.NewStringNodeID(0, "x")), "no namespaces")

	a := ns.AddNewVariableStringNode("inc", int32(1))
	ra := s.nodeRefOf(a.ID())
	require.True(t, ra.tracked)
	require.Same(t, a, ra.n)
	require.NotZero(t, ra.inc)
	ns.AddNode(a)
	again := s.nodeRefOf(a.ID())
	require.Same(t, a, again.n)
	require.NotEqual(t, ra, again, "added again")
	b := ns.AddNewVariableStringNode("inc", int32(2))
	require.Same(t, b, s.nodeRefOf(a.ID()).n)
	require.NotEqual(t, again, s.nodeRefOf(a.ID()), "replaced")
	require.Equal(t, ua.StatusGood, ns.DeleteNode(a.ID()))
	require.Equal(t, nodeRef{tracked: true}, s.nodeRefOf(a.ID()), "deleted")

	m := NewMapNamespace(s, "urn:test:binding:map")
	require.False(t, s.nodeRefOf(ua.NewStringNodeID(m.ID(), "k")).tracked)
}

// TestDecisionBindingHolds: a binding holds while the session, its user and
// Roles, the permissions and its Nodes are those it was made for, and for the
// operation it was made for.
func TestDecisionBindingHolds(t *testing.T) {
	s, ns, sess, _, _ := decisionServer(t, nil)
	n := ns.AddNewVariableStringNode("held", int32(1))
	fresh := func() decisionBinding { return s.bindDecision(sess, ua.PermissionTypeRead, n.ID()) }

	var none decisionBinding
	require.Equal(t, ua.StatusOK, s.holds(&none, ua.PermissionTypeWrite))
	_, ok := none.node(0)
	require.False(t, ok)

	b := fresh()
	require.Equal(t, ua.StatusOK, s.holds(&b, ua.PermissionTypeRead))
	require.Equal(t, ua.StatusBadUserAccessDenied, s.holds(&b, ua.PermissionTypeWrite), "another operation")
	got, ok := b.node(0)
	require.True(t, ok)
	require.Same(t, n, got)
	_, ok = b.node(1)
	require.False(t, ok)

	b = fresh()
	s.permissionsChanged()
	require.Equal(t, ua.StatusBadUserAccessDenied, s.holds(&b, ua.PermissionTypeRead), "permissions")

	b = fresh()
	require.NoError(t, n.SetAttribute(ua.AttributeIDAccessLevel, DataValueFromValue(byte(ua.AccessLevelTypeCurrentRead))))
	require.Equal(t, ua.StatusBadUserAccessDenied, s.holds(&b, ua.PermissionTypeRead), "an access attribute")

	b = fresh()
	require.NoError(t, n.SetAttribute(ua.AttributeIDDescription, DataValueFromValue(&ua.LocalizedText{Text: "d"})))
	require.Equal(t, ua.StatusOK, s.holds(&b, ua.PermissionTypeRead), "another attribute")

	b = fresh()
	sess.lifeGen.Add(1)
	require.Equal(t, ua.StatusBadUserAccessDenied, s.holds(&b, ua.PermissionTypeRead), "the user")

	b = fresh()
	sess.rolesGen.Add(1)
	require.Equal(t, ua.StatusBadUserAccessDenied, s.holds(&b, ua.PermissionTypeRead), "the Roles")

	b = fresh()
	ns.AddNewVariableStringNode("held", int32(2))
	require.Equal(t, ua.StatusBadUserAccessDenied, s.holds(&b, ua.PermissionTypeRead), "the Node")

	m := NewMapNamespace(s, "urn:test:binding:map2")
	b = s.bindDecision(nil, ua.PermissionTypeRead, ua.NewStringNodeID(m.ID(), "k"))
	require.Equal(t, ua.StatusOK, s.holds(&b, ua.PermissionTypeRead), "a Node the server does not number")

	b = fresh()
	s.sb.closeID(sess.ID)
	require.Equal(t, ua.StatusBadSessionClosed, s.holds(&b, ua.PermissionTypeRead))

	(*Server)(nil).permissionsChanged()
}

// TestHoldsUnlessDeleted: a Read whose Node was deleted after the decision, with no
// other in its place, is Bad_NodeIdUnknown (Part 4 §5.11.2.4, Table 179); a
// Node put in its place, or added where there was none, still refuses it with
// Bad_UserAccessDenied, and a closed session with Bad_SessionClosed.
func TestHoldsUnlessDeleted(t *testing.T) {
	s, ns, sess, _, _ := decisionServer(t, nil)
	add := func(name string) *Node { return ns.AddNewVariableStringNode(name, int32(1)) }
	bind := func(n *Node) decisionBinding { return s.bindDecision(sess, ua.PermissionTypeRead, n.ID()) }

	var none decisionBinding
	require.Equal(t, ua.StatusOK, s.holdsUnlessDeleted(&none, ua.PermissionTypeRead))
	require.False(t, s.deleted(&none, 0))

	n := add("read_held")
	b := bind(n)
	require.Equal(t, ua.StatusOK, s.holdsUnlessDeleted(&b, ua.PermissionTypeRead), "untouched")
	require.False(t, s.deleted(&b, 0))
	require.False(t, s.deleted(&b, 1), "not bound")
	add("read_other")
	require.Equal(t, ua.StatusOK, s.holdsUnlessDeleted(&b, ua.PermissionTypeRead), "another Node added")

	require.Equal(t, ua.StatusGood, ns.DeleteNode(n.ID()))
	require.True(t, s.deleted(&b, 0))
	require.Equal(t, ua.StatusBadNodeIDUnknown, s.holdsUnlessDeleted(&b, ua.PermissionTypeRead), "deleted")
	require.Equal(t, ua.StatusBadUserAccessDenied, s.holds(&b, ua.PermissionTypeRead), "holds itself is unchanged")
	require.Equal(t, ua.StatusBadUserAccessDenied, s.holdsUnlessDeleted(&b, ua.PermissionTypeWrite), "another operation")

	n = add("read_replaced")
	b = bind(n)
	add("read_replaced")
	require.False(t, s.deleted(&b, 0))
	require.Equal(t, ua.StatusBadUserAccessDenied, s.holdsUnlessDeleted(&b, ua.PermissionTypeRead), "replaced")

	n = add("read_again")
	b = bind(n)
	require.Equal(t, ua.StatusGood, ns.DeleteNode(n.ID()))
	ns.AddNode(n)
	require.Equal(t, ua.StatusBadUserAccessDenied, s.holdsUnlessDeleted(&b, ua.PermissionTypeRead), "deleted and added again")

	missing := ua.NewStringNodeID(ns.ID(), "read_later")
	b = s.bindDecision(sess, ua.PermissionTypeRead, missing)
	add("read_later")
	require.False(t, s.deleted(&b, 0), "there was none")
	require.Equal(t, ua.StatusBadUserAccessDenied, s.holdsUnlessDeleted(&b, ua.PermissionTypeRead), "added")

	m := NewMapNamespace(s, "urn:test:binding:read")
	b = s.bindDecision(sess, ua.PermissionTypeRead, ua.NewStringNodeID(m.ID(), "k"))
	require.False(t, s.deleted(&b, 0), "a Node the server does not number")

	n = add("read_closed")
	b = bind(n)
	require.Equal(t, ua.StatusGood, ns.DeleteNode(n.ID()))
	s.sb.closeID(sess.ID)
	require.Equal(t, ua.StatusBadSessionClosed, s.holdsUnlessDeleted(&b, ua.PermissionTypeRead), "closed session")
}

// TestReadOfNodeDeletedWhileDecided: the Read service returns Bad_NodeIdUnknown
// for a Node that is deleted while the AccessController is asked about it, and
// Bad_UserAccessDenied for one that another Node replaces meanwhile; neither
// reads the Node.
func TestReadOfNodeDeletedWhileDecided(t *testing.T) {
	ac := &decisionController{}
	s, ns, _, hdr, _ := decisionServer(t, ac)
	for _, tc := range []struct {
		name   string
		change func(*Node)
		want   ua.StatusCode
	}{
		{"deleted", func(n *Node) { _ = ns.DeleteNode(n.ID()) }, ua.StatusBadNodeIDUnknown},
		{"replaced", func(n *Node) { ns.AddNewVariableStringNode(n.BrowseName().Name, int32(2)) }, ua.StatusBadUserAccessDenied},
	} {
		called := 0
		n := ns.AddNewVariableStringNode("read_while_"+tc.name, int32(0))
		n.SetValueFunc(func() *ua.DataValue { called++; return DataValueFromValue(int32(5)) })
		ac.hook = func(context.Context, *Session) { tc.change(n) }
		resp, err := (&AttributeService{srv: s}).Read(context.Background(), nil, &ua.ReadRequest{RequestHeader: hdr, NodesToRead: []*ua.ReadValueID{
			{NodeID: n.ID(), AttributeID: ua.AttributeIDValue},
		}}, 1)
		require.NoError(t, err)
		require.Equal(t, tc.want, resp.(*ua.ReadResponse).Results[0].Status, tc.name)
		require.Zero(t, called, tc.name)
	}
}

// TestBindDecisionNodes: a decision is bound to maxBoundNodes Nodes at most.
func TestBindDecisionNodes(t *testing.T) {
	s, ns, _, _, _ := decisionServer(t, nil)
	var nids []*ua.NodeID
	for _, name := range []string{"n1", "n2", "n3", "n4", "n5"} {
		nids = append(nids, ns.AddNewVariableStringNode(name, int32(0)).ID())
	}
	b := s.bindDecision(nil, ua.PermissionTypeCall, nids...)
	require.Equal(t, maxBoundNodes, b.n)
	ns.AddNewVariableStringNode("n5", int32(1))
	require.Equal(t, ua.StatusOK, s.holds(&b, ua.PermissionTypeCall), "the fifth is not bound")
}

func TestAccessAttribute(t *testing.T) {
	for _, a := range []ua.AttributeID{ua.AttributeIDRolePermissions, ua.AttributeIDAccessRestrictions, ua.AttributeIDAccessLevel,
		ua.AttributeIDUserAccessLevel, ua.AttributeIDAccessLevelEx, ua.AttributeIDWriteMask, ua.AttributeIDUserWriteMask,
		ua.AttributeIDExecutable, ua.AttributeIDUserExecutable} {
		require.True(t, accessAttribute(a), "%v", a)
	}
	require.False(t, accessAttribute(ua.AttributeIDValue))
	require.False(t, accessAttribute(ua.AttributeIDDisplayName))
}

// TestBoundNamespace: an operation sees the Node its decision was about for
// its NodeId, and the namespace for the others.
func TestBoundNamespace(t *testing.T) {
	s, ns, _, _, _ := decisionServer(t, nil)
	a := ns.AddNewVariableStringNode("bound", int32(1))
	other := ns.AddNewVariableStringNode("other", int32(5))
	b := s.bindDecision(nil, ua.PermissionTypeWrite, a.ID())
	bn := ns.AddNewVariableStringNode("bound", int32(2))

	view := b.boundTo(ns, 0)
	require.Same(t, a, view.Node(a.ID()))
	require.Same(t, other, view.Node(other.ID()))
	require.Equal(t, int32(1), view.Attribute(a.ID(), ua.AttributeIDValue).Value.Value())
	require.Equal(t, int32(5), view.Attribute(other.ID(), ua.AttributeIDValue).Value.Value())
	require.Equal(t, ua.StatusOK, view.SetAttribute(a.ID(), ua.AttributeIDValue, DataValueFromValue(int32(3))))
	require.Equal(t, int32(3), a.Value().Value.Value())
	require.Equal(t, int32(2), bn.Value().Value.Value(), "the Node that took the NodeId")
	require.Equal(t, ua.StatusOK, view.SetAttribute(other.ID(), ua.AttributeIDValue, DataValueFromValue(int32(6))))
	require.Equal(t, int32(6), other.Value().Value.Value())
	all := &ua.BrowseDescription{BrowseDirection: ua.BrowseDirectionBoth, IncludeSubtypes: true, ResultMask: uint32(ua.BrowseResultMaskAll)}
	cp := *all
	cp.NodeID = a.ID()
	require.Equal(t, ua.StatusGood, view.Browse(&cp).StatusCode)
	cp.NodeID = other.ID()
	require.Equal(t, ua.StatusGood, view.Browse(&cp).StatusCode)
	// The rest is that of the namespace.
	require.Equal(t, ns.Name(), view.Name())
	require.Equal(t, ns.ID(), view.ID())
	view.SetID(ns.ID())
	require.Same(t, ns.Objects(), view.Objects())
	require.Same(t, ns.Root(), view.Root())
	added := view.AddNode(NewVariableNode(ua.NewStringNodeID(ns.ID(), "via_view"), "via_view", int32(0)))
	require.Same(t, added, ns.Node(added.ID()))
	require.Equal(t, ua.StatusOK, view.DeleteNode(added.ID()))
	require.Nil(t, ns.Node(added.ID()))

	// A Node that did not exist is none, not the one added since.
	missing := ua.NewStringNodeID(ns.ID(), "later")
	b = s.bindDecision(nil, ua.PermissionTypeRead, missing)
	ns.AddNewVariableStringNode("later", int32(1))
	view = b.boundTo(ns, 0)
	require.Nil(t, view.Node(missing))
	require.Equal(t, ua.StatusBadNodeIDUnknown, view.Attribute(missing, ua.AttributeIDValue).Status)
	require.Equal(t, ua.StatusBadNodeIDUnknown, view.SetAttribute(missing, ua.AttributeIDValue, DataValueFromValue(int32(9))))
	cp.NodeID = missing
	require.Equal(t, ua.StatusBadNodeIDUnknown, view.Browse(&cp).StatusCode)
	require.Same(t, other, view.Node(other.ID()))
	require.Equal(t, int32(6), view.Attribute(other.ID(), ua.AttributeIDValue).Value.Value())
	require.Equal(t, ua.StatusOK, view.SetAttribute(other.ID(), ua.AttributeIDValue, DataValueFromValue(int32(7))))
	cp.NodeID = other.ID()
	require.Equal(t, ua.StatusGood, view.Browse(&cp).StatusCode)

	var none decisionBinding
	require.Same(t, ns, none.boundTo(ns, 0).(*NodeNameSpace))
	m := NewMapNamespace(s, "urn:test:binding:map3")
	b = s.bindDecision(nil, ua.PermissionTypeRead, ua.NewStringNodeID(m.ID(), "k"))
	require.Same(t, m, b.boundTo(m, 0).(*MapNamespace))
}

// TestWrittenNode: the Variable a deferred write is for.
func TestWrittenNode(t *testing.T) {
	s, ns, _, _, _ := decisionServer(t, nil)
	a := ns.AddNewVariableStringNode("written", int32(1))
	b := s.bindDecision(nil, ua.PermissionTypeWrite, a.ID())
	require.Equal(t, b.nodes[0], s.writtenNode(&b, a.ID(), a))
	var none decisionBinding
	require.Equal(t, s.nodeRefOf(a.ID()), s.writtenNode(&none, a.ID(), a))
	ns.AddNewVariableStringNode("written", int32(2))
	ref := s.writtenNode(&none, a.ID(), a)
	require.Same(t, a, ref.n)
	require.NotEqual(t, s.nodeRefOf(a.ID()), ref, "replaced already")
}

// hookedHistory is a Historian whose reads call read first: what the server
// reads of a history before it updates it, for the audit, may take as long as
// the store needs, and the decision must hold after it.
type hookedHistory struct {
	*Historian
	read func()
}

func (h hookedHistory) ReadRaw(nodeID *ua.NodeID, startTime, endTime time.Time, numValues uint32, returnBounds bool, cp []byte) (*ua.HistoryReadResult, error) {
	if h.read != nil {
		h.read()
	}
	return h.Historian.ReadRaw(nodeID, startTime, endTime, numValues, returnBounds, cp)
}

func (h hookedHistory) ReadEvents(notifier *ua.NodeID, startTime, endTime time.Time, numValues uint32, match func(*HistoricalEvent) bool, cp []byte) ([]*HistoricalEvent, []byte, ua.StatusCode) {
	if h.read != nil {
		h.read()
	}
	return h.Historian.ReadEvents(notifier, startTime, endTime, numValues, match, cp)
}

// TestHistoryUpdateHoldsAtEffect: an update of a history is handed to the
// HistoryProvider only while its decision holds, also after the values the
// update replaces or deletes were read for the audit.
func TestHistoryUpdateHoldsAtEffect(t *testing.T) {
	ac := &decisionController{}
	s, h, _ := auditTestServer(t, WithAccessController(ac))
	svc := &AttributeService{srv: s}
	node := ua.NewStringNodeID(2, "Hist.Bound")
	h.EnableNode(node, 100)
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := range 3 {
		h.RecordValue(node, sample(base.Add(time.Duration(i)*time.Second), float64(i)))
	}
	changed := false
	s.SetHistorian(hookedHistory{Historian: h, read: func() {
		changed = true
		s.permissionsChanged()
	}})
	for _, d := range []any{
		&ua.UpdateDataDetails{NodeID: node, PerformInsertReplace: ua.PerformUpdateTypeReplace, UpdateValues: []*ua.DataValue{sample(base.Add(time.Second), 10)}},
		&ua.DeleteRawModifiedDetails{NodeID: node, StartTime: base, EndTime: base.Add(time.Hour)},
		&ua.DeleteAtTimeDetails{NodeID: node, ReqTimes: []time.Time{base}},
	} {
		changed = false
		res := auditHistoryUpdateCall(t, svc, d)
		require.True(t, changed, "%T", d)
		require.Equal(t, ua.StatusBadUserAccessDenied, res[0].StatusCode, "%T", d)
	}
	res, err := h.ReadRaw(node, base.Add(-time.Hour), base.Add(time.Hour), 0, false, nil)
	require.NoError(t, err)
	require.Len(t, res.HistoryData.Value.(*ua.HistoryData).DataValues, 3, "nothing changed")
}

// TestEventHistoryUpdateHolds: the same for the history of events, and a
// decision of the AccessController that a change made while it was asked
// does not hold.
func TestEventHistoryUpdateHolds(t *testing.T) {
	ac := &decisionController{}
	s, h, _ := auditTestServer(t, WithAccessController(ac))
	svc := &AttributeService{srv: s}
	obj := s.Node(ua.NewNumericNodeID(0, id.Server))
	require.NoError(t, s.EnableEventHistory(obj.ID(), EventHistoryOptions{Writable: true}))
	filter := ua.NewEventFilter().Select("EventId", "EventType", "Time", "Message", "Severity", "ReceiveTime").Build()
	row := func(text string) []*ua.HistoryEventFieldList {
		return []*ua.HistoryEventFieldList{{EventFields: []*ua.Variant{
			ua.MustVariant([]byte{1, 2, 3}), ua.MustVariant(ua.NewNumericNodeID(0, id.BaseEventType)), ua.MustVariant(time.Now()),
			ua.MustVariant(ua.NewLocalizedText(text)), ua.MustVariant(uint16(1)), ua.MustVariant(time.Now()),
		}}}
	}
	res := auditHistoryUpdateCall(t, svc, &ua.UpdateEventDetails{NodeID: obj.ID(), PerformInsertReplace: ua.PerformUpdateTypeInsert, Filter: filter, EventData: row("inserted")})
	require.Equal(t, ua.StatusGoodEntryInserted, res[0].OperationResults[0])

	s.SetHistorian(hookedHistory{Historian: h, read: s.permissionsChanged})
	res = auditHistoryUpdateCall(t, svc, &ua.UpdateEventDetails{NodeID: obj.ID(), PerformInsertReplace: ua.PerformUpdateTypeReplace, Filter: filter, EventData: row("replaced")})
	require.Equal(t, ua.StatusBadUserAccessDenied, res[0].StatusCode)

	s.SetHistorian(h)
	ac.hook = func(context.Context, *Session) { s.permissionsChanged() }
	res = auditHistoryUpdateCall(t, svc, &ua.DeleteEventDetails{NodeID: obj.ID(), EventIDs: [][]byte{{1, 2, 3}}})
	require.Equal(t, ua.StatusBadUserAccessDenied, res[0].StatusCode)
}

// TestCallHoldsAtHandler: the handler of a call is not called when its
// decision does not hold any more.
func TestCallHoldsAtHandler(t *testing.T) {
	s, ns, _, _, _ := decisionServer(t, &decisionController{})
	m := ns.AddNewVariableStringNode("bound_method", int32(0))
	ran := 0
	s.RegisterSerialMethod(ns.Objects().ID(), m.ID(), func(context.Context, *ua.NodeID, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		ran++
		return nil, ua.StatusOK
	})
	svc := &MethodService{srv: s}
	req := &ua.CallMethodRequest{ObjectID: ns.Objects().ID(), MethodID: m.ID()}
	b := s.bindCall(nil, req.ObjectID, req.MethodID)
	res := svc.callMethodDone(context.Background(), req, noDone, &b)
	require.Equal(t, ua.StatusOK, res.StatusCode)
	require.Equal(t, 1, ran)
	s.permissionsChanged()
	res = svc.callMethodDone(context.Background(), req, noDone, &b)
	require.Equal(t, ua.StatusBadUserAccessDenied, res.StatusCode, "not decided again")
	require.Equal(t, 1, ran)

	// A handler registered in place of the one the decision was made for
	// is not called either.
	b = s.bindCall(nil, req.ObjectID, req.MethodID)
	replaced := 0
	s.RegisterSerialMethod(ns.Objects().ID(), m.ID(), func(context.Context, *ua.NodeID, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		replaced++
		return nil, ua.StatusOK
	})
	res = svc.callMethodDone(context.Background(), req, noDone, &b)
	require.Equal(t, ua.StatusBadUserAccessDenied, res.StatusCode)
	require.Zero(t, replaced)
	require.Equal(t, 1, ran)
}

// TestMayStillWriteOtherNode: a deferred write of a Variable that another
// Node replaced while it waited is refused.
func TestMayStillWriteOtherNode(t *testing.T) {
	s, ns, sess, _, _ := decisionServer(t, nil)
	a := ns.AddNewVariableStringNode("deferred", int32(1))
	j := valueWriteJob{write: &ValueWrite{NodeID: a.ID()}, node: s.nodeRefOf(a.ID())}
	st, done := s.mayStillWrite(context.Background(), nil, sess, j)
	done()
	require.Equal(t, ua.StatusOK, st)
	ns.AddNewVariableStringNode("deferred", int32(2))
	st, done = s.mayStillWrite(context.Background(), nil, sess, j)
	done()
	require.Equal(t, ua.StatusBadUserAccessDenied, st)
}

// TestMonitoredItemAccess_WithoutSession: the items of a Subscription whose
// session is gone are checked without it.
func TestMonitoredItemAccess_WithoutSession(t *testing.T) {
	f, _ := accessFixture(t)
	item := f.add(1, f.node("rw_int32"), nil)
	f.sub.Session = &session{}
	require.Equal(t, ua.StatusOK, f.svc.itemAccess(item, accessOnPublish))
}

// TestNumericKey: the key of a numeric NodeId is its String, and is looked up
// without an allocation.
func TestNumericKey(t *testing.T) {
	for _, nid := range []*ua.NodeID{
		ua.NewTwoByteNodeID(0), ua.NewTwoByteNodeID(255), ua.NewFourByteNodeID(1, 65535), ua.NewNumericNodeID(0, 85),
		ua.NewNumericNodeID(65535, 4294967295), ua.NewNumericNodeID(7, 0),
	} {
		require.Equal(t, nid.String(), string(numericKey(nil, nid)))
	}
	_, ns, _, _, _ := decisionServer(t, nil)
	objects := ns.Objects().ID()
	require.NotNil(t, ns.Node(objects))
	require.Zero(t, testing.AllocsPerRun(100, func() { _ = ns.Node(objects) }))
}

// TestReferenceBrowseNames: the References of the address space of a server
// name their targets by the BrowseNames the targets have, which
// TranslateBrowsePathsToNodeIds matches (OPC 10000-5 for the Server Object).
func TestReferenceBrowseNames(t *testing.T) {
	s, _, _, _, _ := decisionServer(t, nil)
	for _, ns := range s.namespaces {
		nn, ok := ns.(*NodeNameSpace)
		if !ok {
			continue
		}
		for _, n := range nn.nodes {
			for _, r := range n.refsSnapshot() {
				if r == nil || r.BrowseName == nil || r.NodeID == nil || r.NodeID.ServerIndex != 0 {
					continue
				}
				if tn := s.Node(r.NodeID.NodeID); tn != nil && tn.BrowseName().Name != "" {
					require.Equal(t, r.BrowseName, tn.BrowseName(), "%v -> %v", n.ID(), r.NodeID.NodeID)
				}
			}
		}
	}
}
