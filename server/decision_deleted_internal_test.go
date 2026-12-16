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

// A Write or HistoryRead of a Node that is deleted after its decision was
// made, with no other Node in its place, is Bad_NodeIdUnknown (Part 4
// §5.11.4.4, §5.11.3.4), as a Read is (TestReadOfNodeDeletedWhileDecided);
// one whose Node another replaced meanwhile is still Bad_UserAccessDenied.

// writable adds a Variable of ns that the session may write and whose
// history it may read.
func writable(t *testing.T, ns *NodeNameSpace, name string) *Node {
	t.Helper()
	n := ns.AddNewVariableStringNode(name, int32(1))
	lvl := byte(ua.AccessLevelTypeCurrentRead | ua.AccessLevelTypeCurrentWrite | ua.AccessLevelTypeHistoryRead)
	require.NoError(t, n.SetAttribute(ua.AttributeIDAccessLevel, DataValueFromValue(lvl)))
	require.NoError(t, n.SetAttribute(ua.AttributeIDUserAccessLevel, DataValueFromValue(lvl)))
	return n
}

// TestWriteOfNodeDeletedWhileDecided: the Write service, whose decision the
// AccessController is asked for while the Node is deleted or replaced, writes
// nothing.
func TestWriteOfNodeDeletedWhileDecided(t *testing.T) {
	ac := &hookController{}
	s, ns, _, hdr, _ := decisionServer(t, ac)
	for _, tc := range []struct {
		name   string
		change func(*Node) *Node
		want   ua.StatusCode
	}{
		{"deleted", func(n *Node) *Node { _ = ns.DeleteNode(n.ID()); return nil }, ua.StatusBadNodeIDUnknown},
		{"replaced", func(n *Node) *Node { return writable(t, ns, n.BrowseName().Name) }, ua.StatusBadUserAccessDenied},
	} {
		n := writable(t, ns, "write_while_"+tc.name)
		var other *Node
		ac.write = on(n.ID(), func() {
			if other == nil && s.Node(n.ID()) == n {
				other = tc.change(n)
			}
		})
		resp := s.serve(context.Background(), nil, 1, &ua.WriteRequest{RequestHeader: hdr, NodesToWrite: []*ua.WriteValue{{NodeID: n.ID(),
			AttributeID: ua.AttributeIDValue, Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(int32(7))}}}}).(*ua.WriteResponse)
		require.Equal(t, tc.want, resp.Results[0], tc.name)
		require.Equal(t, int32(1), n.Value().Value.Value(), "%s: not written", tc.name)
		if other != nil {
			require.Equal(t, int32(1), other.Value().Value.Value(), "%s: not written to the Node in its place", tc.name)
		}
	}
	ac.write = nil
}

// TestMayStillWriteDeleted: a deferred write of a Variable that was deleted
// while it waited, or while it is decided again, is Bad_NodeIdUnknown.
func TestMayStillWriteDeleted(t *testing.T) {
	ac := &hookController{}
	s, ns, sess, _, _ := decisionServer(t, ac)
	a := writable(t, ns, "deferred_deleted")
	j := valueWriteJob{write: &ValueWrite{NodeID: a.ID()}, node: s.nodeRefOf(a.ID())}
	ac.write = on(a.ID(), func() { _ = ns.DeleteNode(a.ID()) })
	st, done := s.mayStillWrite(context.Background(), nil, sess, j)
	done()
	require.Equal(t, ua.StatusBadNodeIDUnknown, st, "deleted while decided again")
	st, done = s.mayStillWrite(context.Background(), nil, sess, j)
	done()
	require.Equal(t, ua.StatusBadNodeIDUnknown, st, "deleted before")
}

// TestHistoryReadOfNodeDeletedWhileRead: a HistoryRead of the values of a
// Variable, or of the events of a notifier, that is deleted while the
// HistoryProvider reads it returns nothing of it and is Bad_NodeIdUnknown;
// Bad_UserAccessDenied when another Node took its NodeId.
func TestHistoryReadOfNodeDeletedWhileRead(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, replace := range []bool{false, true} {
		want := ua.StatusBadNodeIDUnknown
		if replace {
			want = ua.StatusBadUserAccessDenied
		}
		t.Run("data", func(t *testing.T) {
			s, h, _ := auditTestServer(t, WithAccessController(&hookController{}))
			ns, _ := addTestNamespace(s)
			n := writable(t, ns, "hist_deleted")
			h.EnableNode(n.ID(), 100)
			for i := range 3 {
				h.RecordValue(n.ID(), sample(base.Add(time.Duration(i)*time.Second), float64(i)))
			}
			s.SetHistorian(hookedHistory{Historian: h, read: func() {
				_ = ns.DeleteNode(n.ID())
				if replace {
					writable(t, ns, "hist_deleted")
				}
			}})
			_, hdr := activatedSession(t, s)
			resp, err := (&AttributeService{srv: s}).HistoryRead(context.Background(), nil, &ua.HistoryReadRequest{RequestHeader: hdr,
				HistoryReadDetails: ua.NewExtensionObject(&ua.ReadRawModifiedDetails{StartTime: base.Add(-time.Hour), EndTime: base.Add(time.Hour), NumValuesPerNode: 1}),
				NodesToRead:        []*ua.HistoryReadValueID{{NodeID: n.ID()}}}, 1)
			require.NoError(t, err)
			res := resp.(*ua.HistoryReadResponse).Results[0]
			require.Equal(t, want, res.StatusCode)
			require.Nil(t, res.HistoryData)
			require.Empty(t, res.ContinuationPoint)
		})
		t.Run("events", func(t *testing.T) {
			s, h, _ := auditTestServer(t, WithAccessController(&hookController{}))
			ns, _ := addTestNamespace(s)
			obj := ns.AddNode(NewFolderNode(ua.NewStringNodeID(ns.ID(), "hist_notifier"), "hist_notifier"))
			require.NoError(t, s.EnableEventHistory(obj.ID(), EventHistoryOptions{}))
			h.EnableEvents(obj.ID(), 100)
			for i := range 3 {
				s.recordEventHistory(s.modelJournal().position()+1, obj.ID(), &BaseEvent{EventType: ua.NewNumericNodeID(0, id.BaseEventType), SourceNode: obj.ID(),
					Message: ua.NewLocalizedText("e"), Severity: uint16(i + 1), Time: time.Now()})
			}
			s.SetHistorian(hookedHistory{Historian: h, read: func() {
				_ = ns.DeleteNode(obj.ID())
				if replace {
					ns.AddNode(NewFolderNode(ua.NewStringNodeID(ns.ID(), "hist_notifier"), "hist_notifier"))
				}
			}})
			sess, hdr := activatedSession(t, s)
			sess.setRoles(adminRoles())
			resp, err := (&AttributeService{srv: s}).HistoryRead(context.Background(), nil, &ua.HistoryReadRequest{RequestHeader: hdr,
				HistoryReadDetails: ua.NewExtensionObject(&ua.ReadEventDetails{StartTime: time.Now().Add(-time.Hour), EndTime: time.Now().Add(time.Hour), NumValuesPerNode: 1,
					Filter: ua.NewEventFilter().Select("Message").Build()}),
				NodesToRead: []*ua.HistoryReadValueID{{NodeID: obj.ID()}}}, 1)
			require.NoError(t, err)
			res := resp.(*ua.HistoryReadResponse).Results[0]
			require.Equal(t, want, res.StatusCode)
			require.Nil(t, res.HistoryData)
			require.Empty(t, res.ContinuationPoint)
		})
	}
}

// TestHistoryUpdateOfNodeDeletedWhileRead: an update of the history of a
// Variable, or of the events of a notifier, that is deleted while the values
// it replaces are read for the audit changes nothing and is
// Bad_NodeIdUnknown (Part 4 §5.11.5.4); Bad_UserAccessDenied when another
// Node took its NodeId.
func TestHistoryUpdateOfNodeDeletedWhileRead(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, replace := range []bool{false, true} {
		want := ua.StatusBadNodeIDUnknown
		if replace {
			want = ua.StatusBadUserAccessDenied
		}
		t.Run("data", func(t *testing.T) {
			s, h, _ := auditTestServer(t, WithAccessController(&hookController{}))
			ns, _ := addTestNamespace(s)
			add := func() *Node {
				n := ns.AddNewVariableStringNode("upd_deleted", float64(0))
				lvl := byte(ua.AccessLevelTypeCurrentRead | ua.AccessLevelTypeHistoryRead | ua.AccessLevelTypeHistoryWrite)
				require.NoError(t, n.SetAttribute(ua.AttributeIDAccessLevel, DataValueFromValue(lvl)))
				require.NoError(t, n.SetAttribute(ua.AttributeIDUserAccessLevel, DataValueFromValue(lvl)))
				return n
			}
			n := add()
			h.EnableNode(n.ID(), 100)
			for i := range 3 {
				h.RecordValue(n.ID(), sample(base.Add(time.Duration(i)*time.Second), float64(i)))
			}
			s.SetHistorian(hookedHistory{Historian: h, read: func() {
				if s.Node(n.ID()) == n {
					_ = ns.DeleteNode(n.ID())
					if replace {
						add()
					}
				}
			}})
			res := auditHistoryUpdateCall(t, &AttributeService{srv: s}, &ua.DeleteRawModifiedDetails{NodeID: n.ID(), StartTime: base, EndTime: base.Add(time.Hour)})
			require.Equal(t, want, res[0].StatusCode)
			got, err := h.ReadRaw(n.ID(), base.Add(-time.Hour), base.Add(time.Hour), 0, false, nil)
			require.NoError(t, err)
			require.Len(t, got.HistoryData.Value.(*ua.HistoryData).DataValues, 3, "nothing deleted")
		})
		t.Run("events", func(t *testing.T) {
			s, h, _ := auditTestServer(t, WithAccessController(&hookController{}))
			ns, _ := addTestNamespace(s)
			nid := ua.NewStringNodeID(ns.ID(), "upd_notifier")
			obj := ns.AddNode(NewFolderNode(nid, "upd_notifier"))
			require.NoError(t, s.EnableEventHistory(nid, EventHistoryOptions{Writable: true}))
			h.EnableEvents(nid, 100)
			filter := ua.NewEventFilter().Select("EventId", "EventType", "Time", "Message", "Severity", "ReceiveTime").Build()
			row := func(text string) []*ua.HistoryEventFieldList {
				return []*ua.HistoryEventFieldList{{EventFields: []*ua.Variant{
					ua.MustVariant([]byte{1, 2, 3}), ua.MustVariant(ua.NewNumericNodeID(0, id.BaseEventType)), ua.MustVariant(time.Now()),
					ua.MustVariant(ua.NewLocalizedText(text)), ua.MustVariant(uint16(1)), ua.MustVariant(time.Now()),
				}}}
			}
			svc := &AttributeService{srv: s}
			res := auditHistoryUpdateCall(t, svc, &ua.UpdateEventDetails{NodeID: nid, PerformInsertReplace: ua.PerformUpdateTypeInsert, Filter: filter, EventData: row("inserted")})
			require.Equal(t, ua.StatusOK, res[0].StatusCode)
			require.Equal(t, []ua.StatusCode{ua.StatusGoodEntryInserted}, res[0].OperationResults)
			s.SetHistorian(hookedHistory{Historian: h, read: func() {
				if s.Node(nid) == obj {
					_ = ns.DeleteNode(nid)
					if replace {
						ns.AddNode(NewFolderNode(nid, "upd_notifier"))
					}
				}
			}})
			res = auditHistoryUpdateCall(t, svc, &ua.UpdateEventDetails{NodeID: nid, PerformInsertReplace: ua.PerformUpdateTypeReplace, Filter: filter, EventData: row("replaced")})
			require.Equal(t, want, res[0].StatusCode)
		})
	}
}

// deletingReader allows everything; its CheckRead calls read, if set.
type deletingReader struct {
	DefaultAccessController
	read func(*ua.NodeID)
}

func (c *deletingReader) CheckRead(_ context.Context, _ *Session, n *ua.NodeID) ua.StatusCode {
	if c.read != nil {
		c.read(n)
	}
	return ua.StatusOK
}

// TestMonitoredItemOfNodeDeletedWhileDecided: the access of a data item whose
// Node is deleted while the AccessController is asked about it is
// Bad_NodeIdUnknown, which its sample reports; Bad_UserAccessDenied when
// another Node took its NodeId.
func TestMonitoredItemOfNodeDeletedWhileDecided(t *testing.T) {
	f := newSamplerFixture(t)
	ac := &deletingReader{}
	f.srv.cfg.accessController = ac
	f.sub.Session = f.srv.sb.NewSession()
	for _, tc := range []struct {
		name    string
		replace bool
		want    ua.StatusCode
	}{
		{"deleted", false, ua.StatusBadNodeIDUnknown},
		{"replaced", true, ua.StatusBadUserAccessDenied},
	} {
		n := f.ns.AddNewVariableStringNode("mi_"+tc.name, int32(1))
		item := f.add(1, n.ID(), nil)
		ac.read = on(n.ID(), func() {
			if f.ns.Node(n.ID()) == n {
				_ = f.ns.DeleteNode(n.ID())
				if tc.replace {
					f.ns.AddNewVariableStringNode("mi_"+tc.name, int32(2))
				}
			}
		})
		require.Equal(t, tc.want, f.svc.itemAccess(item, accessOnPublish), tc.name)
		require.Equal(t, ua.StatusOK, f.svc.itemAccess(item, accessOnPublish), "%s: decided again, about what is there now", tc.name)
	}
	ac.read = nil
}

// deletingGuard allows everything; when it is asked about the NodeId of
// victim it deletes the Node from ns, once.
type deletingGuard struct {
	ns     *NodeNameSpace
	victim *ua.NodeID
	done   bool
}

func (g *deletingGuard) CheckWrite(_ context.Context, _ *Session, n *ua.NodeID) ua.StatusCode {
	if !g.done && n.Equal(g.victim) {
		g.done = true
		_ = g.ns.DeleteNode(n)
	}
	return ua.StatusOK
}

func (g *deletingGuard) CheckCall(context.Context, *Session, *ua.NodeID, *ua.NodeID) ua.StatusCode {
	return ua.StatusOK
}

// TestNodeManagementOfNodeDeletedWhileDecided: a node management operation
// whose node is deleted while the OperationGuards are asked has the status of
// the service for a node that does not exist (Part 4 §5.8.2.4 to §5.8.5.4),
// and changes nothing.
func TestNodeManagementOfNodeDeletedWhileDecided(t *testing.T) {
	setup := func(t *testing.T) (*Server, *NodeNameSpace, *ua.RequestHeader, *Node, *Node, *deletingGuard) {
		t.Helper()
		s, ns, sess, hdr, _ := decisionServer(t, nil, EnableNodeManagement())
		sess.setRoles(adminRoles())
		src := ns.AddNewVariableStringNode("nm_src", int32(0))
		dst := ns.AddNewVariableStringNode("nm_dst", int32(0))
		g := &deletingGuard{ns: ns}
		s.AddGuard(g)
		return s, ns, hdr, src, dst, g
	}
	organizes := ua.NewNumericNodeID(0, id.Organizes)
	t.Run("AddNodes parent", func(t *testing.T) {
		s, ns, hdr, _, _, g := setup(t)
		parent := ns.AddNode(NewFolderNode(ua.NewStringNodeID(ns.ID(), "nm_parent"), "nm_parent"))
		g.victim = parent.ID()
		added := ua.NewStringNodeID(ns.ID(), "nm_added")
		resp := s.serve(context.Background(), nil, 1, &ua.AddNodesRequest{RequestHeader: hdr, NodesToAdd: []*ua.AddNodesItem{{
			ParentNodeID: ua.NewExpandedNodeID(parent.ID(), "", 0), ReferenceTypeID: organizes,
			RequestedNewNodeID: ua.NewExpandedNodeID(added, "", 0), BrowseName: &ua.QualifiedName{NamespaceIndex: ns.ID(), Name: "nm_added"},
			NodeClass: ua.NodeClassObject, NodeAttributes: ua.NewExtensionObject(nil),
			TypeDefinition: ua.NewExpandedNodeID(ua.NewNumericNodeID(0, id.FolderType), "", 0)}}}).(*ua.AddNodesResponse)
		require.True(t, g.done)
		require.Equal(t, ua.StatusBadParentNodeIDInvalid, resp.Results[0].StatusCode)
		require.Nil(t, s.Node(added))
	})
	for _, tc := range []struct {
		name   string
		source bool
		want   ua.StatusCode
	}{
		{"source", true, ua.StatusBadSourceNodeIDInvalid},
		{"target", false, ua.StatusBadTargetNodeIDInvalid},
	} {
		t.Run("AddReferences "+tc.name, func(t *testing.T) {
			s, _, hdr, src, dst, g := setup(t)
			g.victim = dst.ID()
			if tc.source {
				g.victim = src.ID()
			}
			resp := s.serve(context.Background(), nil, 1, &ua.AddReferencesRequest{RequestHeader: hdr, ReferencesToAdd: []*ua.AddReferencesItem{{
				SourceNodeID: src.ID(), ReferenceTypeID: organizes, IsForward: true, TargetNodeID: ua.NewExpandedNodeID(dst.ID(), "", 0),
				TargetNodeClass: ua.NodeClassVariable}}}).(*ua.AddReferencesResponse)
			require.True(t, g.done)
			require.Equal(t, tc.want, resp.Results[0])
		})
		t.Run("DeleteReferences "+tc.name, func(t *testing.T) {
			s, _, hdr, src, dst, g := setup(t)
			src.AddRef(dst, id.Organizes, true)
			g.victim = dst.ID()
			if tc.source {
				g.victim = src.ID()
			}
			resp := s.serve(context.Background(), nil, 1, &ua.DeleteReferencesRequest{RequestHeader: hdr, ReferencesToDelete: []*ua.DeleteReferencesItem{{
				SourceNodeID: src.ID(), ReferenceTypeID: organizes, IsForward: true, TargetNodeID: ua.NewExpandedNodeID(dst.ID(), "", 0),
				DeleteBidirectional: true}}}).(*ua.DeleteReferencesResponse)
			require.True(t, g.done)
			require.Equal(t, tc.want, resp.Results[0])
		})
	}
	t.Run("DeleteNodes", func(t *testing.T) {
		s, _, hdr, src, _, g := setup(t)
		g.victim = src.ID()
		resp := s.serve(context.Background(), nil, 1, &ua.DeleteNodesRequest{RequestHeader: hdr, NodesToDelete: []*ua.DeleteNodesItem{{NodeID: src.ID()}}}).(*ua.DeleteNodesResponse)
		require.True(t, g.done)
		require.Equal(t, ua.StatusBadNodeIDUnknown, resp.Results[0])
	})
	t.Run("DeleteNodes target reference end", func(t *testing.T) {
		// The other end of a Reference to the deleted node is deleted while
		// its end is decided about: no end is left, the deletion is Good.
		s, _, hdr, src, dst, g := setup(t)
		src.AddRef(dst, id.Organizes, true)
		dst.AddRef(src, id.Organizes, false)
		g.victim = src.ID()
		resp := s.serve(context.Background(), nil, 1, &ua.DeleteNodesRequest{RequestHeader: hdr, NodesToDelete: []*ua.DeleteNodesItem{{NodeID: dst.ID(), DeleteTargetReferences: true}}}).(*ua.DeleteNodesResponse)
		require.True(t, g.done)
		require.Equal(t, ua.StatusOK, resp.Results[0])
		require.Nil(t, s.Node(dst.ID()))
	})
}

// TestQueryOfNodeDeleted: the value of a Query candidate that was deleted
// before, or while, it is read is Bad_NodeIdUnknown.
func TestQueryOfNodeDeleted(t *testing.T) {
	ac := &hookController{}
	s, ns, sess, _, _ := decisionServer(t, ac, WithQuery(true))
	svc := &QueryService{srv: s}
	scope := &queryScope{ctx: context.Background(), sess: sess}
	before := ns.AddNewVariableStringNode("q_deleted_before", int32(1))
	require.Equal(t, ua.StatusGood, ns.DeleteNode(before.ID()))
	v := svc.readDataDescription(scope, before, &ua.QueryDataDescription{AttributeID: ua.AttributeIDValue})
	require.Equal(t, ua.StatusBadNodeIDUnknown, v.Value())

	during := ns.AddNewVariableStringNode("q_deleted_during", int32(1))
	ac.read = on(during.ID(), func() { _ = ns.DeleteNode(during.ID()) })
	v = svc.readDataDescription(scope, during, &ua.QueryDataDescription{AttributeID: ua.AttributeIDValue})
	require.Equal(t, ua.StatusBadNodeIDUnknown, v.Value())
	ac.read = nil
}

// TestBrowseNextOfNodeDeleted: BrowseNext of a Node that was deleted since
// the Browse is Bad_NodeIdUnknown.
func TestBrowseNextOfNodeDeleted(t *testing.T) {
	ac := &hookController{}
	s, ns, _, hdr, _ := decisionServer(t, ac)
	parent := ns.AddNewVariableStringNode("bn_parent", int32(0))
	for _, name := range []string{"bn_c1", "bn_c2"} {
		parent.AddRef(ns.AddNewVariableStringNode(name, int32(0)), id.HasComponent, true)
	}
	resp := s.serve(context.Background(), nil, 1, &ua.BrowseRequest{RequestHeader: hdr, RequestedMaxReferencesPerNode: 1,
		NodesToBrowse: []*ua.BrowseDescription{browseOf(parent.ID())}}).(*ua.BrowseResponse)
	require.NotEmpty(t, resp.Results[0].ContinuationPoint)
	ac.browse = on(parent.ID(), func() { _ = ns.DeleteNode(parent.ID()) })
	next := s.serve(context.Background(), nil, 1, &ua.BrowseNextRequest{RequestHeader: hdr,
		ContinuationPoints: [][]byte{resp.Results[0].ContinuationPoint}}).(*ua.BrowseNextResponse)
	require.Equal(t, ua.StatusBadNodeIDUnknown, next.Results[0].StatusCode)
	require.Empty(t, next.Results[0].References)
	ac.browse = nil
}

// callHook is a hookController whose CheckCall calls call, if set.
type callHook struct {
	hookController
	call func(m *ua.NodeID)
}

func (c *callHook) CheckCall(_ context.Context, _ *Session, m *ua.NodeID) ua.StatusCode {
	if c.call != nil {
		c.call(m)
	}
	return ua.StatusOK
}

// TestBrowseAndCallOfAddedNodes: Browse, TranslateBrowsePathsToNodeIds and
// Call of a Node that does not exist are refused before the AccessController
// is asked (Bad_NodeIdUnknown, Bad_MethodInvalid), so no decision about no
// Node lets one added later through; a target of a Browse that is added while
// it is decided about is decided about again, and seen.
func TestBrowseAndCallOfAddedNodes(t *testing.T) {
	ac := &callHook{}
	s, ns, _, hdr, _ := decisionServer(t, ac)
	asked := false
	ac.browse = func(*ua.NodeID) { asked = true }
	ac.call = func(*ua.NodeID) { asked = true }

	absent := ua.NewStringNodeID(ns.ID(), "absent")
	resp := s.serve(context.Background(), nil, 1, &ua.BrowseRequest{RequestHeader: hdr, NodesToBrowse: []*ua.BrowseDescription{browseOf(absent)}}).(*ua.BrowseResponse)
	require.Equal(t, ua.StatusBadNodeIDUnknown, resp.Results[0].StatusCode)
	tr := s.serve(context.Background(), nil, 1, &ua.TranslateBrowsePathsToNodeIDsRequest{RequestHeader: hdr, BrowsePaths: []*ua.BrowsePath{{StartingNode: absent,
		RelativePath: &ua.RelativePath{Elements: []*ua.RelativePathElement{{ReferenceTypeID: ua.NewNumericNodeID(0, id.HierarchicalReferences), IncludeSubtypes: true,
			TargetName: &ua.QualifiedName{NamespaceIndex: ns.ID(), Name: "leaf"}}}}}}}).(*ua.TranslateBrowsePathsToNodeIDsResponse)
	require.Equal(t, ua.StatusBadNodeIDUnknown, tr.Results[0].StatusCode)
	cr := s.serve(context.Background(), nil, 1, &ua.CallRequest{RequestHeader: hdr, MethodsToCall: []*ua.CallMethodRequest{{ObjectID: ns.Objects().ID(), MethodID: absent}}}).(*ua.CallResponse)
	require.Equal(t, ua.StatusBadMethodInvalid, cr.Results[0].StatusCode)
	require.False(t, asked, "the AccessController is not asked about a Node that does not exist")

	parent := ns.AddNewVariableStringNode("added_parent", int32(0))
	tid := ua.NewStringNodeID(ns.ID(), "added_target")
	parent.AddRef(NewVariableNode(tid, "added_target", int32(0)), id.HasComponent, true)
	added := false
	ac.browse = on(tid, func() {
		if !added {
			added = true
			ns.AddNewVariableStringNode("added_target", int32(0))
		}
	})
	resp = s.serve(context.Background(), nil, 1, &ua.BrowseRequest{RequestHeader: hdr, NodesToBrowse: []*ua.BrowseDescription{browseOf(parent.ID())}}).(*ua.BrowseResponse)
	require.True(t, added)
	require.Equal(t, ua.StatusOK, resp.Results[0].StatusCode)
	// The decision about the target was made while no Node had its NodeId:
	// the Node added meanwhile is not shown, and the decision is not made
	// again.
	require.Empty(t, resp.Results[0].References)
	added = true
	resp = s.serve(context.Background(), nil, 1, &ua.BrowseRequest{RequestHeader: hdr, NodesToBrowse: []*ua.BrowseDescription{browseOf(parent.ID())}}).(*ua.BrowseResponse)
	require.Len(t, resp.Results[0].References, 1)
	require.True(t, resp.Results[0].References[0].NodeID.NodeID.Equal(tid))
	ac.browse, ac.call = nil, nil
}
