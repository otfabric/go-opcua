// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/channelsec"
	"github.com/otfabric/go-opcua/ua"
)

// Decisions that a change overtakes every time they are made, or once: the
// operation is decided again at most maxRedecisions times and then refused,
// and what it read is not returned.

// hookController allows everything and calls the hook of a check, if any.
type hookController struct {
	DefaultAccessController
	browse, read, write func(*ua.NodeID)
	events              func(*Session)
}

func (c *hookController) CheckBrowse(_ context.Context, _ *Session, n *ua.NodeID) ua.StatusCode {
	if c.browse != nil {
		c.browse(n)
	}
	return ua.StatusOK
}

func (c *hookController) CheckRead(_ context.Context, _ *Session, n *ua.NodeID) ua.StatusCode {
	if c.read != nil {
		c.read(n)
	}
	return ua.StatusOK
}

func (c *hookController) CheckWrite(_ context.Context, _ *Session, n *ua.NodeID) ua.StatusCode {
	if c.write != nil {
		c.write(n)
	}
	return ua.StatusOK
}

func (c *hookController) CheckReceiveEventsFrom(_ context.Context, sess *Session, _, _ *ua.NodeID) ua.StatusCode {
	if c.events != nil {
		c.events(sess)
	}
	return ua.StatusOK
}

// hookLog calls fn for each record with the message msg.
type hookLog struct {
	msg string
	fn  func()
}

func (h *hookLog) Enabled(context.Context, slog.Level) bool { return true }
func (h *hookLog) WithAttrs([]slog.Attr) slog.Handler       { return h }
func (h *hookLog) WithGroup(string) slog.Handler            { return h }
func (h *hookLog) Handle(_ context.Context, r slog.Record) error {
	if r.Message == h.msg && h.fn != nil {
		h.fn()
	}
	return nil
}

// on returns a hook that calls fn for the NodeId nid.
func on(nid *ua.NodeID, fn func()) func(*ua.NodeID) {
	return func(n *ua.NodeID) {
		if n.Equal(nid) {
			fn()
		}
	}
}

func browseOf(nid *ua.NodeID) *ua.BrowseDescription {
	return &ua.BrowseDescription{NodeID: nid, BrowseDirection: ua.BrowseDirectionForward, IncludeSubtypes: true,
		ReferenceTypeID: ua.NewNumericNodeID(0, id.HierarchicalReferences), ResultMask: uint32(ua.BrowseResultMaskAll)}
}

func TestBrowseOvertaken(t *testing.T) {
	t.Run("read", func(t *testing.T) {
		var s *Server
		log := &hookLog{msg: "browse request", fn: func() { s.permissionsChanged() }}
		s, ns, _, hdr, _ := decisionServer(t, nil, WithSlogLogger(slog.New(log)))
		resp := s.serve(context.Background(), nil, 1, &ua.BrowseRequest{RequestHeader: hdr, NodesToBrowse: []*ua.BrowseDescription{browseOf(ns.Objects().ID())}}).(*ua.BrowseResponse)
		require.Equal(t, ua.StatusBadUserAccessDenied, resp.Results[0].StatusCode)
		require.Empty(t, resp.Results[0].References)
	})
	t.Run("target", func(t *testing.T) {
		ac := &hookController{}
		s, ns, _, hdr, _ := decisionServer(t, ac)
		target := ns.AddNewVariableStringNode("overtaken", int32(0))
		ns.Objects().AddRef(target, id.HasComponent, true)
		ac.browse = on(target.ID(), s.permissionsChanged)
		resp := s.serve(context.Background(), nil, 1, &ua.BrowseRequest{RequestHeader: hdr, NodesToBrowse: []*ua.BrowseDescription{browseOf(ns.Objects().ID())}}).(*ua.BrowseResponse)
		require.Equal(t, ua.StatusOK, resp.Results[0].StatusCode)
		require.NotEmpty(t, resp.Results[0].References)
		for _, r := range resp.Results[0].References {
			require.False(t, r.NodeID.NodeID.Equal(target.ID()), "the target whose decision was overtaken")
		}
	})
}

func TestBrowseNextOtherNode(t *testing.T) {
	s, ns, _, hdr, _ := decisionServer(t, nil)
	parent := ns.AddNewVariableStringNode("parent", int32(0))
	for _, name := range []string{"c1", "c2"} {
		parent.AddRef(ns.AddNewVariableStringNode(name, int32(0)), id.HasComponent, true)
	}
	resp := s.serve(context.Background(), nil, 1, &ua.BrowseRequest{RequestHeader: hdr, RequestedMaxReferencesPerNode: 1,
		NodesToBrowse: []*ua.BrowseDescription{browseOf(parent.ID())}}).(*ua.BrowseResponse)
	require.NotEmpty(t, resp.Results[0].ContinuationPoint)
	// Another Node, that the session may browse as well, takes the NodeId.
	ns.AddNewVariableStringNode("parent", int32(1))
	next := s.serve(context.Background(), nil, 1, &ua.BrowseNextRequest{RequestHeader: hdr,
		ContinuationPoints: [][]byte{resp.Results[0].ContinuationPoint}}).(*ua.BrowseNextResponse)
	require.Equal(t, ua.StatusBadUserAccessDenied, next.Results[0].StatusCode)
	require.Empty(t, next.Results[0].References)
}

func TestTranslateOvertaken(t *testing.T) {
	path := func(ns *NodeNameSpace, name string) *ua.TranslateBrowsePathsToNodeIDsRequest {
		return &ua.TranslateBrowsePathsToNodeIDsRequest{BrowsePaths: []*ua.BrowsePath{{StartingNode: ns.Objects().ID(),
			RelativePath: &ua.RelativePath{Elements: []*ua.RelativePathElement{{ReferenceTypeID: ua.NewNumericNodeID(0, id.HierarchicalReferences),
				IncludeSubtypes: true, TargetName: &ua.QualifiedName{NamespaceIndex: ns.ID(), Name: name}}}}}}}
	}
	t.Run("every time", func(t *testing.T) {
		ac := &hookController{}
		s, ns, _, hdr, _ := decisionServer(t, ac)
		target := ns.AddNewVariableStringNode("tp_target", int32(0))
		ns.Objects().AddRef(target, id.HasComponent, true)
		ac.browse = on(target.ID(), s.permissionsChanged)
		req := path(ns, "tp_target")
		req.RequestHeader = hdr
		resp := s.serve(context.Background(), nil, 1, req).(*ua.TranslateBrowsePathsToNodeIDsResponse)
		require.Equal(t, ua.StatusBadUserAccessDenied, resp.Results[0].StatusCode)
		require.Empty(t, resp.Results[0].Targets)
	})
	t.Run("replaced", func(t *testing.T) {
		ac := &hookController{}
		s, ns, _, hdr, _ := decisionServer(t, ac)
		target := ns.AddNewVariableStringNode("tp_target", int32(0))
		ns.Objects().AddRef(target, id.HasComponent, true)
		replaced := false
		ac.browse = on(target.ID(), func() {
			if !replaced {
				replaced = true
				ns.AddNewVariableStringNode("tp_target", int32(1))
			}
		})
		req := path(ns, "tp_target")
		req.RequestHeader = hdr
		resp := s.serve(context.Background(), nil, 1, req).(*ua.TranslateBrowsePathsToNodeIDsResponse)
		require.True(t, replaced)
		require.NotEqual(t, ua.StatusGood, resp.Results[0].StatusCode, "not the Node found on the path")
		require.Empty(t, resp.Results[0].Targets)
	})
}

func TestQueryOvertaken(t *testing.T) {
	query := func(hdr *ua.RequestHeader) *ua.QueryFirstRequest {
		return &ua.QueryFirstRequest{RequestHeader: hdr, NodeTypes: []*ua.NodeTypeDescription{{
			TypeDefinitionNode: ua.NewExpandedNodeID(ua.NewNumericNodeID(0, id.BaseDataVariableType), "", 0),
			DataToReturn:       []*ua.QueryDataDescription{{AttributeID: ua.AttributeIDValue}},
		}}}
	}
	valuesOf := func(resp *ua.QueryFirstResponse, nid *ua.NodeID) []*ua.Variant {
		for _, ds := range resp.QueryDataSets {
			if ds.NodeID != nil && ds.NodeID.NodeID.Equal(nid) {
				return ds.Values
			}
		}
		return nil
	}
	t.Run("read", func(t *testing.T) {
		var s *Server
		s, ns, _, hdr, _ := decisionServer(t, nil, WithQuery(true))
		v := ns.AddNode(NewVariableNode(ua.NewStringNodeID(ns.ID(), "q_read"), "q_read", ValueFunc(func() *ua.DataValue {
			s.permissionsChanged()
			return DataValueFromValue(int32(42))
		})))
		ns.Objects().AddRef(v, id.HasComponent, true)
		resp, ok := s.serve(context.Background(), nil, 1, query(hdr)).(*ua.QueryFirstResponse)
		require.True(t, ok)
		got := valuesOf(resp, v.ID())
		require.Len(t, got, 1)
		require.Equal(t, ua.StatusBadUserAccessDenied, got[0].Value())
	})
	t.Run("candidate replaced", func(t *testing.T) {
		ac := &hookController{}
		s, ns, _, hdr, _ := decisionServer(t, ac, WithQuery(true))
		a := ns.AddNewVariableStringNode("q_a", int32(1))
		b := ns.AddNewVariableStringNode("q_b", int32(2))
		ns.Objects().AddRef(a, id.HasComponent, true)
		ns.Objects().AddRef(b, id.HasComponent, true)
		first := true
		ac.read = func(n *ua.NodeID) {
			if !first || (!n.Equal(a.ID()) && !n.Equal(b.ID())) {
				return
			}
			first = false
			other := b
			if n.Equal(b.ID()) {
				other = a
			}
			ns.AddNewVariableStringNode(other.ID().StringID(), int32(99))
		}
		resp, ok := s.serve(context.Background(), nil, 1, query(hdr)).(*ua.QueryFirstResponse)
		require.True(t, ok)
		for _, n := range []*Node{a, b} {
			for _, v := range valuesOf(resp, n.ID()) {
				require.NotEqual(t, int32(99), v.Value(), "the value of the Node that replaced a candidate")
			}
		}
	})
}

// A candidate of a Query whose NodeId is another Node's by the time its
// value is read: the value is not read.
func TestQueryCandidateReplaced(t *testing.T) {
	s, ns, sess, _, _ := decisionServer(t, nil, WithQuery(true))
	old := ns.AddNewVariableStringNode("q_old", int32(1))
	ns.AddNewVariableStringNode("q_old", int32(99))
	svc := &QueryService{srv: s}
	v := svc.readDataDescription(&queryScope{ctx: context.Background(), sess: sess}, old, &ua.QueryDataDescription{AttributeID: ua.AttributeIDValue})
	require.Equal(t, ua.StatusBadUserAccessDenied, v.Value())
}

func TestHistoryReadOvertaken(t *testing.T) {
	t.Run("data", func(t *testing.T) {
		s, h, _ := auditTestServer(t, WithAccessController(&hookController{}))
		svc := &AttributeService{srv: s}
		node := ua.NewStringNodeID(2, "Hist.Overtaken")
		h.EnableNode(node, 100)
		base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		for i := range 3 {
			h.RecordValue(node, sample(base.Add(time.Duration(i)*time.Second), float64(i)))
		}
		s.SetHistorian(hookedHistory{Historian: h, read: s.permissionsChanged})
		_, hdr := activatedSession(t, s)
		resp, err := svc.HistoryRead(context.Background(), nil, &ua.HistoryReadRequest{RequestHeader: hdr,
			HistoryReadDetails: ua.NewExtensionObject(&ua.ReadRawModifiedDetails{StartTime: base.Add(-time.Hour), EndTime: base.Add(time.Hour), NumValuesPerNode: 1}),
			NodesToRead:        []*ua.HistoryReadValueID{{NodeID: node}}}, 1)
		require.NoError(t, err)
		res := resp.(*ua.HistoryReadResponse).Results[0]
		require.Equal(t, ua.StatusBadUserAccessDenied, res.StatusCode)
		require.Empty(t, res.ContinuationPoint)
	})
	t.Run("events", func(t *testing.T) {
		s, h, _ := auditTestServer(t, WithAccessController(&hookController{}))
		svc := &AttributeService{srv: s}
		obj := s.Node(ua.NewNumericNodeID(0, id.Server))
		require.NoError(t, s.EnableEventHistory(obj.ID(), EventHistoryOptions{}))
		h.EnableEvents(obj.ID(), 100)
		for i := range 3 {
			s.recordEventHistory(s.modelJournal().position()+1, obj.ID(), &BaseEvent{EventType: ua.NewNumericNodeID(0, id.BaseEventType), SourceNode: obj.ID(),
				Message: ua.NewLocalizedText("e"), Severity: uint16(i + 1), Time: time.Now()})
		}
		s.SetHistorian(hookedHistory{Historian: h, read: s.permissionsChanged})
		sess, hdr := activatedSession(t, s)
		sess.setRoles(adminRoles())
		resp, err := svc.HistoryRead(context.Background(), nil, &ua.HistoryReadRequest{RequestHeader: hdr,
			HistoryReadDetails: ua.NewExtensionObject(&ua.ReadEventDetails{StartTime: time.Now().Add(-time.Hour), EndTime: time.Now().Add(time.Hour), NumValuesPerNode: 1,
				Filter: ua.NewEventFilter().Select("Message").Build()}),
			NodesToRead: []*ua.HistoryReadValueID{{NodeID: obj.ID()}}}, 1)
		require.NoError(t, err)
		res := resp.(*ua.HistoryReadResponse).Results[0]
		require.Equal(t, ua.StatusBadUserAccessDenied, res.StatusCode)
		require.Empty(t, res.ContinuationPoint)
	})
}

// A Write of an index range whose decision the read of the value overtakes
// writes nothing and audits no earlier value.
func TestWriteIndexRangeOvertaken(t *testing.T) {
	var s *Server
	s, ns, _, hdr, audits := decisionServer(t, nil)
	n := ns.AddNode(NewVariableNode(ua.NewStringNodeID(ns.ID(), "w0"), "w0", ValueFunc(func() *ua.DataValue {
		s.permissionsChanged()
		return DataValueFromValue([]int32{1, 2, 3})
	})))
	require.NoError(t, n.SetAttribute(ua.AttributeIDDataType, DataValueFromValue(ua.NewNumericExpandedNodeID(0, id.Int32))))
	require.NoError(t, n.SetAttribute(ua.AttributeIDValueRank, DataValueFromValue(int32(1))))
	lvl := byte(ua.AccessLevelTypeCurrentRead | ua.AccessLevelTypeCurrentWrite)
	require.NoError(t, n.SetAttribute(ua.AttributeIDAccessLevel, DataValueFromValue(lvl)))
	require.NoError(t, n.SetAttribute(ua.AttributeIDUserAccessLevel, DataValueFromValue(lvl)))
	before := len(audits(0))
	resp := s.serve(context.Background(), nil, 1, &ua.WriteRequest{RequestHeader: hdr, NodesToWrite: []*ua.WriteValue{{NodeID: n.ID(), AttributeID: ua.AttributeIDValue,
		IndexRange: "0", Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant([]int32{9})}}}}).(*ua.WriteResponse)
	require.Equal(t, ua.StatusBadUserAccessDenied, resp.Results[0])
	require.True(t, n.appValue(), "not written")
	for _, ev := range audits(0)[before:] {
		if old, ok := ev.Fields["OldValue"]; ok {
			require.Nil(t, old.Value(), "no earlier value of a write that did not happen")
		}
	}
}

func TestNodeManagementOvertaken(t *testing.T) {
	t.Run("type definition", func(t *testing.T) {
		ac := &hookController{}
		s, ns, _, hdr, _ := decisionServer(t, ac, EnableNodeManagement())
		// Once: the TypeDefinition is decided again and seen; the decision
		// on the parent is overtaken.
		var once sync.Once
		ac.browse = on(ua.NewNumericNodeID(0, id.FolderType), func() { once.Do(s.permissionsChanged) })
		added := ua.NewStringNodeID(ns.ID(), "nm_added")
		resp := s.serve(context.Background(), nil, 1, &ua.AddNodesRequest{RequestHeader: hdr, NodesToAdd: []*ua.AddNodesItem{{
			ParentNodeID: ua.NewExpandedNodeID(ns.Objects().ID(), "", 0), ReferenceTypeID: ua.NewNumericNodeID(0, id.Organizes),
			RequestedNewNodeID: ua.NewExpandedNodeID(added, "", 0), BrowseName: &ua.QualifiedName{NamespaceIndex: ns.ID(), Name: "nm_added"},
			NodeClass: ua.NodeClassObject, NodeAttributes: ua.NewExtensionObject(nil),
			TypeDefinition: ua.NewExpandedNodeID(ua.NewNumericNodeID(0, id.FolderType), "", 0)}}}).(*ua.AddNodesResponse)
		require.Equal(t, ua.StatusBadUserAccessDenied, resp.Results[0].StatusCode)
		require.Nil(t, s.Node(added))
	})
	t.Run("node version", func(t *testing.T) {
		ac := &hookController{}
		s, ns, _, hdr, _ := decisionServer(t, ac, EnableNodeManagement())
		n := ns.AddNewVariableStringNode("nm_versioned", int32(0))
		ns.Objects().AddRef(n, id.HasComponent, true)
		version := ns.AddNewVariableStringNode("nm_versioned.NodeVersion", "1")
		require.NoError(t, version.SetAttribute(ua.AttributeIDBrowseName, DataValueFromValue(&ua.QualifiedName{Name: "NodeVersion"})))
		n.AddRef(version, id.HasProperty, true)
		require.True(t, n.nodeVersionID().Equal(version.ID()))
		// A change of the deleted Node while the NodeVersion is decided about.
		ac.write = on(version.ID(), n.permissionsChanged)
		resp := s.serve(context.Background(), nil, 1, &ua.DeleteNodesRequest{RequestHeader: hdr, NodesToDelete: []*ua.DeleteNodesItem{{NodeID: n.ID()}}}).(*ua.DeleteNodesResponse)
		require.Equal(t, ua.StatusBadUserAccessDenied, resp.Results[0])
		require.Same(t, n, s.Node(n.ID()))
	})
	t.Run("end replaced", func(t *testing.T) {
		f := newEndsFixture(t)
		old := f.mine
		f.srv.Namespaces()[old.ID().Namespace()].(*NodeNameSpace).AddNewVariableStringNode("mine", int32(2))
		st, done := f.svc.checkEnd(context.Background(), nil, nil, old)
		done()
		require.Equal(t, ua.StatusBadUserAccessDenied, st)
	})
	t.Run("end overtaken", func(t *testing.T) {
		f := newEndsFixture(t)
		f.srv.AddGuard(&changingGuard{change: f.srv.permissionsChanged})
		st, done := f.svc.checkEnd(context.Background(), nil, nil, f.mine)
		done()
		require.Equal(t, ua.StatusBadUserAccessDenied, st)
	})
}

// changingGuard allows everything and calls change when it is asked.
type changingGuard struct{ change func() }

func (g *changingGuard) CheckWrite(context.Context, *Session, *ua.NodeID) ua.StatusCode {
	g.change()
	return ua.StatusOK
}

func (g *changingGuard) CheckCall(context.Context, *Session, *ua.NodeID, *ua.NodeID) ua.StatusCode {
	g.change()
	return ua.StatusOK
}

func TestReceiveEventOvertaken(t *testing.T) {
	ac := &hookController{}
	s, _, sess, _, _ := decisionServer(t, ac)
	src := ua.NewNumericNodeID(0, id.Server)
	typ := ua.NewNumericNodeID(0, id.BaseEventType)
	ac.events = func(*Session) { s.permissionsChanged() }
	require.False(t, s.mayReceiveEvent(context.Background(), sess, channelsec.Security{}, typ, src, false), "overtaken every time")
	ac.events = func(*Session) { _ = s.sb.Close(sess.AuthTokenID) }
	require.False(t, s.mayReceiveEvent(context.Background(), sess, channelsec.Security{}, typ, src, false), "the session was closed")
}

// An event of a queue is sent only while the decision about it holds: one
// that a change overtakes while the values of the event are decided about is
// decided again, and not sent when that happens every time or when the session
// is closed meanwhile.
func TestEventSendableOvertaken(t *testing.T) {
	f := newSamplerFixture(t)
	ac := &hookController{}
	f.srv.cfg.accessController = ac
	f.sub.Session = f.srv.sb.NewSession()
	f.sub.Session.setRoles(adminRoles())
	server := ua.NewNumericNodeID(0, id.Server)
	item := f.add(1, server, func(mi *MonitoredItem) {
		mi.isEvent = true
		mi.Req.ItemToMonitor.AttributeID = ua.AttributeIDEventNotifier
	})
	status := ua.NewNumericNodeID(0, id.ServerServerStatus)
	ev := &BaseEvent{EventType: ua.NewNumericNodeID(0, id.BaseEventType), SourceNode: server,
		values: &auditValues{node: status, attrs: []ua.AttributeID{ua.AttributeIDValue}}}
	send, values := f.srv.eventSendable(item, ev)
	require.True(t, send)
	require.True(t, values)

	var once sync.Once
	ac.read = on(status, func() { once.Do(f.srv.permissionsChanged) })
	send, _ = f.srv.eventSendable(item, ev)
	require.True(t, send, "decided again")

	ac.read = on(status, f.srv.permissionsChanged)
	send, _ = f.srv.eventSendable(item, ev)
	require.False(t, send, "overtaken every time")

	ac.read = on(status, func() { _ = f.srv.sb.Close(f.sub.Session.AuthTokenID) })
	send, _ = f.srv.eventSendable(item, ev)
	require.False(t, send, "the session was closed")
}
