// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
)

// decisionController is an AccessController whose answers a test sets, and
// that runs hook (if set) before it answers.
type decisionController struct {
	DefaultAccessController
	read, write, browse, call ua.StatusCode
	hook                      func(ctx context.Context, sess *Session)
	asked                     int
}

func (c *decisionController) answer(ctx context.Context, sess *Session, st ua.StatusCode) ua.StatusCode {
	c.asked++
	if c.hook != nil {
		c.hook(ctx, sess)
	}
	return st
}

func (c *decisionController) CheckRead(ctx context.Context, sess *Session, _ *ua.NodeID) ua.StatusCode {
	return c.answer(ctx, sess, c.read)
}

func (c *decisionController) CheckWrite(ctx context.Context, sess *Session, _ *ua.NodeID) ua.StatusCode {
	return c.answer(ctx, sess, c.write)
}

func (c *decisionController) CheckBrowse(ctx context.Context, sess *Session, _ *ua.NodeID) ua.StatusCode {
	return c.answer(ctx, sess, c.browse)
}

func (c *decisionController) CheckCall(ctx context.Context, sess *Session, _ *ua.NodeID) ua.StatusCode {
	return c.answer(ctx, sess, c.call)
}

// decisionServer is a server with the AccessController ac (none: nil), the
// namespace of addTestNamespace, auditing and an activated session.
func decisionServer(t *testing.T, ac AccessController, opts ...Option) (*Server, *NodeNameSpace, *session, *ua.RequestHeader, func(uint32) []*HistoricalEvent) {
	t.Helper()
	s := newTestServer()
	for _, o := range opts {
		require.NoError(t, o(s.cfg))
	}
	if s.metrics == nil {
		s.metrics = newMetricsLane(s.cfg.metrics)
		cleanup.Register(t, func() { _ = s.metrics.Close(context.Background()) })
	}
	if ac != nil {
		s.cfg.accessController = ac
	}
	if s.cfg.accessController == nil {
		s.cfg.accessController = DefaultAccessController{}
	}
	reinitHandlers(t, s)
	_, audits := auditHistory(t, s)
	ns, _ := addTestNamespace(s)
	sess, hdr := activatedSession(t, s)
	return s, ns, sess, hdr, audits
}

// restrictedNodes adds a Variable that needs an encrypted channel, one whose
// AccessLevel has no bit, and one whose WriteMask has none.
func restrictedNodes(ns *NodeNameSpace) (enc, level, mask *Node) {
	enc = ns.AddNewVariableStringNode("dec_enc", int32(1))
	_ = enc.SetAttribute(ua.AttributeIDAccessRestrictions, DataValueFromValue(uint16(ua.AccessRestrictionTypeEncryptionRequired|ua.AccessRestrictionTypeApplyRestrictionsToBrowse)))
	level = ns.AddNewVariableStringNode("dec_level", int32(1))
	_ = level.SetAttribute(ua.AttributeIDAccessLevel, DataValueFromValue(byte(0)))
	mask = ns.AddNewVariableStringNode("dec_mask", int32(1))
	_ = mask.SetAttribute(ua.AttributeIDWriteMask, DataValueFromValue(uint32(0)))
	return enc, level, mask
}

// TestDecisionPrecedenceRead: a refusal of the AccessController does not replace
// the codes the specification gives every user (OPC 10000-4 §5.11.2.4), and the
// controller is not asked about a Read the server refuses anyway.
func TestDecisionPrecedenceRead(t *testing.T) {
	ac := &decisionController{read: ua.StatusBadUserAccessDenied}
	s, ns, _, hdr, _ := decisionServer(t, ac)
	enc, level, _ := restrictedNodes(ns)
	req := &ua.ReadRequest{RequestHeader: hdr, NodesToRead: []*ua.ReadValueID{
		{NodeID: enc.ID(), AttributeID: ua.AttributeIDValue},
		{NodeID: level.ID(), AttributeID: ua.AttributeIDValue},
		{NodeID: ua.NewStringNodeID(ns.ID(), "nosuch"), AttributeID: ua.AttributeIDValue},
		{NodeID: ua.NewStringNodeID(99, "nosuch"), AttributeID: ua.AttributeIDValue},
		{NodeID: level.ID(), AttributeID: ua.AttributeIDDisplayName},
		{NodeID: ua.NewStringNodeID(ns.ID(), "rw_int32"), AttributeID: ua.AttributeIDValue},
	}}
	resp := s.serve(context.Background(), nil, 1, req).(*ua.ReadResponse)
	got := make([]ua.StatusCode, len(resp.Results))
	for i, r := range resp.Results {
		got[i] = r.Status
	}
	require.Equal(t, []ua.StatusCode{
		ua.StatusBadSecurityModeInsufficient, ua.StatusBadNotReadable, ua.StatusBadNodeIDUnknown, ua.StatusBadNodeIDUnknown,
		ua.StatusBadUserAccessDenied, ua.StatusBadUserAccessDenied,
	}, got)
	require.Equal(t, 2, ac.asked, "asked only for the two operations the server allows")
}

// TestDecisionPrecedenceWrite: the same for Write, with the WriteMask of an
// Attribute other than the Value, and the audit event of a refused Write.
func TestDecisionPrecedenceWrite(t *testing.T) {
	ac := &decisionController{write: ua.StatusBadUserAccessDenied}
	s, ns, _, hdr, audits := decisionServer(t, ac)
	enc, level, mask := restrictedNodes(ns)
	val := &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(int32(7))}
	name := &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(ua.NewLocalizedText("x"))}
	req := &ua.WriteRequest{RequestHeader: hdr, NodesToWrite: []*ua.WriteValue{
		{NodeID: enc.ID(), AttributeID: ua.AttributeIDValue, Value: val},
		{NodeID: level.ID(), AttributeID: ua.AttributeIDValue, Value: val},
		{NodeID: mask.ID(), AttributeID: ua.AttributeIDDisplayName, Value: name},
		{NodeID: mask.ID(), AttributeID: ua.AttributeIDNodeClass, Value: val},
		{NodeID: mask.ID(), AttributeID: ua.AttributeID(9999), Value: val},
		{NodeID: ua.NewStringNodeID(ns.ID(), "nosuch"), AttributeID: ua.AttributeIDValue, Value: val},
		{NodeID: ua.NewStringNodeID(ns.ID(), "rw_int32"), AttributeID: ua.AttributeIDValue, Value: val},
	}}
	resp := s.serve(context.Background(), nil, 1, req).(*ua.WriteResponse)
	require.Equal(t, []ua.StatusCode{
		ua.StatusBadSecurityModeInsufficient, ua.StatusBadNotWritable, ua.StatusBadNotWritable, ua.StatusBadNotWritable,
		ua.StatusBadAttributeIDInvalid, ua.StatusBadNodeIDUnknown, ua.StatusBadUserAccessDenied,
	}, resp.Results)
	require.Equal(t, 1, ac.asked)
	for _, ev := range audits(id.AuditWriteUpdateEventType) {
		require.Equal(t, false, ev.field("Status"))
	}
}

// refusingGuard refuses every change with st.
type refusingGuard struct{ st ua.StatusCode }

func (g refusingGuard) CheckWrite(context.Context, *Session, *ua.NodeID) ua.StatusCode { return g.st }
func (g refusingGuard) CheckCall(context.Context, *Session, *ua.NodeID, *ua.NodeID) ua.StatusCode {
	return g.st
}

// TestDecisionPrecedenceGuard: a Guard is a decision point of the application
// too: Bad_NotWritable stays without an AccessController, and a Guard that
// answers a Good code other than StatusOK refuses.
func TestDecisionPrecedenceGuard(t *testing.T) {
	for _, st := range []ua.StatusCode{ua.StatusBadLocked, ua.StatusGoodNoData} {
		s, ns, _, hdr, _ := decisionServer(t, nil)
		s.AddGuard(refusingGuard{st})
		_, level, _ := restrictedNodes(ns)
		val := &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(int32(7))}
		rw := ua.NewStringNodeID(ns.ID(), "rw_int32")
		resp := s.serve(context.Background(), nil, 1, &ua.WriteRequest{RequestHeader: hdr, NodesToWrite: []*ua.WriteValue{
			{NodeID: level.ID(), AttributeID: ua.AttributeIDValue, Value: val},
			{NodeID: rw, AttributeID: ua.AttributeIDValue, Value: val},
		}}).(*ua.WriteResponse)
		want := st
		if !isBad(st) {
			want = ua.StatusBadUserAccessDenied
		}
		require.Equal(t, []ua.StatusCode{ua.StatusBadNotWritable, want}, resp.Results)
		v, _ := s.Node(rw).Attribute(ua.AttributeIDValue)
		require.Equal(t, int32(42), v.Value.Value.Value())
	}
}

// TestDecisionNotBadRefuses: an answer of the AccessController that is neither
// StatusOK nor Bad refuses the operation with Bad_UserAccessDenied; it is not
// carried out, and its audit event says so.
func TestDecisionNotBadRefuses(t *testing.T) {
	for _, st := range []ua.StatusCode{ua.StatusGoodNoData, ua.StatusUncertain, ua.StatusGoodCompletesAsynchronously} {
		ac := &decisionController{read: st, write: st, browse: st}
		s, ns, _, hdr, audits := decisionServer(t, ac)
		rw := ua.NewStringNodeID(ns.ID(), "rw_int32")
		w := s.serve(context.Background(), nil, 1, &ua.WriteRequest{RequestHeader: hdr, NodesToWrite: []*ua.WriteValue{
			{NodeID: rw, AttributeID: ua.AttributeIDValue, Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(int32(7))}},
		}}).(*ua.WriteResponse)
		require.Equal(t, []ua.StatusCode{ua.StatusBadUserAccessDenied}, w.Results, st)
		v, _ := s.Node(rw).Attribute(ua.AttributeIDValue)
		require.Equal(t, int32(42), v.Value.Value.Value())
		evs := audits(id.AuditWriteUpdateEventType)
		require.NotEmpty(t, evs)
		for _, ev := range evs {
			require.Equal(t, false, ev.field("Status"))
		}
		r := s.serve(context.Background(), nil, 1, &ua.ReadRequest{RequestHeader: hdr, NodesToRead: []*ua.ReadValueID{
			{NodeID: rw, AttributeID: ua.AttributeIDValue},
		}}).(*ua.ReadResponse)
		require.Equal(t, ua.StatusBadUserAccessDenied, r.Results[0].Status)
		require.Nil(t, r.Results[0].Value)
		b := s.serve(context.Background(), nil, 1, &ua.BrowseRequest{RequestHeader: hdr, NodesToBrowse: []*ua.BrowseDescription{
			{NodeID: rw, BrowseDirection: ua.BrowseDirectionForward, ResultMask: uint32(ua.BrowseResultMaskAll)},
		}}).(*ua.BrowseResponse)
		require.Equal(t, ua.StatusBadUserAccessDenied, b.Results[0].StatusCode)
	}
}

// TestDecisionPrecedenceBrowse: Browse and TranslateBrowsePathsToNodeIds keep
// Bad_NodeIdUnknown and Bad_SecurityModeInsufficient (ApplyRestrictionsToBrowse)
// before a refusal of the controller.
func TestDecisionPrecedenceBrowse(t *testing.T) {
	ac := &decisionController{browse: ua.StatusBadUserAccessDenied}
	s, ns, _, hdr, _ := decisionServer(t, ac)
	enc, _, _ := restrictedNodes(ns)
	browse := func(nid *ua.NodeID) ua.StatusCode {
		resp := s.serve(context.Background(), nil, 1, &ua.BrowseRequest{RequestHeader: hdr, NodesToBrowse: []*ua.BrowseDescription{
			{NodeID: nid, BrowseDirection: ua.BrowseDirectionForward, ResultMask: uint32(ua.BrowseResultMaskAll)},
		}}).(*ua.BrowseResponse)
		return resp.Results[0].StatusCode
	}
	require.Equal(t, ua.StatusBadSecurityModeInsufficient, browse(enc.ID()))
	require.Equal(t, ua.StatusBadNodeIDUnknown, browse(ua.NewStringNodeID(ns.ID(), "nosuch")))
	require.Equal(t, ua.StatusBadNodeIDUnknown, browse(ua.NewStringNodeID(99, "nosuch")))
	require.Equal(t, ua.StatusBadUserAccessDenied, browse(ua.NewStringNodeID(ns.ID(), "rw_int32")))

	tr := s.serve(context.Background(), nil, 1, &ua.TranslateBrowsePathsToNodeIDsRequest{RequestHeader: hdr, BrowsePaths: []*ua.BrowsePath{
		{StartingNode: ua.NewStringNodeID(ns.ID(), "nosuch"), RelativePath: &ua.RelativePath{Elements: []*ua.RelativePathElement{{TargetName: &ua.QualifiedName{Name: "x"}}}}},
		{StartingNode: enc.ID(), RelativePath: &ua.RelativePath{Elements: []*ua.RelativePathElement{{TargetName: &ua.QualifiedName{Name: "x"}}}}},
	}}).(*ua.TranslateBrowsePathsToNodeIDsResponse)
	require.Equal(t, ua.StatusBadNodeIDUnknown, tr.Results[0].StatusCode)
	require.Equal(t, ua.StatusBadSecurityModeInsufficient, tr.Results[1].StatusCode)
}

// opaqueNamespace is a namespace of the application that does not tell whether
// a node exists without carrying the operation out.
type opaqueNamespace struct{ *NodeNameSpace }

func (opaqueNamespace) Node(*ua.NodeID) *Node { return nil }

// TestDecisionPrecedenceOtherNamespace: a node the namespace does not return is
// unknown only for the namespaces of the server; for another one the refusal of
// the controller stands.
func TestDecisionPrecedenceOtherNamespace(t *testing.T) {
	ac := &decisionController{read: ua.StatusBadUserAccessDenied}
	s, _, _, hdr, _ := decisionServer(t, ac)
	other := opaqueNamespace{NewNodeNameSpace(s, "urn:opaque")}
	s.mu.Lock()
	s.namespaces[other.ID()] = other
	s.mu.Unlock()
	resp := s.serve(context.Background(), nil, 1, &ua.ReadRequest{RequestHeader: hdr, NodesToRead: []*ua.ReadValueID{
		{NodeID: ua.NewStringNodeID(other.ID(), "x"), AttributeID: ua.AttributeIDValue},
	}}).(*ua.ReadResponse)
	require.Equal(t, ua.StatusBadUserAccessDenied, resp.Results[0].Status)
	n, st := s.mandatedNode(nil)
	require.Nil(t, n)
	require.Equal(t, ua.StatusOK, st)
}

// addDecisionMethod adds a Method node name to ns.
func addDecisionMethod(ns *NodeNameSpace, name string) *Node {
	m := NewNode(ua.NewStringNodeID(ns.ID(), name), Attributes{
		ua.AttributeIDNodeClass:  DataValueFromValue(uint32(ua.NodeClassMethod)),
		ua.AttributeIDBrowseName: DataValueFromValue(&ua.QualifiedName{NamespaceIndex: ns.ID(), Name: name}),
	}, nil, nil)
	ns.AddNode(m)
	return m
}

// TestDecisionPrecedenceCall: an Object that does not exist, a Method without a
// handler, AccessRestrictions and Executable come before a refusal of CheckCall
// (OPC 10000-4 §5.12.2.4); UserExecutable, what the session may do, does not.
func TestDecisionPrecedenceCall(t *testing.T) {
	ac := &decisionController{call: ua.StatusBadUserAccessDenied}
	s, ns, _, hdr, _ := decisionServer(t, ac)
	obj := ns.Objects()
	add := func(name string, attrs map[ua.AttributeID]any) *Node {
		m := addDecisionMethod(ns, name)
		for a, v := range attrs {
			_ = m.SetAttribute(a, DataValueFromValue(v))
		}
		s.RegisterMethod(obj.ID(), m.ID(), func(context.Context, *ua.NodeID, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
			return nil, ua.StatusOK
		})
		return m
	}
	plain := add("dec_plain", nil)
	notExec := add("dec_notexec", map[ua.AttributeID]any{ua.AttributeIDExecutable: false})
	notUser := add("dec_notuser", map[ua.AttributeID]any{ua.AttributeIDUserExecutable: false})
	enc := add("dec_enc", map[ua.AttributeID]any{ua.AttributeIDAccessRestrictions: uint16(ua.AccessRestrictionTypeEncryptionRequired)})
	unregistered := addDecisionMethod(ns, "dec_unregistered")
	resp := s.serve(context.Background(), nil, 1, &ua.CallRequest{RequestHeader: hdr, MethodsToCall: []*ua.CallMethodRequest{
		{ObjectID: ua.NewStringNodeID(ns.ID(), "nosuch"), MethodID: plain.ID()},
		{ObjectID: obj.ID(), MethodID: unregistered.ID()},
		{ObjectID: obj.ID(), MethodID: notExec.ID()},
		{ObjectID: obj.ID(), MethodID: enc.ID()},
		{ObjectID: obj.ID(), MethodID: notUser.ID()},
		{ObjectID: obj.ID(), MethodID: plain.ID()},
	}}).(*ua.CallResponse)
	got := make([]ua.StatusCode, len(resp.Results))
	for i, r := range resp.Results {
		got[i] = r.StatusCode
	}
	require.Equal(t, []ua.StatusCode{
		ua.StatusBadNodeIDUnknown, ua.StatusBadMethodInvalid, ua.StatusBadNotExecutable, ua.StatusBadSecurityModeInsufficient,
		ua.StatusBadUserAccessDenied, ua.StatusBadUserAccessDenied,
	}, got)
	require.Equal(t, 2, ac.asked)
	require.Equal(t, ua.StatusOK, s.callMandated(s.securityOf(nil), nil, plain.ID()))
}

// TestDecisionPrecedenceHistory: the AccessRestrictions and the history bits of
// AccessLevel come before a refusal of the controller, for data and event history.
func TestDecisionPrecedenceHistory(t *testing.T) {
	ac := &decisionController{read: ua.StatusBadUserAccessDenied, write: ua.StatusBadUserAccessDenied}
	s, ns, sess, _, _ := decisionServer(t, ac)
	enc, level, _ := restrictedNodes(ns)
	ctx := context.Background()
	check := func(nid *ua.NodeID, required ua.PermissionType) ua.StatusCode {
		over := &operationsOver{}
		defer over.done()
		return s.checkDataHistory(ctx, nil, sess, nid, required, over)
	}
	require.Equal(t, ua.StatusBadSecurityModeInsufficient, check(enc.ID(), ua.PermissionTypeReadHistory))
	require.Equal(t, ua.StatusBadNotReadable, check(level.ID(), ua.PermissionTypeReadHistory))
	require.Equal(t, ua.StatusBadNotWritable, check(level.ID(), ua.PermissionTypeInsertHistory))
	// A node of the HistoryProvider: the controller decides.
	require.Equal(t, ua.StatusBadUserAccessDenied, check(ua.NewStringNodeID(ns.ID(), "provider"), ua.PermissionTypeReadHistory))
	require.Equal(t, ua.StatusBadUserAccessDenied, check(ua.NewStringNodeID(ns.ID(), "rw_int32"), ua.PermissionTypeReadHistory))

	_ = enc.SetAttribute(ua.AttributeIDEventNotifier, DataValueFromValue(byte(ua.EventNotifierTypeHistoryRead)))
	over := &operationsOver{}
	defer over.done()
	_, st := s.eventHistoryNode(ctx, nil, sess, enc.ID(), ua.PermissionTypeReadHistory, over)
	require.Equal(t, ua.StatusBadSecurityModeInsufficient, st)
	// A node of the HistoryProvider only is left to it.
	require.Equal(t, ua.StatusOK, s.historyMandated(nil, ua.NewStringNodeID(ns.ID(), "provider"), false))
	// UserAccessLevel is what the session may do: the controller decides first.
	user := ns.AddNewVariableStringNode("dec_user_history", int32(0))
	_ = user.SetAttribute(ua.AttributeIDAccessLevel, DataValueFromValue(byte(ua.AccessLevelTypeCurrentRead|ua.AccessLevelTypeHistoryRead)))
	_ = user.SetAttribute(ua.AttributeIDUserAccessLevel, DataValueFromValue(byte(ua.AccessLevelTypeCurrentRead)))
	require.Equal(t, ua.StatusOK, s.historyMandated(nil, user.ID(), false))
}

// TestSessionBrokerHas: a session the broker did not add, which has no key of
// its own, is looked up by its AuthTokenID.
func TestSessionBrokerHas(t *testing.T) {
	s, _, sess, _, _ := decisionServer(t, nil)
	require.True(t, s.sb.has(sess))
	require.False(t, s.sb.has(&session{AuthTokenID: sess.AuthTokenID}))
	require.False(t, s.sb.has(nil))
}

// TestDecisionPrecedenceNodeManagement: the AccessRestrictions of the node that
// DeleteNodes changes come before a refusal of the controller.
func TestDecisionPrecedenceNodeManagement(t *testing.T) {
	ac := &decisionController{write: ua.StatusBadUserAccessDenied}
	s, ns, _, hdr, _ := decisionServer(t, ac, EnableNodeManagement())
	enc, _, _ := restrictedNodes(ns)
	resp := s.serve(context.Background(), nil, 1, &ua.DeleteNodesRequest{RequestHeader: hdr, NodesToDelete: []*ua.DeleteNodesItem{
		{NodeID: enc.ID()},
		{NodeID: ua.NewStringNodeID(ns.ID(), "rw_int32")},
	}}).(*ua.DeleteNodesResponse)
	require.Equal(t, []ua.StatusCode{ua.StatusBadSecurityModeInsufficient, ua.StatusBadUserAccessDenied}, resp.Results)
	require.NotNil(t, s.Node(enc.ID()))
}

// TestDecisionPrecedenceMonitoredItems: the AccessRestrictions and the
// AccessLevel come before a refusal of the controller for a data item, so that
// Bad_SecurityModeInsufficient is the result of CreateMonitoredItems and
// Bad_NotReadable the status the Publish responses report (Part 4 §5.13.2.1).
func TestDecisionPrecedenceMonitoredItems(t *testing.T) {
	ac := &decisionController{read: ua.StatusBadUserAccessDenied}
	s, ns, sess, hdr, _ := decisionServer(t, ac)
	enc, level, _ := restrictedNodes(ns)
	rw := ua.NewStringNodeID(ns.ID(), "rw_int32")
	ctx := context.Background()
	at := func(nid *ua.NodeID, attr ua.AttributeID) ua.StatusCode {
		return s.monitorAccess(ctx, nil, sess, &ua.ReadValueID{NodeID: nid, AttributeID: attr})
	}
	require.Equal(t, ua.StatusBadSecurityModeInsufficient, at(enc.ID(), ua.AttributeIDValue))
	require.Equal(t, ua.StatusBadNotReadable, at(level.ID(), ua.AttributeIDValue))
	require.Equal(t, ua.StatusBadUserAccessDenied, at(level.ID(), ua.AttributeIDDisplayName))
	require.Equal(t, ua.StatusBadUserAccessDenied, at(rw, ua.AttributeIDValue))
	require.Equal(t, 2, ac.asked)
	other := opaqueNamespace{NewNodeNameSpace(s, "urn:opaque")}
	s.mu.Lock()
	s.namespaces[other.ID()] = other
	s.mu.Unlock()
	require.Equal(t, ua.StatusOK, s.monitorMandated(nil, sess, &ua.ReadValueID{NodeID: ua.NewStringNodeID(other.ID(), "x"), AttributeID: ua.AttributeIDValue}))

	checks := s.MonitoredItemService.checkItemsToCreate(ctx, nil, &ua.CreateMonitoredItemsRequest{RequestHeader: hdr, ItemsToCreate: []*ua.MonitoredItemCreateRequest{
		{ItemToMonitor: &ua.ReadValueID{NodeID: enc.ID(), AttributeID: ua.AttributeIDValue}},
		{ItemToMonitor: &ua.ReadValueID{NodeID: level.ID(), AttributeID: ua.AttributeIDValue}},
	}})
	require.Equal(t, []itemCheck{{status: ua.StatusBadSecurityModeInsufficient}, {denied: true}}, checks)
}

// TestDecisionLateAllow: an allow that the AccessController returns after the
// session was closed, or once the server is closing, does not start the
// operation; what the request did before stays done.
func TestDecisionLateAllow(t *testing.T) {
	t.Run("Read after CloseSession", func(t *testing.T) {
		ac := &decisionController{}
		s, ns, sess, hdr, _ := decisionServer(t, ac)
		ac.hook = func(context.Context, *Session) { _ = s.CloseSession(sess.ID) }
		called := 0
		vn := ns.AddNewVariableStringNode("dec_fn", int32(0))
		vn.SetValueFunc(func() *ua.DataValue { called++; return DataValueFromValue(int32(5)) })
		resp, err := (&AttributeService{srv: s}).Read(context.Background(), nil, &ua.ReadRequest{RequestHeader: hdr, NodesToRead: []*ua.ReadValueID{
			{NodeID: vn.ID(), AttributeID: ua.AttributeIDValue},
		}}, 1)
		require.NoError(t, err)
		require.Equal(t, ua.StatusBadSessionClosed, resp.(*ua.ReadResponse).Results[0].Status)
		require.Zero(t, called)
	})
	t.Run("Write after Close", func(t *testing.T) {
		ac := &decisionController{}
		s, ns, _, hdr, _ := decisionServer(t, ac)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		first := true
		ac.hook = func(context.Context, *Session) {
			if !first {
				cancel()
			}
			first = false
		}
		a, b := ua.NewStringNodeID(ns.ID(), "rw_int32"), ua.NewStringNodeID(ns.ID(), "rw_float64")
		resp, err := (&AttributeService{srv: s}).Write(ctx, nil, &ua.WriteRequest{RequestHeader: hdr, NodesToWrite: []*ua.WriteValue{
			{NodeID: a, AttributeID: ua.AttributeIDValue, Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(int32(7))}},
			{NodeID: b, AttributeID: ua.AttributeIDValue, Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(float64(7))}},
		}}, 1)
		require.NoError(t, err)
		require.Equal(t, []ua.StatusCode{ua.StatusOK, ua.StatusBadShutdown}, resp.(*ua.WriteResponse).Results)
		v, _ := s.Node(a).Attribute(ua.AttributeIDValue)
		require.Equal(t, int32(7), v.Value.Value.Value(), "the Write before stays done")
		v, _ = s.Node(b).Attribute(ua.AttributeIDValue)
		require.Equal(t, 3.14, v.Value.Value.Value())
	})
	t.Run("Browse, BrowseNext and history after CloseSession", func(t *testing.T) {
		ac := &decisionController{}
		s, ns, sess, _, _ := decisionServer(t, ac)
		ac.hook = func(context.Context, *Session) { _ = s.CloseSession(sess.ID) }
		svc := &ViewService{srv: s}
		require.Equal(t, ua.StatusBadSessionClosed, svc.browseNodeAccess(context.Background(), nil, sess, ns.Objects().ID()))
		cps := svc.begin(sess)
		defer cps.done()
		res := svc.next(context.Background(), cps, nil, sess, nil, browseContinuation{node: ns.Objects().ID()})
		require.Equal(t, ua.StatusBadSessionClosed, res.StatusCode)
		over := &operationsOver{}
		defer over.done()
		require.Equal(t, ua.StatusBadSessionClosed, s.checkDataHistory(context.Background(), nil, sess, ua.NewStringNodeID(ns.ID(), "rw_int32"), ua.PermissionTypeReadHistory, over))
		n := ns.AddNewVariableStringNode("dec_events", int32(0))
		_ = n.SetAttribute(ua.AttributeIDEventNotifier, DataValueFromValue(byte(ua.EventNotifierTypeHistoryRead)))
		_, st := s.eventHistoryNode(context.Background(), nil, sess, n.ID(), ua.PermissionTypeReadHistory, over)
		require.Equal(t, ua.StatusBadSessionClosed, st)
	})
	t.Run("CreateMonitoredItems after CloseSession", func(t *testing.T) {
		ac := &decisionController{}
		s, ns, sess, hdr, _ := decisionServer(t, ac)
		ac.hook = func(context.Context, *Session) { _ = s.CloseSession(sess.ID) }
		checks := s.MonitoredItemService.checkItemsToCreate(context.Background(), nil, &ua.CreateMonitoredItemsRequest{RequestHeader: hdr, ItemsToCreate: []*ua.MonitoredItemCreateRequest{
			{ItemToMonitor: &ua.ReadValueID{NodeID: ua.NewStringNodeID(ns.ID(), "rw_int32"), AttributeID: ua.AttributeIDValue}},
		}})
		require.Equal(t, []itemCheck{{status: ua.StatusBadSessionClosed}}, checks)
	})
	t.Run("NodeManagement after CloseSession", func(t *testing.T) {
		ac := &decisionController{}
		s, ns, sess, hdr, _ := decisionServer(t, ac, EnableNodeManagement())
		ac.hook = func(context.Context, *Session) { _ = s.CloseSession(sess.ID) }
		rw := ua.NewStringNodeID(ns.ID(), "rw_int32")
		resp, err := (&NodeManagementService{srv: s}).DeleteNodes(context.Background(), nil, &ua.DeleteNodesRequest{RequestHeader: hdr, NodesToDelete: []*ua.DeleteNodesItem{{NodeID: rw}}}, 1)
		require.NoError(t, err)
		require.Equal(t, []ua.StatusCode{ua.StatusBadSessionClosed}, resp.(*ua.DeleteNodesResponse).Results)
		require.NotNil(t, s.Node(rw))
	})
	t.Run("Call once the server is closing", func(t *testing.T) {
		ac := &decisionController{}
		s, ns, _, hdr, _ := decisionServer(t, ac)
		ctx, cancel := context.WithCancel(context.Background())
		ac.hook = func(context.Context, *Session) { cancel() }
		m := addDecisionMethod(ns, "dec_late")
		called := 0
		s.RegisterMethod(ns.Objects().ID(), m.ID(), func(context.Context, *ua.NodeID, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
			called++
			return nil, ua.StatusOK
		})
		resp, err := (&MethodService{srv: s}).Call(ctx, nil, &ua.CallRequest{RequestHeader: hdr, MethodsToCall: []*ua.CallMethodRequest{
			{ObjectID: ns.Objects().ID(), MethodID: m.ID()},
		}}, 1)
		require.NoError(t, err)
		require.Equal(t, ua.StatusBadShutdown, resp.(*ua.CallResponse).Results[0].StatusCode)
		require.Zero(t, called)
	})
}

// TestDecisionOwnedInputs: what the AccessController and a Method get are
// copies: changing them changes nothing the server checks afterwards.
func TestDecisionOwnedInputs(t *testing.T) {
	ac := &decisionController{}
	s, ns, sess, hdr, _ := decisionServer(t, ac)
	sess.setRoles([]*ua.NodeID{ua.RoleAnonymous.NodeID(), ua.RoleOperator.NodeID()})
	sess.setIdentity(&ua.X509IdentityToken{PolicyID: "x", CertificateData: []byte{1, 2, 3}}, issuedUser{}, time.Time{}, func() {})
	ac.hook = func(_ context.Context, h *Session) {
		for _, r := range h.Roles() {
			_ = r.SetIntID(uint32(ua.RoleSecurityAdmin))
		}
		tok := h.Identity().(*ua.X509IdentityToken)
		tok.CertificateData[0] = 9
		tok.PolicyID = "changed"
	}
	_ = s.serve(context.Background(), nil, 1, &ua.ReadRequest{RequestHeader: hdr, NodesToRead: []*ua.ReadValueID{
		{NodeID: ua.NewStringNodeID(ns.ID(), "rw_int32"), AttributeID: ua.AttributeIDValue},
	}})
	require.Equal(t, 1, ac.asked)
	require.True(t, hasRole(sess, ua.RoleOperator))
	require.False(t, hasRole(sess, ua.RoleSecurityAdmin))
	tok, _ := sess.identity()
	require.Equal(t, &ua.X509IdentityToken{PolicyID: "x", CertificateData: []byte{1, 2, 3}}, tok)

	// MethodCallerFromContext gives each handler a copy of its own.
	ctx := s.withMethodCaller(context.Background(), sess, nil)
	c, ok := MethodCallerFromContext(ctx)
	require.True(t, ok)
	c.Roles[1] = ua.RoleSecurityAdmin.NodeID()
	_ = c.Roles[0].SetIntID(uint32(ua.RoleConfigureAdmin))
	c.Identity.(*ua.X509IdentityToken).CertificateData[0] = 9
	c.SecurityMode = ua.MessageSecurityModeSignAndEncrypt
	kept, _ := callerOf(ctx)
	require.Equal(t, []*ua.NodeID{ua.RoleAnonymous.NodeID(), ua.RoleOperator.NodeID()}, kept.Roles)
	require.Equal(t, []byte{1, 2, 3}, kept.Identity.(*ua.X509IdentityToken).CertificateData)
	require.Equal(t, ua.MessageSecurityModeNone, kept.SecurityMode)
	require.Nil(t, (*MethodCaller)(nil).clone())
	require.Nil(t, cloneNodeIDs(nil))

	withSpan := &MethodCaller{SpanContext: &ua.SpanContextDataType{SpanID: 1}, ClientCertificate: []byte{1}}
	cp := withSpan.clone()
	cp.SpanContext.SpanID = 2
	cp.ClientCertificate[0] = 2
	require.Equal(t, uint64(1), withSpan.SpanContext.SpanID)
	require.Equal(t, []byte{1}, withSpan.ClientCertificate)
}

// TestClientApplicationURIWithoutDiagnostics: the ApplicationUri the client sent
// is that of the session whether the server keeps diagnostics or not.
func TestClientApplicationURIWithoutDiagnostics(t *testing.T) {
	for _, diag := range []bool{false, true} {
		s, _, sess, _, _ := decisionServer(t, nil, WithServerDiagnostics(diag))
		sess.applicationURI = "urn:decision:client"
		require.Equal(t, "urn:decision:client", sess.handle().ClientApplicationURI(), diag)
		c, _ := MethodCallerFromContext(s.withMethodCaller(context.Background(), sess, nil))
		require.Equal(t, "urn:decision:client", c.ClientApplicationURI, diag)
		s.SetServerDiagnosticsEnabled(!diag)
		require.Equal(t, "urn:decision:client", sess.handle().ClientApplicationURI(), diag)
	}
	require.Empty(t, (*Session)(nil).ClientApplicationURI())
}

// Allocations of the Read of TestDecisionAllocs at v1.49.0, the release before
// the checks of this file: with nothing configured, and with an
// AccessController of the application.
const (
	readAllocsNothingConfigured = 40
	readAllocsController        = 41
)

// readAllocsAsked is what the Read of TestDecisionAllocs allocates with an
// AccessController since the mandated checks are made before it is asked:
// readAllocsController and the lookup of the node, its AccessRestrictions and
// its AccessLevel for them.
const readAllocsAsked = 47

// TestDecisionAllocs pins the allocations of a Read with nothing configured:
// the checks of this file add none to it. Those of a Read that asks an
// AccessController of the application are pinned too.
func TestDecisionAllocs(t *testing.T) {
	if raceEnabled {
		t.Skip("allocation counts are pinned without the race detector")
	}
	read := func(ac AccessController) float64 {
		s, ns, _, hdr, _ := decisionServer(t, ac)
		s.SetAuditing(false)
		req := &ua.ReadRequest{RequestHeader: hdr, NodesToRead: []*ua.ReadValueID{{NodeID: ua.NewStringNodeID(ns.ID(), "rw_int32"), AttributeID: ua.AttributeIDValue}}}
		ctx := context.Background()
		return testing.AllocsPerRun(200, func() { _ = s.serve(ctx, nil, 1, req) })
	}
	none, asked := read(nil), read(&decisionController{})
	t.Logf("allocations: nothing configured %v, AccessController %v", none, asked)
	require.LessOrEqual(t, none, float64(readAllocsNothingConfigured))
	require.LessOrEqual(t, asked, float64(readAllocsAsked))
}
