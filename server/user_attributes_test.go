// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/channelsec"
	"github.com/otfabric/go-opcua/ua"
)

// userAttributesFixture is a Variable and a Method that let everyone do
// everything, but for the permissions of the Anonymous Role.
type userAttributesFixture struct {
	srv      *Server
	ns       *NodeNameSpace
	variable *Node
	method   *Node
}

func newUserAttributesFixture(t *testing.T) *userAttributesFixture {
	t.Helper()
	srv := newTestServer()
	ns, _ := addTestNamespace(srv)
	srv.cfg.accessController = NewRBACAccessController(srv)
	f := &userAttributesFixture{srv: srv, ns: ns, variable: ns.AddNewVariableStringNode("v", int32(1))}
	f.variable.setAttr(ua.AttributeIDWriteMask, DataValueFromValue(^uint32(0)))
	f.variable.setAttr(ua.AttributeIDUserWriteMask, DataValueFromValue(^uint32(0)))
	f.variable.setAttr(ua.AttributeIDAccessLevel, DataValueFromValue(byte(0xf)))
	f.variable.setAttr(ua.AttributeIDUserAccessLevel, DataValueFromValue(byte(0xff)))
	f.method = NewFolderNode(ua.NewStringNodeID(ns.ID(), "m"), "m")
	f.method.SetNodeClass(ua.NodeClassMethod)
	ns.AddNode(f.method)
	return f
}

func (f *userAttributesFixture) grant(p ua.PermissionType) {
	for _, n := range []*Node{f.variable, f.method} {
		n.mu.Lock()
		n.rolePermissions = []*ua.RolePermissionType{
			{RoleID: ua.RoleAnonymous.NodeID(), Permissions: p | ua.PermissionTypeBrowse},
			{RoleID: ua.RoleOperator.NodeID(), Permissions: ^ua.PermissionType(0)},
		}
		n.mu.Unlock()
	}
}

func (f *userAttributesFixture) read(t *testing.T, n *Node, attr ua.AttributeID) any {
	t.Helper()
	resp, err := (&AttributeService{srv: f.srv}).Read(context.Background(), nil, &ua.ReadRequest{
		RequestHeader: reqHeader(), NodesToRead: []*ua.ReadValueID{{NodeID: n.ID(), AttributeID: attr}}}, 1)
	require.NoError(t, err)
	dv := resp.(*ua.ReadResponse).Results[0]
	require.Equal(t, ua.StatusOK, dv.Status)
	return dv.Value.Value()
}

// UserWriteMask, UserAccessLevel and UserExecutable take "user access rights
// into account" (Part 3 §5.2.8, §5.6.2, §5.7): the permissions of the Session
// restrict them (§8.55).
//
// Regression: they were the same for every user.
func TestUserAttributes_Read(t *testing.T) {
	f := newUserAttributesFixture(t)
	const (
		read, write     = byte(ua.AccessLevelTypeCurrentRead), byte(ua.AccessLevelTypeCurrentWrite)
		hRead, hWrite   = byte(ua.AccessLevelTypeHistoryRead), byte(ua.AccessLevelTypeHistoryWrite)
		rolePermissions = uint32(ua.AttributeWriteMaskRolePermissions)
		historizing     = uint32(ua.AttributeWriteMaskHistorizing)
	)
	var attributes uint32
	for _, bit := range attributeWriteBits {
		attributes |= uint32(bit)
	}
	attributes &^= rolePermissions | historizing
	for p, want := range map[ua.PermissionType]struct {
		access byte
		mask   uint32
		call   bool
	}{
		0:                                     {0, 0, false},
		ua.PermissionTypeRead:                 {read, 0, false},
		ua.PermissionTypeWrite:                {write, 0, false},
		ua.PermissionTypeReadHistory:          {hRead, 0, false},
		ua.PermissionTypeInsertHistory:        {hWrite, 0, false},
		ua.PermissionTypeModifyHistory:        {hWrite, 0, false},
		ua.PermissionTypeDeleteHistory:        {hWrite, 0, false},
		ua.PermissionTypeWriteAttribute:       {0, attributes, false},
		ua.PermissionTypeWriteHistorizing:     {0, historizing, false},
		ua.PermissionTypeCall:                 {0, 0, true},
		^ua.PermissionType(0):                 {read | write | hRead | hWrite, attributes | historizing | rolePermissions, true},
		ua.PermissionTypeWriteRolePermissions: {0, rolePermissions, false},
	} {
		f.grant(p)
		require.Equal(t, want.access, f.read(t, f.variable, ua.AttributeIDUserAccessLevel), "%v", p)
		require.Equal(t, want.mask, f.read(t, f.variable, ua.AttributeIDUserWriteMask).(uint32)&(attributes|historizing|rolePermissions), "%v", p)
		require.Equal(t, want.call, f.read(t, f.method, ua.AttributeIDUserExecutable), "%v", p)
		// Those of every user.
		require.EqualValues(t, 0xf, f.read(t, f.variable, ua.AttributeIDAccessLevel))
		require.Equal(t, ^uint32(0), f.read(t, f.variable, ua.AttributeIDWriteMask))
		require.Equal(t, true, f.read(t, f.method, ua.AttributeIDExecutable))
	}

	// They restrict WriteMask, AccessLevel and Executable further only, and what
	// is stored is not modified.
	f.grant(^ua.PermissionType(0))
	require.EqualValues(t, 0xf, f.read(t, f.variable, ua.AttributeIDUserAccessLevel))
	f.variable.setAttr(ua.AttributeIDWriteMask, DataValueFromValue(uint32(ua.AttributeWriteMaskDisplayName|ua.AttributeWriteMaskDescription)))
	f.variable.setAttr(ua.AttributeIDUserWriteMask, DataValueFromValue(uint32(ua.AttributeWriteMaskDisplayName|ua.AttributeWriteMaskHistorizing)))
	require.Equal(t, uint32(ua.AttributeWriteMaskDisplayName), f.read(t, f.variable, ua.AttributeIDUserWriteMask))
	f.method.setAttr(ua.AttributeIDExecutable, DataValueFromValue(false))
	require.Equal(t, false, f.read(t, f.method, ua.AttributeIDUserExecutable))
	f.grant(0)
	require.EqualValues(t, 0, f.read(t, f.variable, ua.AttributeIDUserAccessLevel))
	require.Equal(t, byte(0xff), f.variable.getAttr(ua.AttributeIDUserAccessLevel).Value.Value())

	// An AccessController that only allows or refuses what it is asked for is
	// not asked for them.
	f.srv.cfg.accessController = historyDenier{node: f.method.ID()}
	require.False(t, f.srv.tellsPermissions())
	require.EqualValues(t, 0, f.read(t, f.variable, ua.AttributeIDUserAccessLevel), "the RolePermissions")
	f.variable.mu.Lock()
	f.variable.rolePermissions = nil
	f.variable.mu.Unlock()
	require.EqualValues(t, 0xff, f.read(t, f.variable, ua.AttributeIDUserAccessLevel))
	f.srv.cfg.accessController = &attributeController{}
	require.True(t, f.srv.tellsPermissions())

	// Values of other types, and none, are as they are.
	dv := DataValueFromValue("x")
	require.Same(t, dv, f.srv.forSession(context.Background(), nil, f.ns, f.variable.ID(), ua.AttributeIDUserAccessLevel, dv))
	require.Nil(t, f.srv.forSession(context.Background(), nil, f.ns, f.variable.ID(), ua.AttributeIDUserAccessLevel, nil))
	require.EqualValues(t, 1, f.srv.forSession(context.Background(), nil, f.ns, ua.NewStringNodeID(f.ns.ID(), "gone"), ua.AttributeIDUserAccessLevel, DataValueFromValue(byte(1))).Value.Value())
}

// A MonitoredItem and a Query have them as Read does.
func TestUserAttributes_MonitoredItemAndQuery(t *testing.T) {
	fx := newSamplerFixture(t)
	f := &userAttributesFixture{srv: fx.srv, ns: fx.ns, variable: fx.ns.AddNewVariableStringNode("v", int32(1)), method: NewFolderNode(ua.NewStringNodeID(fx.ns.ID(), "m"), "m")}
	f.srv.cfg.accessController = NewRBACAccessController(f.srv)
	f.variable.setAttr(ua.AttributeIDUserAccessLevel, DataValueFromValue(byte(3)))
	f.variable.setAttr(ua.AttributeIDAccessLevel, DataValueFromValue(byte(3)))
	f.grant(ua.PermissionTypeRead)
	sess := f.srv.sb.NewSession()
	sess.roles = []*ua.NodeID{ua.RoleAnonymous.NodeID()}
	fx.sub.Session = sess
	item := fx.add(1, f.variable.ID(), func(mi *MonitoredItem) { mi.Req.ItemToMonitor.AttributeID = ua.AttributeIDUserAccessLevel })
	sample := func() any {
		fx.svc.Mu.Lock()
		defer fx.svc.Mu.Unlock()
		return fx.svc.readSample(item).Value.Value()
	}
	require.EqualValues(t, ua.AccessLevelTypeCurrentRead, sample())
	require.True(t, f.srv.readsSession(f.variable.ID(), ua.AttributeIDUserAccessLevel))

	q := &queryScope{ctx: context.Background(), sess: sess}
	svc := &QueryService{srv: f.srv}
	get := func(a ua.AttributeID) any {
		v := svc.readDataDescription(q, f.variable, &ua.QueryDataDescription{AttributeID: a}).Value()
		require.Equal(t, v, (&filterEvaluator{srv: f.srv, scope: q}).readAttribute(f.variable.ID(), a).Value())
		return v
	}
	require.EqualValues(t, ua.AccessLevelTypeCurrentRead, get(ua.AttributeIDUserAccessLevel))
	// Regression: a Query returned the permissions of all Roles.
	require.Len(t, get(ua.AttributeIDUserRolePermissions), 1)

	sess.roles = []*ua.NodeID{ua.RoleOperator.NodeID()}
	require.EqualValues(t, 3, sample())
	require.EqualValues(t, 3, get(ua.AttributeIDUserAccessLevel))
}

// historyController tells the permissions for the history apart.
type historyController struct {
	DefaultAccessController
	granted ua.PermissionType
	asked   *[]ua.PermissionType
}

func (c historyController) check(p ua.PermissionType) ua.StatusCode {
	*c.asked = append(*c.asked, p)
	if c.granted&p == 0 {
		return ua.StatusBadUserAccessDenied
	}
	return ua.StatusOK
}

func (c historyController) CheckReadHistory(context.Context, *Session, *ua.NodeID) ua.StatusCode {
	return c.check(ua.PermissionTypeReadHistory)
}

func (c historyController) CheckUpdateHistory(_ context.Context, _ *Session, _ *ua.NodeID, p ua.PermissionType) ua.StatusCode {
	return c.check(p)
}

// The history of a Node needs the ReadHistory, InsertHistory, ModifyHistory and
// DeleteHistory permissions (Part 3 §8.55).
//
// Regression: it needed Read and Write.
func TestHistoryPermissions(t *testing.T) {
	s, svc, _, v := dataHistoryServer(t)
	value := func(at time.Duration) []*ua.DataValue {
		return []*ua.DataValue{{EncodingMask: ua.DataValueValue | ua.DataValueSourceTimestamp, Value: ua.MustVariant(int32(-1)), SourceTimestamp: time.Now().Add(-at)}}
	}
	update := func(p ua.PerformUpdateType) any {
		return &ua.UpdateDataDetails{NodeID: v.ID(), PerformInsertReplace: p, UpdateValues: value(time.Minute)}
	}
	const ins, mod, del = ua.PermissionTypeInsertHistory, ua.PermissionTypeModifyHistory, ua.PermissionTypeDeleteHistory
	ops := []struct {
		details any
		needs   ua.PermissionType
	}{
		{update(ua.PerformUpdateTypeInsert), ins},
		{update(ua.PerformUpdateTypeReplace), mod},
		{update(ua.PerformUpdateTypeUpdate), ins | mod},
		{&ua.DeleteRawModifiedDetails{NodeID: v.ID(), StartTime: time.Now().Add(-30 * time.Minute), EndTime: time.Now()}, del},
		{&ua.DeleteAtTimeDetails{NodeID: v.ID(), ReqTimes: []time.Time{time.Now()}}, del},
	}
	check := func(name string, granted ua.PermissionType) {
		want := ua.StatusBadUserAccessDenied
		if granted&ua.PermissionTypeReadHistory != 0 {
			want = ua.StatusOK
		}
		require.Equal(t, want, historyReadRaw(t, svc, v.ID())[0].StatusCode, "%s %v", name, granted)
		for _, op := range ops {
			denied := granted&op.needs != op.needs
			st := historyUpdate(t, svc, op.details)[0].StatusCode
			require.Equal(t, denied, st == ua.StatusBadUserAccessDenied, "%s %v %T %v", name, granted, op.details, st)
		}
	}
	grants := []ua.PermissionType{0, ua.PermissionTypeRead | ua.PermissionTypeWrite, ua.PermissionTypeReadHistory, ins, mod, del, ins | mod, ins | mod | del | ua.PermissionTypeReadHistory}
	for _, p := range grants {
		s.cfg.accessController = NewRBACAccessController(s)
		v.rolePermissions = []*ua.RolePermissionType{{RoleID: ua.RoleAnonymous.NodeID(), Permissions: p}}
		check("RBAC", p)
		s.cfg.accessController = DefaultAccessController{}
		check("native", p)
		v.rolePermissions = nil
		var asked []ua.PermissionType
		s.cfg.accessController = historyController{granted: p, asked: &asked}
		check("controller", p)
		require.Contains(t, asked, ua.PermissionTypeReadHistory)
	}
	require.Equal(t, del, historyUpdatePermission(ua.PerformUpdateTypeRemove))

	// What only a SecurityAdmin may read has no history for others either.
	s.cfg.accessController = NewRBACAccessController(s)
	s.push = &pushManager{}
	for _, n := range []uint32{id.ServerServerDiagnosticsSessionsDiagnosticsSummarySessionSecurityDiagnosticsArray, id.ServerConfigurationTransactionDiagnosticsStartTime} {
		require.Equal(t, ua.StatusBadUserAccessDenied, s.mayReadHistory(context.Background(), nil, ua.NewNumericNodeID(0, n)))
	}
	require.Equal(t, ua.StatusBadUserAccessDenied,
		s.mayUpdateHistory(context.Background(), nil, ua.NewNumericNodeID(0, id.ServerServerDiagnosticsEnabledFlag), ins))
}

// "A Client only receives an Event if this bit is set" on the Nodes of its
// EventType and SourceNode (Part 3 §8.55): from the history as well.
func TestHistoryReadEvents_ReceiveEvents(t *testing.T) {
	s, svc, _, src := eventHistoryServer(t)
	s.cfg.accessController = NewRBACAccessController(s)
	node := s.Node(src.ID())
	grant := func(n *Node, p ua.PermissionType) {
		n.mu.Lock()
		n.rolePermissions = []*ua.RolePermissionType{{RoleID: ua.RoleAnonymous.NodeID(), Permissions: p}}
		n.mu.Unlock()
	}
	all := ^ua.PermissionType(0)
	grant(node, all)
	ns := s.Namespaces()[src.ID().Namespace()].(*NodeNameSpace)
	closedSource := ns.AddNode(NewFolderNode(ua.NewStringNodeID(ns.ID(), "closed"), "closed"))
	grant(closedSource, all&^ua.PermissionTypeReceiveEvents)
	eventType := s.Node(ua.NewNumericNodeID(0, id.SystemEventType))
	base := s.Node(ua.NewNumericNodeID(0, id.BaseEventType))
	grant(eventType, all)
	grant(base, all)
	emit := func(name string, typ uint32, source *ua.NodeID, i int) {
		require.NoError(t, s.EmitBaseEvent(src.ID(), &BaseEvent{EventID: []byte(name), EventType: ua.NewNumericNodeID(0, typ),
			SourceNode: source, Time: evAt(i), Message: ua.NewLocalizedText(name)}))
	}
	emit("open", id.BaseEventType, src.ID(), 1)
	emit("type", id.SystemEventType, src.ID(), 2)
	emit("source", id.BaseEventType, closedSource.ID(), 3)
	emit("none", id.BaseEventType, nil, 4)
	settle(s)

	sess, hdr := activatedSession(t, s)
	sess.roles = []*ua.NodeID{ua.RoleAnonymous.NodeID()}
	read := func() []string {
		resp, err := svc.HistoryRead(context.Background(), nil, &ua.HistoryReadRequest{
			RequestHeader:      hdr,
			HistoryReadDetails: ua.NewExtensionObject(&ua.ReadEventDetails{StartTime: evAt(0), EndTime: evAt(100), Filter: ua.NewEventFilter().Select("EventId").Build()}),
			NodesToRead:        []*ua.HistoryReadValueID{{NodeID: src.ID()}},
		}, 1)
		require.NoError(t, err)
		return idsOf(t, resp.(*ua.HistoryReadResponse).Results[0])
	}
	require.Equal(t, []string{"open", "type", "none"}, read())
	grant(eventType, all&^ua.PermissionTypeReceiveEvents)
	require.Equal(t, []string{"open", "none"}, read())
	grant(closedSource, all)
	grant(eventType, all)
	require.Equal(t, []string{"open", "type", "source", "none"}, read())

	require.False(t, s.mayReadEvent(context.Background(), channelsec.Message(ua.MessageSecurityModeNone), nil, eventOfType(base.ID(), src.ID())), "no session")
	require.Nil(t, (&HistoricalEvent{}).sourceNode())
}

// "Executable" FALSE refuses a Call for every user (Part 3 §5.7, Part 4
// §5.12.2.4).
func TestCall_NotExecutable(t *testing.T) {
	f := newUserAttributesFixture(t)
	f.grant(^ua.PermissionType(0))
	f.method.AddRef(f.variable, id.HasProperty, true)
	called := 0
	f.srv.RegisterMethod(f.ns.Objects().ID(), f.method.ID(), func(context.Context, *ua.NodeID, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		called++
		return nil, ua.StatusOK
	})
	call := func() ua.StatusCode {
		resp, err := (&MethodService{srv: f.srv}).Call(context.Background(), nil, &ua.CallRequest{RequestHeader: reqHeader(),
			MethodsToCall: []*ua.CallMethodRequest{{ObjectID: f.ns.Objects().ID(), MethodID: f.method.ID()}}}, 1)
		require.NoError(t, err)
		return resp.(*ua.CallResponse).Results[0].StatusCode
	}
	require.Equal(t, ua.StatusOK, call())
	f.method.setAttr(ua.AttributeIDExecutable, DataValueFromValue(false))
	require.Equal(t, ua.StatusBadNotExecutable, call())
	require.Equal(t, 1, called)
	f.method.setAttr(ua.AttributeIDExecutable, &ua.DataValue{})
	require.Equal(t, ua.StatusBadNotExecutable, call(), "no Boolean")
}
