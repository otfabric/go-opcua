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
	"github.com/otfabric/go-opcua/uamethod"
)

// watchFields makes an event item of the node n and returns a function that
// returns the events queued since the last call, by their fields.
func watchFields(t *testing.T, s *Server, n *ua.NodeID, itemID uint32, fields ...string) func() []map[string]any {
	t.Helper()
	sub := NewSubscription()
	sub.srv = s.SubscriptionService
	sub.ID = itemID
	sub.Session = s.sb.NewSession()
	sub.Session.setRoles(adminRoles())
	item := &MonitoredItem{ID: itemID, Sub: sub, Mode: ua.MonitoringModeReporting, isEvent: true,
		Req: &ua.MonitoredItemCreateRequest{ItemToMonitor: &ua.ReadValueID{NodeID: n}, RequestedParameters: &ua.MonitoringParameters{}}}
	svc := s.MonitoredItemService
	svc.Mu.Lock()
	svc.Nodes[n.String()] = append(svc.Nodes[n.String()], item)
	svc.Subs[itemID] = append(svc.Subs[itemID], item)
	svc.Mu.Unlock()
	f := ua.NewEventFilter()
	for _, name := range fields {
		f.SelectPaths(name)
	}
	s.eventItems.register(itemID, &EventMonitoredItem{SelectClauses: f.Build().SelectClauses})
	return func() []map[string]any {
		var out []map[string]any
		for {
			ef, ok := nextQueuedEvent(sub)
			if !ok {
				return out
			}
			m := map[string]any{}
			for i, v := range ef.EventFields {
				m[fields[i]] = v.Value()
			}
			out = append(out, m)
		}
	}
}

func addObject(ns *NodeNameSpace, name string) *Node {
	return ns.AddNode(NewFolderNode(ua.NewStringNodeID(ns.ID(), name), name))
}

// An event of a source reaches the subscribers of every notifier above it and
// of the Server Object, once (OPC 10000-3 §7.17, §7.18), along HasNotifier,
// HasEventSource and their subtypes, over several paths, and although the
// references have a loop.
func TestNotifierHierarchy(t *testing.T) {
	s, ns, pump := alarmTestServer(t)
	plant, areaA, areaB, other := addObject(ns, "Plant"), addObject(ns, "A"), addObject(ns, "B"), addObject(ns, "Other")
	level := ns.AddNode(NewVariableNode(ua.NewStringNodeID(ns.ID(), "Level"), "Level", 1.0))
	custom := ns.AddNode(NewNode(ua.NewStringNodeID(ns.ID(), "Reports"), Attributes{
		ua.AttributeIDNodeClass:  DataValueFromValue(uint32(ua.NodeClassReferenceType)),
		ua.AttributeIDBrowseName: DataValueFromValue(&ua.QualifiedName{NamespaceIndex: ns.ID(), Name: "Reports"}),
	}, nil, nil))
	s.ownNode(id.HasNotifier).AddRef(custom, RefType(id.HasSubtype), true)
	unrelated := ns.AddNode(NewNode(ua.NewStringNodeID(ns.ID(), "Unrelated"), Attributes{
		ua.AttributeIDNodeClass: DataValueFromValue(uint32(ua.NodeClassReferenceType)),
	}, nil, nil))

	plant.AddRef(areaA, RefType(id.HasNotifier), true)
	plant.AddReference(areaB, custom.ID(), true)
	areaA.AddRef(pump, RefType(id.HasNotifier), true)
	areaB.AddRef(pump, RefType(id.HasEventSource), true)
	areaA.AddRef(level, RefType(id.HasEventSource), true)
	other.AddReference(pump, unrelated.ID(), true)
	other.AddRef(pump, RefType(id.Organizes), true)
	areaA.AddRef(plant, RefType(id.HasNotifier), true) // a loop

	pumpAlarm, err := s.AddCondition(ConditionConfig{Name: "PumpAlarm", Source: pump.ID(), Notifiers: []*ua.NodeID{nil, plant.ID()}})
	require.NoError(t, err)
	levelAlarm, err := s.AddCondition(ConditionConfig{Name: "LevelAlarm", Source: level.ID(), Namespace: ns})
	require.NoError(t, err)

	nodes := []*ua.NodeID{ua.NewNumericNodeID(0, id.Server), plant.ID(), areaA.ID(), areaB.ID(), pump.ID(), other.ID(), level.ID()}
	watch := make([]func() []map[string]any, len(nodes))
	for i, n := range nodes {
		watch[i] = watchFields(t, s, n, uint32(i+1), "EventId", "SourceNode", "EventType")
	}
	// counts checks how many events each of nodes got, the same at each.
	counts := func(want ...int) {
		t.Helper()
		var first any
		for i, w := range watch {
			evs := w()
			require.Len(t, evs, want[i], "%v", nodes[i])
			if len(evs) == 0 {
				continue
			}
			if first == nil {
				first = evs[0]["EventId"]
			}
			require.Equal(t, first, evs[0]["EventId"], "%v", nodes[i])
		}
	}
	require.NoError(t, pumpAlarm.SetActive(true))
	counts(1, 1, 1, 1, 1, 0, 0)
	// The source may be "a Node of any NodeClass" (§7.17).
	require.NoError(t, levelAlarm.SetActive(true))
	counts(1, 1, 1, 0, 0, 0, 1)

	// An event of the application: its SourceNode and the notifiers named.
	s.ReportEvent(&BaseEvent{SourceNode: level.ID(), Severity: 1}, areaB.ID())
	counts(1, 1, 1, 1, 0, 0, 1)
	// An audit event is one of the Server: the notifiers named only.
	s.SetAuditing(true)
	require.True(t, s.ReportAuditEvent(context.Background(), &BaseEvent{SourceNode: level.ID()}))
	counts(1, 0, 0, 0, 0, 0, 0)
	// That of a condition is reported as its events are (OPC 10000-9 §5.10).
	require.NoError(t, levelAlarm.Disable())
	for i, want := range []int{2, 2, 2, 0, 0, 0, 2} {
		require.Len(t, watch[i](), want, "%v", nodes[i])
	}
	s.SetAuditing(false)
	require.NoError(t, levelAlarm.Enable())
	for _, w := range watch {
		w()
	}

	// ConditionRefresh reports to each notifier the conditions below it (OPC
	// 10000-9 §5.5.7).
	for i, want := range map[int]int{0: 2, 1: 2, 2: 2, 3: 1, 5: 0} {
		sess := s.sb.NewSession()
		sub := s.MonitoredItemService.Subs[uint32(i+1)][0].Sub
		sub.Session = sess
		s.SubscriptionService.Mu.Lock()
		s.SubscriptionService.Subs[sub.ID] = sub
		s.SubscriptionService.Mu.Unlock()
		ctx := context.WithValue(context.Background(), methodCallerKey{}, &MethodCaller{SessionID: sess.ID})
		require.Equal(t, ua.StatusOK, s.conditionRefresh(ctx, sub.ID, 0, false), "%v", nodes[i])
		evs := watch[i]()
		require.Len(t, evs, want+2, "%v", nodes[i])
	}
}

// The source of a condition is the target of a HasEventSource Reference or a
// subtype (OPC 10000-9 §5.12); that of HasNotifier is an Object (OPC 10000-3
// §7.18).
func TestConditionSourceReferences(t *testing.T) {
	s, ns, pump := alarmTestServer(t)
	level := ns.AddNode(NewVariableNode(ua.NewStringNodeID(ns.ID(), "Level"), "Level", 1.0))
	area := addObject(ns, "Area")
	area.AddRef(addObject(ns, "Below"), RefType(id.HasNotifier), true)
	extra := addObject(ns, "Extra")
	for name, src := range map[string]*ua.NodeID{"A": pump.ID(), "B": level.ID(), "C": ua.NewStringNodeID(ns.ID(), "Below")} {
		_, err := s.AddCondition(ConditionConfig{Name: name, Source: src, Notifiers: []*ua.NodeID{extra.ID(), level.ID(), ua.NewStringNodeID(9, "gone")}})
		require.NoError(t, err)
	}
	server := s.Node(ua.NewNumericNodeID(0, id.Server))
	require.True(t, hasForwardRef(server, pump.ID(), id.HasNotifier))
	require.True(t, hasForwardRef(server, level.ID(), id.HasEventSource))
	require.False(t, hasForwardRef(server, level.ID(), id.HasNotifier))
	require.False(t, hasForwardRef(server, ua.NewStringNodeID(ns.ID(), "Below"), id.HasNotifier), "another notifier has it")

	bits := func(n *Node) any { return ns.Attribute(n.ID(), ua.AttributeIDEventNotifier).Value.Value() }
	require.Equal(t, byte(1), bits(pump))
	require.Equal(t, byte(1), bits(extra))
	require.Equal(t, byte(0), bits(area), "not a notifier of a condition")
	require.Equal(t, ua.StatusBadAttributeIDInvalid, ns.Attribute(level.ID(), ua.AttributeIDEventNotifier).Status)

	// A Server Object named as a notifier is the server's own copy.
	_, err := s.AddCondition(ConditionConfig{Name: "D", Source: pump.ID(), Notifiers: []*ua.NodeID{ua.NewNumericNodeID(0, id.ObjectsFolder)}})
	require.NoError(t, err)
	require.Equal(t, byte(1), eventNotifierOf(s.Node(ua.NewNumericNodeID(0, id.ObjectsFolder))))
	other := newTestServer()
	require.Equal(t, byte(0), eventNotifierOf(other.Node(ua.NewNumericNodeID(0, id.ObjectsFolder))))
}

// The Server Object is the root notifier: "its EventNotifier Attribute shall
// be set providing Events" (OPC 10000-5 §8.3.2).
func TestServerObjectEventNotifier(t *testing.T) {
	s := newTestServer()
	require.Equal(t, byte(ua.EventNotifierTypeSubscribeToEvents), eventNotifierOf(s.Node(ua.NewNumericNodeID(0, id.Server))))
}

// Event items are for the nodes whose EventNotifier has the SubscribeToEvents
// bit (OPC 10000-3 §8.59, OPC 10000-4 §5.13.2).
func TestCreateEventItemNodes(t *testing.T) {
	s, ns, pump := alarmTestServer(t)
	level := ns.AddNode(NewVariableNode(ua.NewStringNodeID(ns.ID(), "Level"), "Level", 1.0))
	require.NoError(t, level.SetAttribute(ua.AttributeIDEventNotifier, DataValueFromValue(byte(1))))
	hist := addObject(ns, "Hist")
	require.NoError(t, hist.SetAttribute(ua.AttributeIDEventNotifier, DataValueFromValue(byte(ua.EventNotifierTypeHistoryRead))))
	notifier := addObject(ns, "Notifier")
	require.NoError(t, notifier.SetAttribute(ua.AttributeIDEventNotifier, DataValueFromValue(byte(1))))
	bare := addObject(ns, "Bare")
	require.NoError(t, bare.SetAttribute(ua.AttributeIDEventNotifier, &ua.DataValue{}))
	view := addObject(ns, "View")
	view.SetNodeClass(ua.NodeClassView)
	require.NoError(t, view.SetAttribute(ua.AttributeIDEventNotifier, DataValueFromValue(byte(1))))
	typ := ns.AddNode(NewNode(ua.NewStringNodeID(ns.ID(), "T"), Attributes{
		ua.AttributeIDNodeClass: DataValueFromValue(uint32(ua.NodeClassObjectType)),
	}, nil, nil))
	m := NewMapNamespace(s, "urn:test:map")
	m.SetValue("k", int32(1))

	_, hdr := newItemTestSub(t, s, 1)
	for _, tc := range []struct {
		n    *ua.NodeID
		want ua.StatusCode
	}{
		{ua.NewNumericNodeID(0, id.Server), ua.StatusOK},
		{notifier.ID(), ua.StatusOK},
		{view.ID(), ua.StatusOK},
		{pump.ID(), ua.StatusBadNotSupported},
		{bare.ID(), ua.StatusBadNotSupported},
		{hist.ID(), ua.StatusBadNotSupported},
		{ua.NewNumericNodeID(0, id.ObjectsFolder), ua.StatusBadNotSupported},
		{level.ID(), ua.StatusBadAttributeIDInvalid},
		{typ.ID(), ua.StatusBadAttributeIDInvalid},
		{ua.NewStringNodeID(m.ID(), "k"), ua.StatusBadAttributeIDInvalid},
		{ua.NewStringNodeID(99, "nons"), ua.StatusBadNodeIDUnknown},
	} {
		req := eventItemRequest(10, true)
		req.ItemToMonitor.NodeID = tc.n
		resp, err := s.MonitoredItemService.CreateMonitoredItems(context.Background(), nil, &ua.CreateMonitoredItemsRequest{
			RequestHeader: hdr, SubscriptionID: 1, TimestampsToReturn: ua.TimestampsToReturnBoth,
			ItemsToCreate: []*ua.MonitoredItemCreateRequest{req},
		}, 1)
		require.NoError(t, err)
		require.Equal(t, tc.want, resp.(*ua.CreateMonitoredItemsResponse).Results[0].StatusCode, "%v", tc.n)
	}
	require.Equal(t, ua.StatusBadNodeIDUnknown, s.eventNotifierStatus(ua.NewStringNodeID(99, "nons")))
}

// The EventNotifier of the Objects of a NodeSet is imported, so that their
// events can be subscribed to (OPC 10000-3 §5.5.1).
func TestImportEventNotifier(t *testing.T) {
	s := newTestServer()
	require.NoError(t, s.ImportNodeSetXML([]byte(`<UANodeSet xmlns="http://opcfoundation.org/UA/2011/03/UANodeSet.xsd">
  <NamespaceUris><Uri>urn:test:import</Uri></NamespaceUris>
  <UAObject NodeId="ns=1;i=1" BrowseName="1:On" EventNotifier="5"/>
  <UAObject NodeId="ns=1;i=2" BrowseName="1:Off"/>
</UANodeSet>`)))
	ns, err := s.Namespace(1)
	require.NoError(t, err)
	read := func(i uint32) any {
		return ns.Attribute(ua.NewNumericNodeID(1, i), ua.AttributeIDEventNotifier).Value.Value()
	}
	require.Equal(t, byte(5), read(1))
	require.Equal(t, byte(0), read(2))
}

// With auditing on the actions of the server and of the application on a
// condition are audited as the Methods are, the SourceName tells that no
// Method was called (OPC 10000-9 §5.10.1, §5.10.3, §5.10.9, §5.10.10).
func TestAuditInternalActions(t *testing.T) {
	s, ns, src, clk := clockedAlarmServer(t)
	c, err := s.AddCondition(ConditionConfig{Name: "A", Source: src.ID(), Confirmable: true, Shelving: true,
		Suppressible: true, Serviceable: true, Silenceable: true, Latching: true})
	require.NoError(t, err)
	group, err := s.AddAlarmGroup(AlarmGroupConfig{Name: "G", Namespace: ns, Suppression: true})
	require.NoError(t, err)
	require.NoError(t, group.AddMember(c))
	events := watchFields(t, s, ua.NewNumericNodeID(0, id.Server), 1, "EventType", "SourceName", "SourceNode", "MethodId", "Status",
		"ClientUserId", "ConditionEventId", "Comment", "InputArguments")
	audits := func() []map[string]any {
		var out []map[string]any
		for _, ev := range events() {
			if name, _ := ev["SourceName"].(string); name != "Pump" {
				out = append(out, ev)
			}
		}
		return out
	}
	update := func(u ConditionUpdate) func() error { return func() error { return c.Update(u) } }
	shelve := func(state ShelvingState, m *uamethod.Method, args ...*ua.Variant) {
		t.Helper()
		_, sc := callRole(t, s, callerCtx(nil), c.NodeID(), m.NodeID(0), args...)
		require.Equal(t, ua.StatusOK, sc)
		require.Equal(t, state, c.State().Shelving)
	}
	require.NoError(t, c.SetActive(true))
	require.Empty(t, audits(), "auditing is off")
	s.SetAuditing(true)

	for _, tc := range []struct {
		name string
		typ  uint32
		f    func() error
	}{
		{"Acknowledge", id.AuditConditionAcknowledgeEventType, update(ConditionUpdate{Acked: ptr(true)})},
		{"Confirm", id.AuditConditionConfirmEventType, update(ConditionUpdate{Confirmed: ptr(true)})},
		{"Suppress", id.AuditConditionSuppressionEventType, func() error { return group.SetSuppressing(true) }},
		{"Unsuppress", id.AuditConditionSuppressionEventType, func() error { return group.SetSuppressing(false) }},
		{"RemoveFromService", id.AuditConditionOutOfServiceEventType, update(ConditionUpdate{OutOfService: ptr(true)})},
		{"PlaceInService", id.AuditConditionOutOfServiceEventType, update(ConditionUpdate{OutOfService: ptr(false)})},
		{"", 0, update(ConditionUpdate{Silenced: ptr(false)})},
		{"Silence", id.AuditConditionSilenceEventType, update(ConditionUpdate{Silenced: ptr(true)})},
		{"", 0, update(ConditionUpdate{Acked: ptr(false), Confirmed: ptr(false)})},
		{"Reset", id.AuditConditionResetEventType, update(ConditionUpdate{Latched: ptr(false)})},
		{"", 0, update(ConditionUpdate{Latched: ptr(true)})},
		{"Unshelve", id.AuditConditionShelvingEventType, func() error {
			shelve(OneShotShelved, uamethod.ShelvedStateMachineTypeOneShotShelve)
			require.Len(t, audits(), 1)
			return c.SetActive(false)
		}},
		{"Unshelve", id.AuditConditionShelvingEventType, func() error {
			shelve(TimedShelved, uamethod.ShelvedStateMachineTypeTimedShelve, ua.MustVariant(1000.0))
			require.Len(t, audits(), 1)
			clk.Advance(time.Second)
			require.Equal(t, Unshelved, c.State().Shelving)
			return nil
		}},
		{"Disable", id.AuditConditionEnableEventType, c.Disable},
		{"Enable", id.AuditConditionEnableEventType, c.Enable},
	} {
		last := c.State().EventID
		require.NoError(t, tc.f(), tc.name)
		evs := audits()
		if tc.name == "" {
			require.Empty(t, evs)
			continue
		}
		require.Len(t, evs, 1, tc.name)
		ev := evs[0]
		require.Equal(t, "Internal/"+tc.name, ev["SourceName"])
		require.True(t, ev["EventType"].(*ua.NodeID).Equal(ua.NewNumericNodeID(0, tc.typ)), tc.name)
		require.True(t, ev["SourceNode"].(*ua.NodeID).Equal(c.NodeID()), "the ConditionId (OPC 10000-9 §5.10.2)")
		require.Equal(t, tc.name, id.MethodName(ev["MethodId"].(*ua.NodeID).IntID())[len(id.MethodName(ev["MethodId"].(*ua.NodeID).IntID()))-len(tc.name):])
		require.Equal(t, true, ev["Status"])
		require.Equal(t, "", ev["ClientUserId"])
		if tc.typ == id.AuditConditionAcknowledgeEventType || tc.typ == id.AuditConditionConfirmEventType {
			require.Equal(t, last, ev["ConditionEventId"], "the event that was acknowledged (OPC 10000-9 §5.10.6)")
			require.Equal(t, &ua.LocalizedText{}, ev["Comment"])
		} else {
			require.Empty(t, ev["InputArguments"])
		}
	}
	s.SetAuditing(false)
	require.NoError(t, c.Disable())
	require.Empty(t, audits())
}

// The SourceName of the audit events of Methods: "Attribute/Call" (OPC
// 10000-5 §6.4.27), for those of conditions "Method/" and the name (OPC
// 10000-9 §5.10.2).
func TestMethodAuditSourceName(t *testing.T) {
	s, _, src := alarmTestServer(t)
	ev := s.methodAuditEvent(context.Background(), id.AuditUpdateMethodEventType, ua.NewNumericNodeID(0, id.AlarmMetricsTypeReset), src.ID(), "Metrics", nil, nil, ua.StatusOK)
	require.Equal(t, "Attribute/Call", ev.SourceName)
	require.Equal(t, "Reset of Metrics", ev.Message.Text)
	c, err := s.AddCondition(ConditionConfig{Name: "A", Source: src.ID()})
	require.NoError(t, err)
	ev = c.auditEvent(context.Background(), uamethod.ConditionTypeAddComment, id.AuditConditionCommentEventType, ua.NewNumericNodeID(0, id.ConditionTypeAddComment), nil, nil, ua.StatusOK)
	require.Equal(t, "Method/AddComment", ev.SourceName)
}

// The Properties of ConditionType (OPC 10000-9 §5.5.2, OPC 10000-5 §6.4.2).
func TestConditionFieldRules(t *testing.T) {
	s, ns, src, clk := clockedAlarmServer(t)
	class := ns.AddNode(NewNode(ua.NewStringNodeID(ns.ID(), "Class"), Attributes{
		ua.AttributeIDNodeClass:   DataValueFromValue(uint32(ua.NodeClassObjectType)),
		ua.AttributeIDBrowseName:  DataValueFromValue(&ua.QualifiedName{NamespaceIndex: ns.ID(), Name: "ClassType"}),
		ua.AttributeIDDisplayName: DataValueFromValue(ua.NewLocalizedTextWithLocale("Klasse", "de")),
	}, nil, nil))
	c, err := s.AddCondition(ConditionConfig{Name: "A", Source: src.ID(), ConditionClassID: class.ID(), Confirmable: true, Silenceable: true, Severity: 1000})
	require.NoError(t, err)
	created := clk.Now()

	// "ConditionClassName provides the DisplayName of the ConditionClassType".
	require.Equal(t, ua.NewLocalizedTextWithLocale("Klasse", "de"), field(t, c, "ConditionClassName"))
	for name, want := range map[string]string{"": "BaseConditionClassType", "Mine": "Mine"} {
		d, err := s.AddCondition(ConditionConfig{Name: "D" + name, Source: src.ID(), ConditionClassName: name})
		require.NoError(t, err)
		require.Equal(t, want, field(t, d, "ConditionClassName").(*ua.LocalizedText).Text)
	}
	d, err := s.AddCondition(ConditionConfig{Name: "E", Source: src.ID(), ConditionClassID: ua.NewStringNodeID(ns.ID(), "gone")})
	require.NoError(t, err)
	require.Equal(t, "BaseConditionClassType", field(t, d, "ConditionClassName").(*ua.LocalizedText).Text)

	// LastSeverity: "Initially this Variable contains a zero value; it will
	// return a value only after a severity change".
	require.Equal(t, uint16(0), field(t, c, "LastSeverity"))
	require.NoError(t, c.SetSeverity(1000))
	require.Equal(t, uint16(0), field(t, c, "LastSeverity"))
	// The Severity is 1 to 1000.
	require.ErrorIs(t, c.SetSeverity(0), ErrConditionSeverity)
	require.ErrorIs(t, c.SetSeverity(1001), ErrConditionSeverity)
	_, err = s.AddCondition(ConditionConfig{Name: "F", Source: src.ID(), Severity: 1001})
	require.ErrorIs(t, err, ErrConditionSeverity)
	clk.Advance(time.Minute)
	require.NoError(t, c.SetSeverity(1))
	require.Equal(t, uint16(1000), field(t, c, "LastSeverity"))

	// SourceTimestamp "shall be the same time that would be returned from the
	// Read Service inside the DataValue structure" (OPC 10000-9 §5.3).
	for name, at := range map[string]time.Time{"LastSeverity": created.Add(time.Minute), "Quality": created, "Comment": created} {
		require.Equal(t, at, field(t, c, name+"/SourceTimestamp"), name)
		n := s.childNamed(s.Node(c.NodeID()), id.HasComponent, name)
		dv := n.Value()
		require.Equal(t, at, dv.SourceTimestamp, name)
		require.NotZero(t, dv.EncodingMask&ua.DataValueSourceTimestamp, name)
	}

	// ClientUserId: "the identity of the user who inserted the most recent
	// Comment"; an Acknowledge without one inserts none.
	require.NoError(t, c.SetActive(true))
	ctx := callerCtx(&ua.UserNameIdentityToken{UserName: "bob"})
	call := func(m *uamethod.Method, text string) {
		t.Helper()
		_, sc := callRole(t, s, ctx, c.NodeID(), m.NodeID(0), ua.MustVariant(c.State().EventID), ua.MustVariant(ua.NewLocalizedText(text)))
		require.Equal(t, ua.StatusOK, sc)
	}
	call(uamethod.AcknowledgeableConditionTypeAcknowledge, "")
	require.Equal(t, "", field(t, c, "ClientUserId"))
	// "Acknowledging an Alarm shall automatically silence an Alarm" (§5.8.2).
	require.True(t, c.State().Silenced)
	require.Equal(t, clk.Now(), field(t, c, "SilenceState/TransitionTime"))
	call(uamethod.AcknowledgeableConditionTypeConfirm, "seen")
	require.Equal(t, "bob", field(t, c, "ClientUserId"))
	ctx = callerCtx(&ua.UserNameIdentityToken{UserName: "eve"})
	_, sc := callRole(t, s, ctx, c.NodeID(), uamethod.AlarmConditionTypeSilence.NodeID(0))
	require.Equal(t, ua.StatusOK, sc)
	require.Equal(t, "bob", field(t, c, "ClientUserId"))
}

// "The retain bit on the current Event is True, as long as any
// ConditionBranches require Operator input"; the transition of Retain to
// False is reported (OPC 10000-9 §5.5.2).
func TestRetainWithBranches(t *testing.T) {
	s, _, src := alarmTestServer(t)
	c, err := s.AddCondition(ConditionConfig{Name: "A", Source: src.ID(), Branching: true})
	require.NoError(t, err)
	events := watchFields(t, s, src.ID(), 1, "EventId", "BranchId", "Retain")
	trunk := func(ev map[string]any) bool { return ev["BranchId"].(*ua.NodeID).Equal(ua.NewTwoByteNodeID(0)) }
	ackTrunk := func() {
		t.Helper()
		_, sc := callRole(t, s, callerCtx(nil), c.NodeID(), uamethod.AcknowledgeableConditionTypeAcknowledge.NodeID(0),
			ua.MustVariant(c.State().EventID), ua.MustVariant(&ua.LocalizedText{}))
		require.Equal(t, ua.StatusOK, sc)
	}
	// Two branches that wait for an acknowledgement, the condition itself is
	// acknowledged and inactive.
	setup := func() {
		t.Helper()
		for range 3 {
			require.NoError(t, c.SetActive(true))
			require.NoError(t, c.SetActive(false))
		}
		ackTrunk()
		require.Len(t, c.Branches(), 2)
		evs := events()
		last := evs[len(evs)-1]
		require.True(t, trunk(last))
		require.Equal(t, true, last["Retain"], "the branches require operator input")
		require.True(t, c.State().Retain)
	}
	endsWith := func(want ...bool) {
		t.Helper()
		evs := events()
		require.Len(t, evs, len(want))
		for i, w := range want {
			require.Equal(t, w, trunk(evs[i]))
			require.Equal(t, false, evs[i]["Retain"])
		}
	}

	setup()
	// Acknowledged one after the other: the condition is reported with the
	// last one.
	for i, want := range [][]bool{{false}, {false, true}} {
		_, sc := callRole(t, s, callerCtx(nil), c.NodeID(), uamethod.AcknowledgeableConditionTypeAcknowledge.NodeID(0),
			ua.MustVariant(c.Branches()[0].EventID), ua.MustVariant(&ua.LocalizedText{}))
		require.Equal(t, ua.StatusOK, sc, i)
		endsWith(want...)
	}
	require.False(t, c.State().Retain)

	setup()
	for _, want := range [][]bool{{false}, {false, true}} {
		require.NoError(t, c.DeleteBranch(c.Branches()[0].BranchID))
		endsWith(want...)
	}

	setup()
	require.NoError(t, c.Disable())
	endsWith(false, false, true)
	require.NoError(t, c.Enable())
	require.False(t, c.State().Retain)

	// A branch that requires nothing does not retain the condition.
	bid, err := c.CreateBranch()
	require.NoError(t, err)
	require.False(t, c.State().Retain)
	events()
	require.NoError(t, c.DeleteBranch(bid))
	endsWith(false)
}

// "The Alarm active time is set to the time of the re-alarm" (OPC 10000-9
// §5.8.2); the time the alarm was active counts from its activation.
func TestReAlarmActiveTime(t *testing.T) {
	s, ns, src, clk := clockedAlarmServer(t)
	m, err := s.AddAlarmMetrics(AlarmMetricsConfig{Parent: src.ID(), Namespace: ns, Name: "Metrics"})
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = s.RemoveAlarmMetrics(m.NodeID()) })
	c, err := s.AddCondition(ConditionConfig{Name: "A", Source: src.ID(), ReAlarmTime: time.Minute})
	require.NoError(t, err)
	require.NoError(t, c.SetActive(true))
	clk.Advance(time.Minute)
	require.Equal(t, clk.Now(), field(t, c, "ActiveState/TransitionTime"))
	clk.Advance(30 * time.Second)
	require.NoError(t, c.SetActive(false))
	require.Equal(t, 90*time.Second, m.Values().MaximumActiveState)
}
