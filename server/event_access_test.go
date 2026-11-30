// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
	"github.com/stretchr/testify/require"
)

// eventAccessFixture is an accessFixture with an event item of the Server
// object.
func eventAccessFixture(t *testing.T) (*samplerFixture, *accessSwitch, *MonitoredItem) {
	t.Helper()
	f, ac := accessFixture(t)
	item := f.add(1, ua.NewNumericNodeID(0, id.Server), func(mi *MonitoredItem) {
		mi.isEvent = true
		mi.Req.ItemToMonitor.AttributeID = ua.AttributeIDEventNotifier
	})
	f.srv.eventItems.register(item.ID, &EventMonitoredItem{})
	return f, ac, item
}

// "A Client only receives an Event if this bit is set on the Node identified
// by the EventTypeId field and on the Node identified by the SourceNode field"
// (Part 3 §8.55), for every event, when it occurs, when it is published and
// when it is sent again.
//
// Regression: only audit events were checked, and only their EventType.
func TestEventAccess_ReceiveEvents(t *testing.T) {
	f, _, _ := eventAccessFixture(t)
	f.srv.cfg.accessController = NewRBACAccessController(f.srv)
	operator := []*ua.NodeID{ua.RoleOperator.NodeID()}
	f.sub.Session.setRoles(operator)
	perms := func(p ua.PermissionType) []*ua.RolePermissionType {
		return []*ua.RolePermissionType{{RoleID: ua.RoleOperator.NodeID(), Permissions: p}}
	}
	mk := func(name string, class ua.NodeClass, rp []*ua.RolePermissionType) *ua.NodeID {
		n := NewNode(f.node(name), Attributes{
			ua.AttributeIDNodeClass:  DataValueFromValue(uint32(class)),
			ua.AttributeIDBrowseName: DataValueFromValue(&ua.QualifiedName{NamespaceIndex: f.ns.ID(), Name: name}),
		}, nil, nil)
		n.rolePermissions = rp
		f.ns.AddNode(n)
		return n.ID()
	}
	all := ua.PermissionTypeBrowse | ua.PermissionTypeRead
	openType, closedType := mk("OpenType", ua.NodeClassObjectType, perms(all|ua.PermissionTypeReceiveEvents)), mk("ClosedType", ua.NodeClassObjectType, perms(all))
	openSource, closedSource := mk("OpenSource", ua.NodeClassObject, perms(all|ua.PermissionTypeReceiveEvents)), mk("ClosedSource", ua.NodeClassObject, perms(all))
	plain := mk("Plain", ua.NodeClassObject, nil)

	emit := func(eventType, source *ua.NodeID, audit bool) {
		f.srv.emitEvent(ua.NewNumericNodeID(0, id.Server), &BaseEvent{EventType: eventType, SourceNode: source, audit: audit}, false)
	}
	for name, c := range map[string]struct {
		eventType, source *ua.NodeID
		want              int
	}{
		"both":                {openType, openSource, 1},
		"not the EventType":   {closedType, openSource, 0},
		"not the SourceNode":  {openType, closedSource, 0},
		"neither":             {closedType, closedSource, 0},
		"without permissions": {openType, plain, 1},
		"no SourceNode":       {openType, nil, 1},
		"unknown nodes":       {f.node("nosuch"), f.node("nosuch"), 1},
	} {
		for _, audit := range []bool{false, true} {
			want := c.want
			if audit && f.srv.Node(c.eventType) == nil {
				want = 0 // that of the AuditEventType
			}
			emit(c.eventType, c.source, audit)
			evs, sent, _ := f.sub.takeEvents(0, true)
			require.Len(t, evs, want, "%s audit=%v", name, audit)
			require.Len(t, sent, want, name)
		}
	}

	// A change of the rights between the event, the Publish response and
	// Republish.
	source := f.srv.Node(openSource)
	emit(openType, openSource, false)
	emit(openType, plain, false)
	evs, sent, _ := f.sub.takeEvents(0, true)
	require.Len(t, evs, 2)
	f.sub.storeSentMessage(&ua.NotificationMessage{SequenceNumber: 1}, sent)
	require.NotNil(t, f.sub.resendable(1))
	emit(openType, openSource, false)
	emit(openType, plain, false)
	source.rolePermissions = perms(all)
	evs, sent, _ = f.sub.takeEvents(0, true)
	require.Len(t, evs, 1)
	require.Len(t, sent, 1)
	f.srv.diag.subCounters(f.sub.ID)
	require.Nil(t, f.sub.resendable(1))
	require.Equal(t, uint32(1), f.srv.diag.subscriptionDiagnostics(f.sub).DiscardedMessageCount, "discarded before it was acknowledged")

	// And of the roles of the session.
	source.rolePermissions = perms(all | ua.PermissionTypeReceiveEvents)
	emit(openType, openSource, false)
	f.sub.Session.setRoles([]*ua.NodeID{ua.RoleObserver.NodeID()})
	evs, _, _ = f.sub.takeEvents(0, true)
	require.Empty(t, evs)
	f.sub.Session.setRoles(operator)
	emit(openType, openSource, false)
	evs, _, _ = f.sub.takeEvents(0, true)
	require.Len(t, evs, 1)
}

// The AccessRestrictions of the notifier hold for its event items, when they
// are created and for each event (Part 3 §8.56).
//
// Regression: they were checked for data items only.
func TestEventAccess_Restrictions(t *testing.T) {
	f, _, item := eventAccessFixture(t)
	server := f.srv.Node(ua.NewNumericNodeID(0, id.Server))
	restrict := func(ar ua.AccessRestrictionType) {
		server.mu.Lock()
		server.attr[ua.AttributeIDAccessRestrictions] = DataValueFromValue(uint16(ar))
		server.mu.Unlock()
	}
	emit := func() int {
		f.srv.deliverToItem(item, &BaseEvent{EventType: ua.NewNumericNodeID(0, id.BaseEventType)}, false, false)
		evs, _, _ := f.sub.takeEvents(0, true)
		return len(evs)
	}
	require.Equal(t, 1, emit())
	restrict(ua.AccessRestrictionTypeSigningRequired)
	require.Equal(t, 0, emit())
	rv := &ua.ReadValueID{NodeID: server.ID(), AttributeID: ua.AttributeIDEventNotifier}
	require.Equal(t, ua.StatusBadSecurityModeInsufficient, f.srv.checkMonitorRead(context.Background(), scNone(), f.sub.Session, rv))
	require.Equal(t, ua.StatusOK, f.srv.checkMonitorRead(context.Background(), scNone(), f.sub.Session, nil), "no node to restrict")
	restrict(ua.AccessRestrictionTypeNone)
	require.Equal(t, ua.StatusOK, f.srv.checkMonitorRead(context.Background(), scNone(), f.sub.Session, rv))
	require.Equal(t, 1, emit())

	// An event queued before the node was restricted.
	f.srv.deliverToItem(item, &BaseEvent{EventType: ua.NewNumericNodeID(0, id.BaseEventType)}, false, false)
	restrict(ua.AccessRestrictionTypeEncryptionRequired)
	evs, _, _ := f.sub.takeEvents(0, true)
	require.Empty(t, evs)
}

// scMode returns a channel with a security mode.
func scMode(mode ua.MessageSecurityMode) *uasc.SecureChannel {
	return uasc.NewCryptoChannel(&uasc.Config{SecurityMode: mode, SecurityPolicyURI: ua.SecurityPolicyURIBasic256Sha256})
}

// The AccessRestrictions of the EventType and of the SourceNode hold for the
// events of every notifier, by the channel that the Session has at the time: when
// the event occurs, is published and is sent again (Part 3 §8.55, §8.56; Part 2
// §3.1.1).
func TestEventAccess_TypeAndSourceRestrictions(t *testing.T) {
	f, _, item := eventAccessFixture(t)
	f.srv.cfg.accessController = DefaultAccessController{}
	sess := f.sub.Session
	over := func(mode ua.MessageSecurityMode) { sess.channel.Store(scMode(mode)) }
	none, encrypted := ua.MessageSecurityModeNone, ua.MessageSecurityModeSignAndEncrypt
	typ := f.ns.AddNode(NewNode(f.node("Type"), Attributes{ua.AttributeIDNodeClass: DataValueFromValue(uint32(ua.NodeClassObjectType))}, nil, nil))
	source := f.ns.AddNode(NewNode(f.node("Source"), Attributes{ua.AttributeIDNodeClass: DataValueFromValue(uint32(ua.NodeClassObject))}, nil, nil))
	restrict := func(n *Node, ar ua.AccessRestrictionType) {
		t.Helper()
		require.NoError(t, n.SetAttribute(ua.AttributeIDAccessRestrictions, DataValueFromValue(uint16(ar))))
	}
	emit := func(eventType, sourceNode *ua.NodeID) {
		f.srv.deliverToItem(item, &BaseEvent{EventType: eventType, SourceNode: sourceNode}, false, false)
	}
	taken := func() int {
		evs, _, _ := f.sub.takeEvents(0, true)
		return len(evs)
	}
	receives := func(mode ua.MessageSecurityMode, eventType, sourceNode *ua.NodeID) bool {
		over(mode)
		emit(eventType, sourceNode)
		return taken() == 1
	}
	base := ua.NewNumericNodeID(0, id.BaseEventType)
	for _, n := range []*Node{typ, source} {
		require.True(t, receives(none, typ.ID(), source.ID()))
		restrict(n, ua.AccessRestrictionTypeEncryptionRequired)
		require.False(t, receives(none, typ.ID(), source.ID()))
		require.False(t, receives(ua.MessageSecurityModeSign, typ.ID(), source.ID()))
		require.True(t, receives(encrypted, typ.ID(), source.ID()))
		require.True(t, receives(none, base, nil), "a null SourceNode")
		restrict(n, ua.AccessRestrictionTypeSigningRequired)
		require.False(t, receives(none, typ.ID(), source.ID()))
		require.True(t, receives(ua.MessageSecurityModeSign, typ.ID(), source.ID()))
		require.NoError(t, n.SetAttribute(ua.AttributeIDAccessRestrictions, &ua.DataValue{Value: ua.MustVariant(nil)}))
	}

	// The defaults of the namespace, which those of a node replace.
	require.NoError(t, f.srv.SetNamespaceDefaults(f.ns.Name(), NamespaceDefaults{
		HasAccessRestrictions: true, AccessRestrictions: ua.AccessRestrictionTypeEncryptionRequired}))
	require.False(t, receives(none, base, source.ID()))
	require.False(t, receives(none, typ.ID(), nil))
	require.True(t, receives(none, base, nil))
	require.True(t, receives(encrypted, typ.ID(), source.ID()))
	restrict(source, 0)
	require.True(t, receives(none, base, source.ID()))

	// A queued event, and a Session that is activated over another channel.
	over(encrypted)
	restrict(source, ua.AccessRestrictionTypeEncryptionRequired)
	emit(base, source.ID())
	over(none)
	require.Zero(t, taken())
	over(encrypted)
	emit(base, source.ID())
	require.Equal(t, 1, taken())
	over(none)
	restrict(source, 0)
	emit(base, source.ID())
	restrict(source, ua.AccessRestrictionTypeSigningRequired)
	require.Zero(t, taken(), "restricted since it occurred")

	// A message that is sent again.
	for seq, change := range map[uint32]func(){
		1: func() { over(none) },
		2: func() { restrict(typ, ua.AccessRestrictionTypeEncryptionRequired); over(ua.MessageSecurityModeSign) },
	} {
		over(encrypted)
		emit(typ.ID(), source.ID())
		evs, sent, _ := f.sub.takeEvents(0, true)
		require.Len(t, evs, 1)
		f.sub.storeSentMessage(&ua.NotificationMessage{SequenceNumber: seq}, sent)
		require.NotNil(t, f.sub.resendable(seq))
		f.srv.diag.subCounters(f.sub.ID)
		change()
		require.Nil(t, f.sub.resendable(seq))
	}
}

// sourceSwitch is an EventSourceAccessController only.
type sourceSwitch struct {
	DefaultAccessController
	status atomic.Uint32
	panics atomic.Bool
	source atomic.Pointer[ua.NodeID]
}

func (a *sourceSwitch) CheckReceiveEventsFrom(_ context.Context, _ *Session, _, source *ua.NodeID) ua.StatusCode {
	if a.panics.Load() {
		panic("boom")
	}
	a.source.Store(source)
	return ua.StatusCode(a.status.Load())
}

// An EventSourceAccessController decides about every event; an
// EventAccessController about audit events, as before.
func TestEventAccess_Controllers(t *testing.T) {
	f, ac, item := eventAccessFixture(t)
	receives := func(audit bool) bool {
		f.srv.deliverToItem(item, &BaseEvent{EventType: ua.NewNumericNodeID(0, id.BaseEventType), SourceNode: f.node("rw_int32"), audit: audit}, false, false)
		evs, _, _ := f.sub.takeEvents(0, true)
		return len(evs) == 1
	}
	require.False(t, receives(true), "the RolePermissions of an audit EventType")
	f.sub.Session.setRoles(adminRoles())
	require.True(t, receives(true))
	ac.events.Store(uint32(ua.StatusBadUserAccessDenied))
	require.True(t, receives(false))
	require.False(t, receives(true))

	src := &sourceSwitch{}
	f.srv.cfg.accessController = src
	require.True(t, receives(false))
	require.True(t, src.source.Load().Equal(f.node("rw_int32")))
	require.True(t, receives(true))
	src.status.Store(uint32(ua.StatusBadUserAccessDenied))
	require.False(t, receives(false))
	require.False(t, receives(true))
	src.status.Store(uint32(ua.StatusOK))
	src.panics.Store(true)
	require.False(t, receives(false), "an AccessController that panics denies")
	src.panics.Store(false)
	require.True(t, receives(false))

	f.sub.Session = nil
	require.False(t, receives(false), "no session")
	f.srv.cfg.accessController = ac
	require.True(t, receives(false))
	require.False(t, receives(true), "no session")
	f.srv.cfg.accessController = nil
	require.True(t, receives(false))
	require.False(t, receives(true), "no session")
}

// TestEventAccess_UnauthenticatedChannel: TLS of opc.https counts for what is
// delivered to a session that is activated on the channel (Part 6 §7.4.1).
func TestEventAccess_UnauthenticatedChannel(t *testing.T) {
	srv := newTestServer()
	ns := NewNodeNameSpace(srv, "urn:test:unauthenticated")
	sess, _ := httpsSession(t, srv)
	source := ns.AddNewVariableStringNode("source", int32(1))
	item := func(nid *ua.NodeID, attr ua.AttributeID) *MonitoredItem {
		return &MonitoredItem{Sub: &Subscription{Session: sess}, Req: &ua.MonitoredItemCreateRequest{ItemToMonitor: &ua.ReadValueID{NodeID: nid, AttributeID: attr}}}
	}
	other := ua.NewNumericNodeID(0, id.Server)
	require.NoError(t, source.SetAttribute(ua.AttributeIDAccessRestrictions, DataValueFromValue(uint16(ua.AccessRestrictionTypeEncryptionRequired))))
	ev := func(nid *ua.NodeID) *BaseEvent {
		return &BaseEvent{EventType: ua.NewNumericNodeID(0, id.BaseEventType), SourceNode: nid}
	}
	for _, activated := range []bool{true, false} {
		sess.activated.Store(activated)
		require.Equal(t, activated, srv.mayReceive(item(other, ua.AttributeIDEventNotifier), ev(source.ID())), "SourceNode")
		require.Equal(t, activated, srv.mayReceive(item(source.ID(), ua.AttributeIDEventNotifier), ev(other)), "notifier")
		require.True(t, srv.mayReceive(item(other, ua.AttributeIDEventNotifier), ev(other)))
		for _, attr := range []ua.AttributeID{ua.AttributeIDValue, ua.AttributeIDEventNotifier} {
			require.Equal(t, activated, srv.checkMonitorRead(context.Background(), sess.channel.Load(), sess, item(source.ID(), attr).Req.ItemToMonitor) == ua.StatusOK)
		}
	}
}
