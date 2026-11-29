// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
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
	require.True(t, receives(true))
}
