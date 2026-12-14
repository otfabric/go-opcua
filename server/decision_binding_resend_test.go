// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// changingController allows everything and, once, makes a change while it
// is asked: as another request or the application does meanwhile.
type changingController struct {
	DefaultAccessController
	mu sync.Mutex
	on func()
}

func (c *changingController) arm(f func()) {
	c.mu.Lock()
	c.on = f
	c.mu.Unlock()
}

func (c *changingController) once() {
	c.mu.Lock()
	f := c.on
	c.on = nil
	c.mu.Unlock()
	if f != nil {
		f()
	}
}

func (c *changingController) CheckRead(context.Context, *Session, *ua.NodeID) ua.StatusCode {
	c.once()
	return ua.StatusOK
}

func (c *changingController) CheckReceiveEventsFrom(context.Context, *Session, *ua.NodeID, *ua.NodeID) ua.StatusCode {
	c.once()
	return ua.StatusOK
}

// resendFixture is a samplerFixture whose session has the Operator role and a
// changingController.
func resendFixture(t *testing.T) (*samplerFixture, *changingController) {
	t.Helper()
	f := newSamplerFixture(t)
	ac := &changingController{}
	f.srv.cfg.accessController = ac
	f.sub.Session = f.srv.sb.NewSession()
	f.sub.Session.setRoles([]*ua.NodeID{ua.RoleOperator.NodeID()})
	return f, ac
}

func operatorMay(t *testing.T, n *Node, p ua.PermissionType) {
	t.Helper()
	require.NoError(t, n.SetAttribute(ua.AttributeIDRolePermissions, DataValueFromValue([]*ua.ExtensionObject{
		ua.NewExtensionObject(&ua.RolePermissionType{RoleID: ua.RoleOperator.NodeID(), Permissions: p})})))
}

// resendChange makes a change of kind to the Node nid, while the decision to
// send a message again is asked: "replaced" puts a Node in its place on which
// Operator may only browse, "revoked" takes the Operator role from the
// session, "restricted" leaves Operator only Browse on the Node.
func resendChange(t *testing.T, f *samplerFixture, nid *ua.NodeID, kind string) {
	t.Helper()
	switch kind {
	case "replaced":
		n := NewVariableNode(nid, "replacement", int32(99))
		f.ns.AddNode(n)
		operatorMay(t, n, ua.PermissionTypeBrowse)
	case "revoked":
		f.sub.Session.setRoles([]*ua.NodeID{ua.RoleObserver.NodeID()})
	case "restricted":
		operatorMay(t, f.srv.Node(nid), ua.PermissionTypeBrowse)
	}
}

// A message of the retransmission queue is sent again (Republish) only while
// the decision that it may be holds: about the Variable of a data change, the
// Roles of the session and the permissions.
func TestDecisionBinding_RepublishData(t *testing.T) {
	for _, kind := range []string{"replaced", "revoked", "restricted"} {
		t.Run(kind, func(t *testing.T) {
			f, ac := resendFixture(t)
			nid := f.node("rw_int32")
			operatorMay(t, f.srv.Node(nid), ua.PermissionTypeBrowse|ua.PermissionTypeRead)
			item := f.add(1, nid, nil)
			f.sub.storeSentMessage(&ua.NotificationMessage{SequenceNumber: 1}, []sentItem{{item: item}})
			require.NotNil(t, f.sub.resendable(1))
			waitAnnounced(t, f.srv) // whose samples ask the AccessController
			ac.arm(func() { resendChange(t, f, nid, kind) })
			require.Nil(t, f.sub.resendable(1))
		})
	}
}

// The same for an event, whose SourceNode changes.
func TestDecisionBinding_RepublishEvent(t *testing.T) {
	for _, kind := range []string{"replaced", "revoked", "restricted"} {
		t.Run(kind, func(t *testing.T) {
			f, ac := resendFixture(t)
			src := f.srv.Node(f.node("rw_int32"))
			operatorMay(t, src, ua.PermissionTypeBrowse|ua.PermissionTypeReceiveEvents)
			serverObj := ua.NewNumericNodeID(0, id.Server)
			item := f.add(1, serverObj, func(mi *MonitoredItem) {
				mi.isEvent = true
				mi.Req.ItemToMonitor.AttributeID = ua.AttributeIDEventNotifier
			})
			f.srv.eventItems.register(item.ID, &EventMonitoredItem{})
			f.srv.emitEvent(serverObj, &BaseEvent{EventType: ua.NewNumericNodeID(0, id.BaseEventType), SourceNode: src.ID()}, false)
			evs, sent, _ := f.sub.takeAll()
			require.Len(t, evs, 1)
			f.sub.storeSentMessage(&ua.NotificationMessage{SequenceNumber: 1}, sent)
			require.NotNil(t, f.sub.resendable(1))
			waitAnnounced(t, f.srv) // whose samples ask the AccessController
			ac.arm(func() { resendChange(t, f, src.ID(), kind) })
			require.Nil(t, f.sub.resendable(1))
		})
	}
}
