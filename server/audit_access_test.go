// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/channelsec"
	"github.com/otfabric/go-opcua/ua"
)

// auditSubtype adds an EventType beneath super.
func auditSubtype(s *Server, ns *NodeNameSpace, name string, super *Node) *Node {
	n := ns.AddNode(NewNode(ua.NewStringNodeID(ns.ID(), name), Attributes{
		ua.AttributeIDNodeClass:  DataValueFromValue(uint32(ua.NodeClassObjectType)),
		ua.AttributeIDBrowseName: DataValueFromValue(&ua.QualifiedName{NamespaceIndex: ns.ID(), Name: name}),
	}, nil, nil))
	super.AddRef(n, id.HasSubtype, true)
	return n
}

// TestAuditEventTypes_Access: every audit EventType, also one without
// RolePermissions of its own and one of another namespace, is for those who may
// receive audit events (OPC 10000-2 §4.14.1; OPC 10000-3 §8.55).
func TestAuditEventTypes_Access(t *testing.T) {
	s := newTestServer()
	ns := NewNodeNameSpace(s, "urn:audit")
	audit := s.Node(ua.NewNumericNodeID(0, id.AuditEventType))
	vendor := auditSubtype(s, ns, "Vendor", audit)
	below := auditSubtype(s, ns, "Below", vendor)
	loose := auditSubtype(s, ns, "Loose", vendor)
	loose.refs = nil // it does not have the inverse Reference
	types := append(getSubRefs(s, audit.ID()), audit.ID())
	require.Greater(t, len(types), 60)
	admin, user := s.sb.NewSession(), s.sb.NewSession()
	admin.roles = []*ua.NodeID{ua.RoleSecurityAdmin.NodeID()}
	user.roles = []*ua.NodeID{ua.RoleOperator.NodeID()}
	ctx := context.Background()

	for name, ac := range map[string]AccessController{"RBAC": NewRBACAccessController(s), "embedded": struct{ *RBACAccessController }{NewRBACAccessController(s)}} {
		s.cfg.accessController = ac
		for _, typ := range types {
			require.True(t, s.isAuditEventType(typ), typ)
			for _, source := range []*ua.NodeID{nil, ua.NewNumericNodeID(0, id.Server), ns.Objects().ID()} {
				require.True(t, s.mayReceiveEvent(ctx, admin, channelsec.Message(ua.MessageSecurityModeNone), typ, source, false), "%s %s %s", name, typ, source)
				require.False(t, s.mayReceiveEvent(ctx, user, channelsec.Message(ua.MessageSecurityModeNone), typ, source, false), "%s %s %s", name, typ, source)
				require.False(t, s.mayReceiveEvent(ctx, nil, channelsec.Message(ua.MessageSecurityModeNone), typ, source, false))
			}
		}
		// An audit event with the type of nothing.
		require.False(t, s.mayReceiveEvent(ctx, user, channelsec.Message(ua.MessageSecurityModeNone), nil, nil, true))
		require.True(t, s.mayReceiveEvent(ctx, admin, channelsec.Message(ua.MessageSecurityModeNone), nil, nil, true))
		// Other events are as before.
		require.False(t, s.isAuditEventType(ua.NewNumericNodeID(0, id.SystemEventType)))
		require.False(t, s.isAuditEventType(nil))
		require.True(t, s.mayReceiveEvent(ctx, user, channelsec.Message(ua.MessageSecurityModeNone), ua.NewNumericNodeID(0, id.SystemEventType), nil, false))
	}

	// The nearest type that has RolePermissions decides, and its own.
	grantOnly(t, vendor, ua.RoleOperator, ua.PermissionTypeReceiveEvents)
	require.Equal(t, ua.StatusOK, s.checkReceiveAudit(user, vendor.ID()))
	require.Equal(t, ua.StatusOK, s.checkReceiveAudit(user, below.ID()))
	require.Equal(t, ua.StatusBadUserAccessDenied, s.checkReceiveAudit(admin, below.ID()))
	// So do the DefaultRolePermissions.
	require.NoError(t, s.SetNamespaceDefaults("urn:audit", NamespaceDefaults{
		RolePermissions: []*ua.RolePermissionType{{RoleID: ua.RoleSecurityAdmin.NodeID(), Permissions: ua.PermissionTypeReceiveEvents}}}))
	require.Equal(t, ua.StatusBadUserAccessDenied, s.checkReceiveAudit(user, below.ID()))
	require.Equal(t, ua.StatusOK, s.checkReceiveAudit(user, vendor.ID()))
}
