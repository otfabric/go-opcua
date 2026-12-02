// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
)

// attributeController is an AttributeAccessController that denies Attributes.
type attributeController struct {
	DefaultAccessController
	denied map[ua.AttributeID]bool
	values []string // the CheckRead and CheckWrite calls
}

func (c *attributeController) CheckRead(context.Context, *Session, *ua.NodeID) ua.StatusCode {
	c.values = append(c.values, "read")
	return ua.StatusOK
}

func (c *attributeController) CheckWrite(context.Context, *Session, *ua.NodeID) ua.StatusCode {
	c.values = append(c.values, "write")
	return ua.StatusOK
}

func (c *attributeController) CheckReadAttribute(_ context.Context, _ *Session, _ *ua.NodeID, attr ua.AttributeID) ua.StatusCode {
	if c.denied[attr] {
		return ua.StatusBadUserAccessDenied
	}
	return ua.StatusOK
}

func (c *attributeController) CheckWriteAttribute(ctx context.Context, s *Session, n *ua.NodeID, attr ua.AttributeID) ua.StatusCode {
	return c.CheckReadAttribute(ctx, s, n, attr)
}

// embeddingController embeds an RBACAccessController and denies reads and
// writes.
type embeddingController struct{ *RBACAccessController }

func (embeddingController) CheckRead(context.Context, *Session, *ua.NodeID) ua.StatusCode {
	return ua.StatusBadUserAccessDenied
}

func (embeddingController) CheckWrite(context.Context, *Session, *ua.NodeID) ua.StatusCode {
	return ua.StatusBadUserAccessDenied
}

// attributeReadStatus reads an Attribute with the Read service and as a MonitoredItem
// would, which have the same status.
func attributeReadStatus(t *testing.T, srv *Server, n *ua.NodeID, attr ua.AttributeID) ua.StatusCode {
	t.Helper()
	rv := &ua.ReadValueID{NodeID: n, AttributeID: attr}
	resp, err := (&AttributeService{srv: srv}).Read(context.Background(), nil,
		&ua.ReadRequest{RequestHeader: reqHeader(), NodesToRead: []*ua.ReadValueID{rv}}, 1)
	require.NoError(t, err)
	st := resp.(*ua.ReadResponse).Results[0].Status
	if st != ua.StatusBadUserAccessDenied {
		require.Equal(t, ua.StatusOK, st)
	}
	require.Equal(t, st, srv.checkMonitorRead(context.Background(), nil, nil, rv))
	return st
}

func attributeWriteStatus(t *testing.T, srv *Server, n *ua.NodeID, attr ua.AttributeID, v any) ua.StatusCode {
	t.Helper()
	resp, err := (&AttributeService{srv: srv}).Write(context.Background(), nil, &ua.WriteRequest{
		RequestHeader: reqHeader(), NodesToWrite: []*ua.WriteValue{{NodeID: n, AttributeID: attr, Value: DataValueFromValue(v)}},
	}, 1)
	require.NoError(t, err)
	return resp.(*ua.WriteResponse).Results[0]
}

// TestAttributeAccess_RBAC: each Attribute has its permission (Part 3 §8.55).
//
// Regression: Read was asked for every Attribute that is read and Write for
// every one that is written, so that the RolePermissions were read with Read and
// a DisplayName was not with Browse.
func TestAttributeAccess_RBAC(t *testing.T) {
	srv := newTestServer()
	ns, _ := addTestNamespace(srv)
	srv.cfg.accessController = NewRBACAccessController(srv)
	n := ns.AddNewVariableStringNode("v", int32(1))
	require.NoError(t, n.SetAttribute(ua.AttributeIDWriteMask, DataValueFromValue(^uint32(0))))
	require.NoError(t, n.SetAttribute(ua.AttributeIDAccessLevel, DataValueFromValue(byte(3))))
	require.NoError(t, n.SetAttribute(ua.AttributeIDUserAccessLevel, DataValueFromValue(byte(3))))
	require.NoError(t, n.SetAttribute(ua.AttributeIDHistorizing, DataValueFromValue(false)))

	grant := func(p ua.PermissionType) {
		n.rolePermissions = []*ua.RolePermissionType{{RoleID: ua.RoleAnonymous.NodeID(), Permissions: p}}
	}
	all := map[ua.PermissionType]bool{
		ua.PermissionTypeNone: true, ua.PermissionTypeBrowse: true, ua.PermissionTypeReadRolePermissions: true, ua.PermissionTypeRead: true,
		ua.PermissionTypeWrite: true, ua.PermissionTypeWriteAttribute: true, ua.PermissionTypeWriteRolePermissions: true, ua.PermissionTypeWriteHistorizing: true,
	}
	for attr, want := range map[ua.AttributeID]ua.PermissionType{
		ua.AttributeIDValue:               ua.PermissionTypeRead,
		ua.AttributeIDRolePermissions:     ua.PermissionTypeReadRolePermissions,
		ua.AttributeIDUserRolePermissions: ua.PermissionTypeBrowse,
		ua.AttributeIDDisplayName:         ua.PermissionTypeBrowse,
		ua.AttributeIDAccessLevel:         ua.PermissionTypeBrowse,
		ua.AttributeIDHistorizing:         ua.PermissionTypeBrowse,
	} {
		for p := range all {
			grant(p)
			st := ua.StatusBadUserAccessDenied
			if p == want {
				st = ua.StatusOK
			}
			require.Equal(t, st, attributeReadStatus(t, srv, n.ID(), attr), "read %v with %v", attr, p)
			require.Equal(t, st, NewRBACAccessController(srv).Attributes().CheckReadAttribute(context.Background(), nil, n.ID(), attr))
		}
	}
	for attr, w := range map[ua.AttributeID]struct {
		permission ua.PermissionType
		value      any
	}{
		ua.AttributeIDValue:       {ua.PermissionTypeWrite, int32(2)},
		ua.AttributeIDHistorizing: {ua.PermissionTypeWriteHistorizing, false},
		ua.AttributeIDDisplayName: {ua.PermissionTypeWriteAttribute, ua.NewLocalizedText("w")},
	} {
		for p := range all {
			grant(p)
			st := ua.StatusBadUserAccessDenied
			if p == w.permission {
				st = ua.StatusOK
			}
			require.Equal(t, st, attributeWriteStatus(t, srv, n.ID(), attr, w.value), "write %v with %v", attr, p)
			require.Equal(t, st, NewRBACAccessController(srv).Attributes().CheckWriteAttribute(context.Background(), nil, n.ID(), attr))
		}
	}
	for p := range all {
		grant(p)
		st := ua.StatusBadUserAccessDenied
		if p == ua.PermissionTypeWriteRolePermissions {
			st = ua.StatusOK
		}
		require.Equal(t, st, NewRBACAccessController(srv).Attributes().CheckWriteAttribute(context.Background(), nil, n.ID(), ua.AttributeIDRolePermissions))
	}

	// A filter and the data of a Query.
	q := &queryScope{ctx: context.Background()}
	grant(ua.PermissionTypeBrowse)
	require.Equal(t, ua.StatusOK, q.readStatus(srv, n.ID(), ua.AttributeIDDisplayName))
	require.Equal(t, ua.StatusBadUserAccessDenied, q.readStatus(srv, n.ID(), ua.AttributeIDValue))
	ev := &filterEvaluator{srv: srv, scope: q}
	require.NotNil(t, ev.readAttribute(n.ID(), ua.AttributeIDDisplayName))
	require.Nil(t, ev.readAttribute(n.ID(), ua.AttributeIDValue))
	name := (&QueryService{srv: srv}).readDataDescription(q, n, &ua.QueryDataDescription{AttributeID: ua.AttributeIDDisplayName})
	require.Equal(t, "w", name.Value().(*ua.LocalizedText).Text)
}

// TestAttributeAccess_Controller: an AttributeAccessController is asked for the
// Attributes but the Value, for which CheckRead and CheckWrite are.
func TestAttributeAccess_Controller(t *testing.T) {
	srv := newTestServer()
	ns, _ := addTestNamespace(srv)
	ac := &attributeController{denied: map[ua.AttributeID]bool{ua.AttributeIDDescription: true, ua.AttributeIDValue: true}}
	srv.cfg.accessController = ac
	n := ns.AddNewVariableStringNode("v", int32(1))
	require.NoError(t, n.SetAttribute(ua.AttributeIDWriteMask, DataValueFromValue(^uint32(0))))

	require.Equal(t, ua.StatusOK, attributeReadStatus(t, srv, n.ID(), ua.AttributeIDDisplayName))
	require.Equal(t, ua.StatusOK, attributeWriteStatus(t, srv, n.ID(), ua.AttributeIDDisplayName, ua.NewLocalizedText("w")))
	require.Equal(t, ua.StatusBadUserAccessDenied, attributeReadStatus(t, srv, n.ID(), ua.AttributeIDDescription))
	require.Equal(t, ua.StatusBadUserAccessDenied, attributeWriteStatus(t, srv, n.ID(), ua.AttributeIDDescription, ua.NewLocalizedText("w")))
	require.Empty(t, ac.values)
	require.Equal(t, ua.StatusOK, attributeReadStatus(t, srv, n.ID(), ua.AttributeIDValue))
	require.Equal(t, ua.StatusOK, attributeWriteStatus(t, srv, n.ID(), ua.AttributeIDValue, int32(2)))
	require.Equal(t, []string{"read", "read", "write"}, ac.values)
}

// TestAttributeAccess_Embedded: the CheckRead and CheckWrite of a type that
// embeds an RBACAccessController decide for all Attributes.
func TestAttributeAccess_Embedded(t *testing.T) {
	srv := newTestServer()
	ns, _ := addTestNamespace(srv)
	srv.cfg.accessController = embeddingController{NewRBACAccessController(srv)}
	n := ns.AddNewVariableStringNode("v", int32(1))
	// The WriteMask allows every Attribute to be written: Bad_NotWritable
	// would come before the AccessController.
	require.NoError(t, n.SetAttribute(ua.AttributeIDWriteMask, DataValueFromValue(^uint32(0))))
	for _, attr := range []ua.AttributeID{ua.AttributeIDValue, ua.AttributeIDDisplayName, ua.AttributeIDRolePermissions} {
		require.Equal(t, ua.StatusBadUserAccessDenied, attributeReadStatus(t, srv, n.ID(), attr))
		require.Equal(t, ua.StatusBadUserAccessDenied, attributeWriteStatus(t, srv, n.ID(), attr, int32(1)))
	}
}
