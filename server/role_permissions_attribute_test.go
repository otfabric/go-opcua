// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

func rolePermissions(perms ...*ua.RolePermissionType) *ua.DataValue {
	eos := make([]*ua.ExtensionObject, 0, len(perms))
	for _, p := range perms {
		eos = append(eos, ua.NewExtensionObject(p))
	}
	return &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(eos)}
}

// TestRolePermissionsAttribute: the RolePermissions set with SetAttribute, or
// by a client's Write, are those the RBACAccessController applies and a Read
// returns, with all their bits; an empty array removes them (Part 3 §5.2.9).
func TestRolePermissionsAttribute(t *testing.T) {
	srv := newTestServer()
	ns, obj := addTestNamespace(srv)
	v := ns.AddNewVariableStringNode("v", int32(1))
	obj.AddRef(v, id.HasComponent, true)
	svc := &AttributeService{srv: srv}
	read := func(attr ua.AttributeID) (ua.StatusCode, []*ua.RolePermissionType) {
		t.Helper()
		dv := readAttrs(t, svc, v.ID(), attr)[0]
		if dv.Status != ua.StatusOK {
			return dv.Status, nil
		}
		perms, ok := parseRolePermissions(dv)
		require.True(t, ok)
		return ua.StatusOK, perms
	}
	ac := NewRBACAccessController(srv)
	canRead := func() ua.StatusCode { return ac.CheckRead(context.Background(), nil, v.ID()) }

	// Without its own and not overridable: the optional Attributes are not there.
	st, _ := read(ua.AttributeIDRolePermissions)
	require.Equal(t, ua.StatusBadAttributeIDInvalid, st)
	st, _ = read(ua.AttributeIDUserRolePermissions)
	require.Equal(t, ua.StatusBadAttributeIDInvalid, st)
	require.Equal(t, ua.StatusOK, canRead())

	// Overridable: an empty array, and the DefaultUserRolePermissions.
	require.NoError(t, v.SetAttribute(ua.AttributeIDWriteMask, DataValueFromValue(uint32(ua.AttributeWriteMaskRolePermissions))))
	st, perms := read(ua.AttributeIDRolePermissions)
	require.Equal(t, ua.StatusOK, st)
	require.Empty(t, perms)
	st, _ = read(ua.AttributeIDUserRolePermissions)
	require.Equal(t, ua.StatusBadAttributeIDInvalid, st, "the namespace has no DefaultUserRolePermissions")
	def := &ua.RolePermissionType{RoleID: ua.RoleAnonymous.NodeID(), Permissions: ua.PermissionTypeBrowse | ua.PermissionTypeReadRolePermissions | ua.PermissionTypeWriteRolePermissions}
	require.NoError(t, srv.SetNamespaceDefaults(ns.Name(), NamespaceDefaults{RolePermissions: []*ua.RolePermissionType{
		def, {RoleID: ua.RoleOperator.NodeID(), Permissions: ua.PermissionTypeRead},
	}}))
	st, perms = read(ua.AttributeIDUserRolePermissions)
	require.Equal(t, ua.StatusOK, st)
	require.Equal(t, []*ua.RolePermissionType{def}, perms, "the roles of the session")
	st, perms = read(ua.AttributeIDRolePermissions)
	require.Equal(t, ua.StatusOK, st)
	require.Empty(t, perms)
	require.Equal(t, ua.StatusBadUserAccessDenied, canRead())

	// Written by a client, invalid bits included.
	own := &ua.RolePermissionType{RoleID: ua.RoleAnonymous.NodeID(), Permissions: def.Permissions | ua.PermissionTypeRead | 1<<31}
	write := func(dv *ua.DataValue) ua.StatusCode {
		t.Helper()
		resp, err := svc.Write(context.Background(), nil, &ua.WriteRequest{
			RequestHeader: &ua.RequestHeader{},
			NodesToWrite:  []*ua.WriteValue{{NodeID: v.ID(), AttributeID: ua.AttributeIDRolePermissions, Value: dv}},
		}, 1)
		require.NoError(t, err)
		return resp.(*ua.WriteResponse).Results[0]
	}
	require.Equal(t, ua.StatusOK, write(rolePermissions(own)))
	_, perms = read(ua.AttributeIDRolePermissions)
	require.Equal(t, []*ua.RolePermissionType{own}, perms)
	require.NotSame(t, own, perms[0])
	require.Equal(t, ua.StatusOK, canRead())

	// A wrong value changes nothing.
	require.Equal(t, ua.StatusBadTypeMismatch, v.SetAttribute(ua.AttributeIDRolePermissions, DataValueFromValue(int32(1))))
	require.Equal(t, ua.StatusBadTypeMismatch, v.SetAttribute(ua.AttributeIDRolePermissions, nil))
	require.Equal(t, ua.StatusBadTypeMismatch, v.SetAttribute(ua.AttributeIDRolePermissions,
		&ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant([]*ua.ExtensionObject{nil})}))
	require.Equal(t, ua.StatusBadTypeMismatch, v.SetAttribute(ua.AttributeIDRolePermissions,
		&ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant([]*ua.ExtensionObject{ua.NewExtensionObject(&ua.Argument{})})}))
	require.Equal(t, ua.StatusOK, canRead())

	// The empty array removes the override.
	require.Equal(t, ua.StatusOK, write(rolePermissions()))
	require.Equal(t, ua.StatusBadUserAccessDenied, canRead())
	_, perms = read(ua.AttributeIDRolePermissions)
	require.Empty(t, perms)

	// A WriteMask that is none.
	waitAnnounced(t, srv) // which reads the attributes changed below
	mask := v.attr[ua.AttributeIDWriteMask]
	v.attr[ua.AttributeIDWriteMask] = DataValueFromValue("x")
	st, _ = read(ua.AttributeIDRolePermissions)
	require.Equal(t, ua.StatusBadAttributeIDInvalid, st)
	v.attr[ua.AttributeIDWriteMask] = mask

	// The defaults do not apply to a node with HasNoPermissions.
	v.noDefaultPermissions = true
	st, _ = read(ua.AttributeIDUserRolePermissions)
	require.Equal(t, ua.StatusBadAttributeIDInvalid, st)

	// Given to NewNode; a null role is no role.
	n := NewNode(ua.NewStringNodeID(ns.ID(), "n"), Attributes{
		ua.AttributeIDRolePermissions: rolePermissions(&ua.RolePermissionType{Permissions: ua.PermissionTypeRead}),
	}, nil, nil)
	require.Len(t, n.rolePermissions, 1)
	require.True(t, n.rolePermissions[0].RoleID.Equal(ua.NewTwoByteNodeID(0)))
}
