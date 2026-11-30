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

const minimumNodeSet = `<?xml version="1.0" encoding="utf-8"?>
<UANodeSet xmlns="http://opcfoundation.org/UA/2011/03/UANodeSet.xsd">
  <NamespaceUris><Uri>urn:test:min</Uri></NamespaceUris>
  <Models><Model ModelUri="urn:test:min"/></Models>
  <UAVariable NodeId="ns=1;i=1" BrowseName="1:Operators" DataType="i=6" WriteMask="8388608" AccessRestrictions="2">
    <DisplayName>Operators</DisplayName>
    <RolePermissions><RolePermission Permissions="33">i=15680</RolePermission></RolePermissions>
  </UAVariable>
  <UAVariable NodeId="ns=1;i=2" BrowseName="1:Plain" DataType="i=6" WriteMask="8388608"><DisplayName>Plain</DisplayName></UAVariable>
  <UAVariable NodeId="ns=1;i=3" BrowseName="1:Exempt" DataType="i=6" HasNoPermissions="true"><DisplayName>Exempt</DisplayName></UAVariable>
  <UAVariable NodeId="ns=1;i=4" BrowseName="1:Unknown" DataType="i=6"><DisplayName>Unknown</DisplayName>
    <RolePermissions><RolePermission Permissions="33">NoSuchRole</RolePermission></RolePermissions>
  </UAVariable>
  <UAReferenceType NodeId="ns=1;i=5" BrowseName="1:Guards"><DisplayName>Guards</DisplayName>
    <RolePermissions><RolePermission Permissions="1">i=15680</RolePermission></RolePermissions>
  </UAReferenceType>
</UANodeSet>`

func noPermissions() *ua.DataValue {
	return &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant([]*ua.ExtensionObject{})}
}

// TestMinimumPermissions: "If the administrator wishes to remove overridden
// Permissions, an empty array shall be written to this Attribute" (Part 3
// §5.2.9): the DefaultRolePermissions of the namespace apply then, with "the
// minimum requirements" of the NodeSet (Part 6 §F.3).
func TestMinimumPermissions(t *testing.T) {
	s := newTestServer()
	require.NoError(t, s.ImportNodeSetXML([]byte(minimumNodeSet)))
	idx, _ := s.namespaceLookup("urn:test:min")
	node := func(i uint32) *Node { return s.Node(ua.NewNumericNodeID(idx, i)) }
	anonymous, operator := ua.RoleAnonymous, ua.RoleOperator
	read := func(n *Node, roles ...ua.WellKnownRole) ua.StatusCode {
		sess := &session{roles: []*ua.NodeID{}}
		for _, r := range roles {
			sess.roles = append(sess.roles, r.NodeID())
		}
		return s.checkRolePermission(sess, n.ID(), ua.PermissionTypeRead)
	}
	denied := ua.StatusBadUserAccessDenied
	user := func(n *Node) any {
		av, err := n.Attribute(ua.AttributeIDUserRolePermissions)
		if err != nil {
			return err
		}
		return len(av.Value.Value.Value().([]*ua.ExtensionObject))
	}
	write := func(n *Node, dv *ua.DataValue) {
		require.NoError(t, n.SetAttribute(ua.AttributeIDRolePermissions, dv))
	}

	for _, n := range []*Node{node(1), node(2), node(3), node(4)} {
		write(n, noPermissions())
	}
	// Without defaults of the namespace it is the NodeSet's.
	require.Equal(t, denied, read(node(1), anonymous))
	require.Equal(t, ua.StatusOK, read(node(1), anonymous, operator))
	require.Equal(t, 1, user(node(1)))
	require.Equal(t, ua.StatusOK, read(node(2), anonymous), "none: as before")
	require.Equal(t, ua.StatusBadAttributeIDInvalid, user(node(2)))
	require.Equal(t, ua.StatusOK, read(node(3), anonymous))
	require.Equal(t, denied, read(node(4), anonymous, operator), "a Role that is not known gets nothing, and nobody else does")
	require.Equal(t, denied, s.checkRolePermission(&session{roles: []*ua.NodeID{anonymous.NodeID()}}, node(5).ID(), ua.PermissionTypeBrowse))
	// "the value of the Attribute shall be an empty array"
	av, err := node(1).Attribute(ua.AttributeIDRolePermissions)
	require.NoError(t, err)
	require.Empty(t, av.Value.Value.Value())

	grant := func(r ua.WellKnownRole) NamespaceDefaults {
		return NamespaceDefaults{RolePermissions: []*ua.RolePermissionType{{RoleID: r.NodeID(), Permissions: ua.PermissionTypeRead}}}
	}
	// Wider defaults do not take the minimum away.
	require.NoError(t, s.SetNamespaceDefaults("urn:test:min", grant(anonymous)))
	require.Equal(t, denied, read(node(1), anonymous))
	require.Equal(t, ua.StatusOK, read(node(1), anonymous, operator))
	require.Equal(t, ua.StatusOK, read(node(2), anonymous))
	// Narrower ones apply.
	require.NoError(t, s.SetNamespaceDefaults("urn:test:min", grant(ua.RoleEngineer)))
	require.Equal(t, denied, read(node(1), anonymous, operator))
	require.Equal(t, ua.StatusOK, read(node(1), operator, ua.RoleEngineer))
	require.Equal(t, 1, user(node(1)))
	require.Equal(t, denied, read(node(2), anonymous))
	require.Equal(t, ua.StatusOK, read(node(3), anonymous), "HasNoPermissions")
	// RolePermissions of the node decide alone, as any override.
	grantOnly(t, node(1), ua.RoleObserver, ua.PermissionTypeRead)
	require.Equal(t, ua.StatusOK, read(node(1), ua.RoleObserver))
	require.Equal(t, denied, read(node(1), operator, ua.RoleEngineer))
	write(node(1), noPermissions())
	require.Equal(t, denied, read(node(1), ua.RoleObserver))

	// The minimum goes with the copies of the node.
	require.NoError(t, s.SetNamespaceDefaults("urn:test:min", NamespaceDefaults{}))
	cp := NewNode(ua.NewNumericNodeID(idx, 100), Attributes{}, nil, nil)
	cp.copyAccess(node(1))
	require.Equal(t, node(1).minPermissions, cp.minPermissions)
	require.Equal(t, ua.AccessRestrictionTypeEncryptionRequired, cp.minRestrictions)
}

// TestMinimumPermissions_NamespaceZero: an empty array written to a node of
// namespace 0 leaves what the standard NodeSet requires, also of the nodes that
// the server makes itself (Part 3 §5.2.9, Part 6 §F.3).
func TestMinimumPermissions_NamespaceZero(t *testing.T) {
	s := newPushServer(t, PushManagement{}, WithPubSub(nil))
	require.NotNil(t, s.PubSub())
	require.NoError(t, s.buildPubSubModel())
	nodes := 0
	for i, def := range DefaultNodePermissions {
		n := s.Node(ns0(i))
		if n == nil || len(def.RolePermissions) == 0 {
			continue
		}
		nodes++
		require.NoError(t, n.SetAttribute(ua.AttributeIDRolePermissions, noPermissions()))
		for _, r := range []ua.WellKnownRole{ua.RoleAnonymous, ua.RoleAuthenticatedUser, ua.RoleOperator, ua.RoleConfigureAdmin, ua.RoleSecurityAdmin} {
			sess := &session{roles: []*ua.NodeID{r.NodeID()}}
			want := ua.PermissionType(0)
			for _, rp := range def.RolePermissions {
				if rp.RoleID.Equal(r.NodeID()) {
					want |= rp.Permissions
				}
			}
			for bit := ua.PermissionType(1); bit <= ua.PermissionTypeAddNode; bit <<= 1 {
				require.Equal(t, want&bit != 0, s.checkRolePermission(sess, n.ID(), bit) == ua.StatusOK, "i=%d %s %d", i, r, bit)
			}
		}
	}
	require.Greater(t, nodes, 500)
	// The Methods that get those of AddConnection keep them.
	m := s.Node(ns0(id.PubSubConnectionTypeAddWriterGroup))
	require.NoError(t, m.SetAttribute(ua.AttributeIDRolePermissions, noPermissions()))
	require.Equal(t, ua.StatusBadUserAccessDenied, s.checkRolePermission(&session{roles: []*ua.NodeID{ua.RoleAnonymous.NodeID()}}, m.ID(), ua.PermissionTypeCall))
}

// TestMinimumPermissions_NotWritable: no Client can change the RolePermissions of
// a node of namespace 0, which the minimum requirements of the standard NodeSet
// are of (Part 6 §F.3), or make them writable, unless the program sets a WriteMask
// (Part 3 §5.2.7, §5.2.9).
func TestMinimumPermissions_NotWritable(t *testing.T) {
	s := newPushServer(t, PushManagement{}, WithPubSub(nil))
	require.NotNil(t, s.PubSub())
	require.NoError(t, s.buildPubSubModel())
	ns, err := s.Namespace(0)
	require.NoError(t, err)
	nodes := 0
	for i := range DefaultNodePermissions {
		if s.Node(ns0(i)) == nil {
			continue
		}
		nodes++
		for _, attr := range []ua.AttributeID{ua.AttributeIDRolePermissions, ua.AttributeIDAccessRestrictions, ua.AttributeIDWriteMask} {
			require.Equal(t, ua.StatusBadNotWritable, attributeWritable(ns, ns0(i), attr), "i=%d %s", i, attr)
		}
	}
	require.Greater(t, nodes, 500)
}

// TestMinimumRestrictions: the AccessRestrictions of a NodeSet "are the minimum
// required ... shall not have that restriction removed" (Part 6 §F.3), by a null
// value, for which the default of the namespace applies (Part 3 §5.2.11), or
// another one.
func TestMinimumRestrictions(t *testing.T) {
	s := newTestServer()
	require.NoError(t, s.ImportNodeSetXML([]byte(minimumNodeSet)))
	idx, _ := s.namespaceLookup("urn:test:min")
	n, plain := s.Node(ua.NewNumericNodeID(idx, 1)), s.Node(ua.NewNumericNodeID(idx, 2))
	set := func(n *Node, v any) {
		t.Helper()
		require.NoError(t, n.SetAttribute(ua.AttributeIDAccessRestrictions, &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(v)}))
	}
	check := func(n *Node, mode ua.MessageSecurityMode) ua.StatusCode {
		return accessRestrictionsFor(channelsec.Message(mode), n)
	}
	sign, enc := ua.MessageSecurityModeSign, ua.MessageSecurityModeSignAndEncrypt
	for _, v := range []any{uint16(0), nil, uint16(ua.AccessRestrictionTypeSigningRequired)} {
		set(n, v)
		require.Equal(t, ua.StatusBadSecurityModeInsufficient, check(n, sign), "%v", v)
		require.Equal(t, ua.StatusOK, check(n, enc), "%v", v)
	}
	set(plain, nil)
	require.Equal(t, ua.StatusOK, check(plain, ua.MessageSecurityModeNone))
	require.NoError(t, s.SetNamespaceDefaults("urn:test:min", NamespaceDefaults{HasAccessRestrictions: true, AccessRestrictions: ua.AccessRestrictionTypeSigningRequired}))
	set(n, nil)
	require.Equal(t, ua.StatusBadSecurityModeInsufficient, check(n, sign))
	require.Equal(t, ua.StatusBadSecurityModeInsufficient, check(plain, ua.MessageSecurityModeNone))
	require.Equal(t, ua.StatusOK, check(plain, sign))
}

// TestRemoveRole_ClosesNodes: a node that only a removed Role had RolePermissions
// for is closed, not one without RolePermissions (Part 18 §4.2.3).
func TestRemoveRole_ClosesNodes(t *testing.T) {
	s := newRoleSetTestServer(t, RoleManagement{})
	role, err := s.RoleSet().AddRole("Custom", "")
	require.NoError(t, err)
	ns := NewNodeNameSpace(s, "urn:test:closed")
	only, two := ns.AddNewVariableStringNode("only", int32(1)), ns.AddNewVariableStringNode("two", int32(1))
	rp := func(r *ua.NodeID) *ua.ExtensionObject {
		return ua.NewExtensionObject(&ua.RolePermissionType{RoleID: r, Permissions: ua.PermissionTypeRead})
	}
	set := func(n *Node, v ...*ua.ExtensionObject) {
		require.NoError(t, n.SetAttribute(ua.AttributeIDRolePermissions, &ua.DataValue{Value: ua.MustVariant(v)}))
	}
	set(only, rp(role))
	set(two, rp(role), rp(ua.RoleObserver.NodeID()))
	require.NoError(t, s.RoleSet().RemoveRole(role))
	ac := DefaultAccessController{}
	for _, c := range []struct {
		n    *Node
		role *ua.NodeID
		want ua.StatusCode
	}{
		{only, role, ua.StatusBadUserAccessDenied},
		{only, ua.RoleAnonymous.NodeID(), ua.StatusBadUserAccessDenied},
		{two, role, ua.StatusBadUserAccessDenied},
		{two, ua.RoleObserver.NodeID(), ua.StatusOK},
	} {
		sess := &session{roles: []*ua.NodeID{c.role}}
		require.Equal(t, ua.StatusOK, ac.CheckRead(context.Background(), sess.handle(), c.n.ID()))
		require.Equal(t, c.want, s.checkRolePermission(sess, c.n.ID(), ua.PermissionTypeRead))
	}
}

// UserRolePermissions "specifies the Permissions that apply to a Node for all
// Roles granted to current Session" and clients OR them (Part 3 §5.2.10): the OR
// is what the server grants, also with the minimum of the NodeSet (Part 6 §F.3).
func TestMinimumPermissions_UserRolePermissions(t *testing.T) {
	s := newTestServer()
	require.NoError(t, s.ImportNodeSetXML([]byte(minimumNodeSet)))
	idx, _ := s.namespaceLookup("urn:test:min")
	ns, err := s.Namespace(int(idx))
	require.NoError(t, err)
	minimum, plain := s.Node(ua.NewNumericNodeID(idx, 1)), s.Node(ua.NewNumericNodeID(idx, 2))
	for _, n := range []*Node{minimum, plain} {
		require.NoError(t, n.SetAttribute(ua.AttributeIDRolePermissions, noPermissions()))
	}
	all := ^ua.PermissionType(0)
	require.NoError(t, s.SetNamespaceDefaults("urn:test:min", NamespaceDefaults{RolePermissions: []*ua.RolePermissionType{
		{RoleID: ua.RoleAnonymous.NodeID(), Permissions: ua.PermissionTypeBrowse},
		{RoleID: ua.RoleEngineer.NodeID(), Permissions: all},
	}}))
	anonymous, operator, engineer := ua.RoleAnonymous.NodeID(), ua.RoleOperator.NodeID(), ua.RoleEngineer.NodeID()
	for _, c := range []struct {
		roles          []*ua.NodeID
		minimum, plain ua.PermissionType
		entries        int
	}{
		{[]*ua.NodeID{anonymous}, 0, ua.PermissionTypeBrowse, 1},
		{[]*ua.NodeID{engineer}, 0, all, 1},
		{[]*ua.NodeID{operator}, 0, 0, 0},
		{[]*ua.NodeID{anonymous, operator}, ua.PermissionTypeBrowse, ua.PermissionTypeBrowse, 1},
		{[]*ua.NodeID{anonymous, operator, engineer}, 33, all, 2},
	} {
		sess := &session{roles: c.roles}
		for n, want := range map[*Node]ua.PermissionType{minimum: c.minimum, plain: c.plain} {
			dv := ns.Attribute(n.ID(), ua.AttributeIDUserRolePermissions)
			rps := rolePermissionsOf(t, s.forSession(context.Background(), sess, ns, n.ID(), ua.AttributeIDUserRolePermissions, dv))
			require.Len(t, rps, c.entries)
			var or ua.PermissionType
			for _, rp := range rps {
				or |= rp.Permissions
			}
			require.Equal(t, want, or, c.roles)
			for bit := ua.PermissionTypeBrowse; bit <= ua.PermissionTypeAddNode; bit <<= 1 {
				require.Equal(t, or&bit != 0, s.checkRolePermission(sess, n.ID(), bit) == ua.StatusOK, "%v %v", c.roles, bit)
			}
		}
	}
	// RolePermissions of the node decide alone.
	grantOnly(t, minimum, ua.RoleEngineer, ua.PermissionTypeCall)
	rps := rolePermissionsOf(t, s.forSession(context.Background(), &session{roles: []*ua.NodeID{engineer}}, ns, minimum.ID(),
		ua.AttributeIDUserRolePermissions, ns.Attribute(minimum.ID(), ua.AttributeIDUserRolePermissions)))
	require.Len(t, rps, 1)
	require.Equal(t, ua.PermissionTypeCall, rps[0].Permissions)
	// Of a node that is not there, and no array.
	dv := DataValueFromValue([]*ua.ExtensionObject{})
	require.Same(t, dv, s.withinMinimum(dv, nil, ua.NewNumericNodeID(idx, 99)))
	require.NoError(t, minimum.SetAttribute(ua.AttributeIDRolePermissions, noPermissions()))
	scalar := DataValueFromValue("none")
	require.Same(t, scalar, s.withinMinimum(scalar, nil, minimum.ID()))
}
