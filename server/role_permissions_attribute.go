// SPDX-License-Identifier: MIT

package server

import (
	"github.com/otfabric/go-opcua/ua"
)

// parseRolePermissions returns the RolePermissions of the Attribute value dv, an
// array of RolePermissionType (Part 3 §5.2.9, Table 8), and false for another
// value. The entries are copies with all their bits: "it shall preserve all
// bits written by the Client even if they are not valid for the Node".
func parseRolePermissions(dv *ua.DataValue) ([]*ua.RolePermissionType, bool) {
	if dv == nil || dv.Value == nil {
		return nil, false
	}
	eos, ok := dv.Value.Value().([]*ua.ExtensionObject)
	if !ok {
		return nil, false
	}
	perms := make([]*ua.RolePermissionType, 0, len(eos))
	for _, eo := range eos {
		if eo == nil {
			return nil, false
		}
		rp, ok := eo.Value.(*ua.RolePermissionType)
		if !ok || rp == nil {
			return nil, false
		}
		cp := *rp
		if cp.RoleID == nil {
			cp.RoleID = ua.NewTwoByteNodeID(0) // null: no role
		}
		perms = append(perms, &cp)
	}
	return perms, true
}

// noRole are RolePermissions that grant no Role anything: not having any would
// leave the node to the defaults of its namespace or to everybody.
func noRole() []*ua.RolePermissionType {
	return []*ua.RolePermissionType{{RoleID: ua.NewTwoByteNodeID(0)}}
}

// overridableRolePermissions returns the RolePermissions or
// UserRolePermissions of a node without its own. A node whose WriteMask has
// the RolePermissions bit has them all the same (Part 3 §5.2.9): "If the
// Server allows the Permissions to be overridden for a particular Node but
// does not currently have any Node Permissions configured, then the value of
// the Attribute shall be an empty array", and for UserRolePermissions "the
// Server shall return the value of the DefaultUserRolePermissions Property
// for the Node Namespace". Any other node has neither Attribute: the client
// uses the Properties of the NamespaceMetadata Object instead. Caller holds
// n.mu.
func (n *Node) overridableRolePermissions(attr ua.AttributeID) (*AttrValue, error) {
	dv := n.getAttr(ua.AttributeIDWriteMask)
	if dv == nil || dv.Value == nil {
		return nil, ua.StatusBadAttributeIDInvalid
	}
	mask, _ := dv.Value.Value().(uint32)
	if ua.AttributeWriteMask(mask)&ua.AttributeWriteMaskRolePermissions == 0 {
		return nil, ua.StatusBadAttributeIDInvalid
	}
	eos := []*ua.ExtensionObject{}
	if attr == ua.AttributeIDUserRolePermissions {
		// Read and the monitored items reduce it to the roles of the
		// session (forSessionRoles) and the NodeSet's (withinMinimum).
		// Without defaults it is what the NodeSet requires (Part 6 §F.3).
		perms := n.minPermissions
		if d := n.server().namespaceDefaults(n.ID().Namespace()); !n.noDefaultPermissions && d != nil && d.RolePermissions != nil {
			perms = d.RolePermissions
		}
		if perms == nil {
			return nil, ua.StatusBadAttributeIDInvalid
		}
		for _, rp := range perms {
			eos = append(eos, ua.NewExtensionObject(rp))
		}
	}
	return NewAttrValue(&ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(eos)}), nil
}
