// SPDX-License-Identifier: MIT

package server

import (
	"github.com/otfabric/go-opcua/ua"
)

// SetRolePermissionsUnlessConfigured gives the node nodeID the RolePermissions
// perms when nothing decides the access to it yet: it has no RolePermissions,
// neither its own nor those of the NodeSet it comes from, it was not imported
// with HasNoPermissions, and its namespace has no DefaultRolePermissions (Part
// 3 §4.9.3, §5.2.9; Part 6 §F.3). It is for the Roles a specification
// recommends for a node whose NodeSet has none, such as ConnectionAdmin for the
// UAFX connection Methods (package fxserver): explicit permissions are never
// replaced.
//
// The RolePermissions become those of the node, as if written: the Read
// service returns them, an administrator replaces them by writing the
// RolePermissions Attribute (an empty array removes them, Part 3 §5.2.9), and
// DefaultRolePermissions that its namespace gets later do not apply to the
// node. They apply under every [AccessController]. It reports whether it set
// them, false also when the server has no such node.
func (s *Server) SetRolePermissionsUnlessConfigured(nodeID *ua.NodeID, perms []*ua.RolePermissionType) bool {
	n := s.Node(nodeID)
	if n == nil || len(perms) == 0 || s.permissionsConfigured(n) {
		return false
	}
	switch nodeID.Type() {
	case ua.NodeIDTypeTwoByte, ua.NodeIDTypeFourByte, ua.NodeIDTypeNumeric:
		if nodeID.Namespace() == 0 {
			// Nodes of namespace 0 may be shared with other servers.
			n = s.ownNode(nodeID.IntID())
		}
	default:
	}
	cp := make([]*ua.RolePermissionType, 0, len(perms))
	for _, rp := range perms {
		if rp == nil {
			continue
		}
		c := *rp
		if c.RoleID == nil {
			c.RoleID = ua.NewTwoByteNodeID(0) // null: no role
		}
		cp = append(cp, &c)
	}
	n.mu.Lock()
	set := len(n.rolePermissions) == 0 && len(n.minPermissions) == 0 && !n.noDefaultPermissions
	if set {
		n.rolePermissions = cp
		n.permissionsChanged()
	}
	n.mu.Unlock()
	if set {
		s.permissionsChanged()
		s.ChangeNotification(n.ID())
	}
	return set
}

// permissionsConfigured reports whether RolePermissions decide the access to n:
// its own, those of its NodeSet, HasNoPermissions, or the DefaultRolePermissions
// of its namespace.
func (s *Server) permissionsConfigured(n *Node) bool {
	n.mu.RLock()
	own := len(n.rolePermissions) > 0 || len(n.minPermissions) > 0 || n.noDefaultPermissions
	n.mu.RUnlock()
	if own {
		return true
	}
	d := s.namespaceDefaults(n.ID().Namespace())
	return d != nil && d.RolePermissions != nil
}
