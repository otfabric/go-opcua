// SPDX-License-Identifier: MIT

package server

import (
	"context"

	"github.com/otfabric/go-opcua/ua"
)

// The Attributes that take "user access rights into account": UserWriteMask
// (Part 3 §5.2.8), UserAccessLevel (§5.6.2), UserExecutable (§5.7) and
// UserRolePermissions (§5.2.10). What a Node stores of the first three holds for
// every user and the permissions of the Session restrict it (§8.55).

// readsSession reports whether the attribute attr of the node nid that Read
// returns depends on the session.
func (s *Server) readsSession(nid *ua.NodeID, attr ua.AttributeID) bool {
	if attr == ua.AttributeIDUserWriteMask || attr == ua.AttributeIDUserAccessLevel || attr == ua.AttributeIDUserExecutable {
		return s.tellsPermissions() || s.hasRolePermissions(nid)
	}
	return s.readsSessionRoles(nid, attr)
}

// forSession returns dv, the attribute attr of the node nid of ns, as the
// session reads it. The AccessController is called: the caller holds no lock.
// dv is not modified.
func (s *Server) forSession(ctx context.Context, sess *session, ns NameSpace, nid *ua.NodeID, attr ua.AttributeID, dv *ua.DataValue) *ua.DataValue {
	if !s.readsSession(nid, attr) {
		return dv
	}
	if dv == nil || dv.Value == nil {
		return dv
	}
	var v any
	switch stored := dv.Value.Value().(type) {
	case uint32:
		v = s.userWriteMask(ctx, sess, ns, nid, stored)
	case byte:
		v = s.userAccessLevel(ctx, sess, nid, stored)
	case bool:
		v = stored && s.checkCallPermission(sess, nil, nid) == ua.StatusOK &&
			(!s.tellsPermissions() || s.cfg.accessController.CheckCall(ctx, sess.handle(), nid) == ua.StatusOK)
	default:
		dv = forSessionRoles(dv, sess)
		if attr == ua.AttributeIDUserRolePermissions {
			dv = s.withinMinimum(dv, sess, nid)
		}
		return dv
	}
	cp := *dv
	cp.Value = ua.MustVariant(v)
	return &cp
}

// hasRolePermissions reports whether the node nid has RolePermissions, its own
// or the defaults of its namespace.
func (s *Server) hasRolePermissions(nid *ua.NodeID) bool {
	n := s.Node(nid)
	if n == nil {
		return false
	}
	return len(s.effectiveRolePermissions(n)) > 0
}

// tellsPermissions reports whether the AccessController tells the permissions
// of a Session apart, and not only whether it allows an operation that it is
// asked for: it is asked for the Attributes above then.
func (s *Server) tellsPermissions() bool {
	switch s.cfg.accessController.(type) {
	case *RBACAccessController, AttributeAccessController, HistoryAccessController:
		return true
	}
	return false
}

// userWriteMask returns the bits of stored, the UserWriteMask of a node, that
// the session may write: it "can only further restrict the WriteMask Attribute"
// (Part 3 §5.2.8).
func (s *Server) userWriteMask(ctx context.Context, sess *session, ns NameSpace, nid *ua.NodeID, stored uint32) uint32 {
	mask, _ := writeMaskOf(ns, nid, ua.AttributeIDWriteMask)
	mask &= stored
	asks := s.tellsPermissions()
	for attr, bit := range attributeWriteBits {
		if mask&uint32(bit) == 0 {
			continue
		}
		if s.checkRolePermission(sess, nid, writePermission(attr)) != ua.StatusOK || asks && s.mayWriteAttribute(ctx, sess, nid, attr) != ua.StatusOK {
			mask &^= uint32(bit)
		}
	}
	return mask
}

// userAccessLevel returns the bits of stored, the UserAccessLevel of a node,
// that the session has the permission for: the Read, Write and ReadHistory bits
// affect CurrentRead, CurrentWrite and HistoryRead, those to insert, modify and
// delete the history HistoryWrite (Part 3 §8.55).
func (s *Server) userAccessLevel(ctx context.Context, sess *session, nid *ua.NodeID, stored byte) byte {
	if n := s.Node(nid); n != nil {
		// It "can restrict the accessibility indicated by the AccessLevel
		// Attribute, but not exceed it" (Part 3 §5.6.2).
		n.mu.RLock()
		stored &= n.accessLevelLocked()
		n.mu.RUnlock()
	}
	asks := s.tellsPermissions()
	// One of the permissions, and what the AccessController tells of it.
	may := func(flag ua.AccessLevelType, allowed func(p ua.PermissionType) bool, permissions ...ua.PermissionType) {
		if stored&byte(flag) == 0 {
			return
		}
		for _, p := range permissions {
			if s.checkRolePermission(sess, nid, p) == ua.StatusOK && (!asks || allowed(p)) {
				return
			}
		}
		stored &^= byte(flag)
	}
	may(ua.AccessLevelTypeCurrentRead, func(ua.PermissionType) bool { return s.checkRead(ctx, sess, nid) == ua.StatusOK }, ua.PermissionTypeRead)
	may(ua.AccessLevelTypeCurrentWrite, func(ua.PermissionType) bool {
		return s.mayWriteAttribute(ctx, sess, nid, ua.AttributeIDValue) == ua.StatusOK
	}, ua.PermissionTypeWrite)
	may(ua.AccessLevelTypeHistoryRead, func(ua.PermissionType) bool { return s.mayReadHistory(ctx, sess, nid) == ua.StatusOK }, ua.PermissionTypeReadHistory)
	may(ua.AccessLevelTypeHistoryWrite, func(p ua.PermissionType) bool {
		return s.mayUpdateHistory(ctx, sess, nid, p) == ua.StatusOK
	}, historyUpdatePermissions...)
	return stored
}
