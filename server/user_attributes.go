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
		return s.tellsPermissions()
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
		v = stored && s.cfg.accessController.CheckCall(ctx, sess.handle(), nid) == ua.StatusOK
	default:
		return forSessionRoles(dv, sess)
	}
	cp := *dv
	cp.Value = ua.MustVariant(v)
	return &cp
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
	for attr, bit := range attributeWriteBits {
		if mask&uint32(bit) != 0 && s.mayWriteAttribute(ctx, sess, nid, attr) != ua.StatusOK {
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
	may := func(flag ua.AccessLevelType, allowed func() bool) {
		if stored&byte(flag) != 0 && !allowed() {
			stored &^= byte(flag)
		}
	}
	may(ua.AccessLevelTypeCurrentRead, func() bool { return s.checkRead(ctx, sess, nid) == ua.StatusOK })
	may(ua.AccessLevelTypeCurrentWrite, func() bool { return s.mayWriteAttribute(ctx, sess, nid, ua.AttributeIDValue) == ua.StatusOK })
	may(ua.AccessLevelTypeHistoryRead, func() bool { return s.mayReadHistory(ctx, sess, nid) == ua.StatusOK })
	may(ua.AccessLevelTypeHistoryWrite, func() bool {
		for _, p := range historyUpdatePermissions {
			if s.mayUpdateHistory(ctx, sess, nid, p) == ua.StatusOK {
				return true
			}
		}
		return false
	})
	return stored
}
