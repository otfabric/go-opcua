// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"slices"
	"strings"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// Access to the diagnostics. Session diagnostics describe the clients of the
// server: their applications, users, certificates and what they do. The
// standard node set grants Anonymous read access to the summary and the
// SessionDiagnosticsArray, and only SecurityAdmin to the
// SessionSecurityDiagnosticsArray (which is also restricted to encrypted
// channels by its AccessRestrictions); EnabledFlag can be written by
// SecurityAdmin and ConfigureAdmin. The diagnostics object of a session can be
// browsed and read by the session itself and by those administrators, its
// SessionSecurityDiagnostics by the session and SecurityAdmin, as
// UA-.NETStandard does. These rules apply in addition to the
// AccessController of the server.

// hasRole reports whether the session was granted one of the roles.
func hasRole(sess *session, roles ...ua.WellKnownRole) bool {
	if sess == nil {
		return false
	}
	for _, r := range sess.currentRoles() {
		if r == nil || r.Namespace() != 0 {
			continue
		}
		for _, want := range roles {
			if r.IntID() == uint32(want) {
				return true
			}
		}
	}
	return false
}

// configuredRole reports whether one of the roles was given perm on the node
// nid beyond what its NodeSet gives it: "Implementors can add additional Roles
// that have privileges equivalent to the Roles specified", but Anonymous and
// AuthenticatedUser "shall not be granted more access" (Part 6 §F.3), and a
// TrustedApplication is no user either. The RolePermissions are those of the
// node itself, which the application or an administrator set on purpose.
func (s *Server) configuredRole(roles []*ua.NodeID, nid *ua.NodeID, perm ua.PermissionType) bool {
	if s == nil {
		return false
	}
	n := s.Node(nid)
	if n == nil {
		return false
	}
	n.mu.RLock()
	own, least := n.rolePermissions, n.minPermissions
	n.mu.RUnlock()
	gives := func(perms []*ua.RolePermissionType, role *ua.NodeID) bool {
		return slices.ContainsFunc(perms, func(rp *ua.RolePermissionType) bool {
			return rp != nil && rp.Permissions&perm != 0 && rp.RoleID.Equal(role)
		})
	}
	return slices.ContainsFunc(roles, func(role *ua.NodeID) bool {
		if role == nil || role.Equal(ua.RoleAnonymous.NodeID()) || role.Equal(ua.RoleAuthenticatedUser.NodeID()) ||
			role.Equal(ua.RoleTrustedApplication.NodeID()) {
			return false
		}
		return gives(own, role) && !gives(least, role)
	})
}

// isDiagnosticsAdmin reports whether the session may see the diagnostics of
// other sessions and change EnabledFlag.
func isDiagnosticsAdmin(sess *session) bool {
	return hasRole(sess, ua.RoleSecurityAdmin, ua.RoleConfigureAdmin)
}

// isSecurityAdmin reports whether the session may see what the Read permission
// of the node nid gives SecurityAdmin: the security diagnostics of other
// sessions, the diagnostics of certificate management.
func (s *Server) isSecurityAdmin(sess *session, nid *ua.NodeID) bool {
	return hasRole(sess, ua.RoleSecurityAdmin) || s.configuredRole(sessionRoles(sess), nid, ua.PermissionTypeRead)
}

// diagnosticsNamespace returns the index of the diagnostics namespace, or -1
// before it exists.
func (d *serverDiagnostics) diagnosticsNamespace() int {
	return int(d.nsIndex.Load())
}

// checkSessionNode checks the access of sess to a node of the diagnostics
// namespace.
func (d *serverDiagnostics) checkSessionNode(sess *session, nid *ua.NodeID) ua.StatusCode {
	owner := diagnosticsOwner(nid)
	if owner == "" {
		return ua.StatusOK
	}
	if sess != nil && sess.ID != nil && strings.EqualFold(sess.ID.StringID(), owner) {
		return ua.StatusOK
	}
	if nid.Type() == ua.NodeIDTypeString && strings.Contains(nid.StringID(), ".SessionSecurityDiagnostics") {
		if d.s.isSecurityAdmin(sess, ua.NewNumericNodeID(0, id.ServerServerDiagnosticsSessionsDiagnosticsSummarySessionSecurityDiagnosticsArray)) {
			return ua.StatusOK
		}
		return ua.StatusBadUserAccessDenied
	}
	if isDiagnosticsAdmin(sess) {
		return ua.StatusOK
	}
	return ua.StatusBadUserAccessDenied
}

// checkRead checks a Read (or a monitored item) of a diagnostics node.
func (d *serverDiagnostics) checkRead(sess *session, nid *ua.NodeID) ua.StatusCode {
	if d == nil || nid == nil {
		return ua.StatusOK
	}
	switch ns := int(nid.Namespace()); {
	case ns == 0:
		if nid.IntID() == id.ServerServerDiagnosticsSessionsDiagnosticsSummarySessionSecurityDiagnosticsArray && nid.Type() != ua.NodeIDTypeString {
			if !d.s.isSecurityAdmin(sess, nid) {
				return ua.StatusBadUserAccessDenied
			}
		}
		return ua.StatusOK
	case ns == d.diagnosticsNamespace():
		return d.checkSessionNode(sess, nid)
	}
	return ua.StatusOK
}

// checkWrite checks a Write of a diagnostics node.
func (d *serverDiagnostics) checkWrite(sess *session, nid *ua.NodeID) ua.StatusCode {
	if nid != nil && nid.Namespace() == 0 && nid.IntID() == id.ServerServerDiagnosticsEnabledFlag && !isDiagnosticsAdmin(sess) &&
		!d.s.configuredRole(sessionRoles(sess), nid, ua.PermissionTypeWrite) {
		return ua.StatusBadUserAccessDenied
	}
	return ua.StatusOK
}

// checkNodeManagement checks a node management operation that changes the node
// nid: the nodes of the diagnostics namespace are the server's.
func (d *serverDiagnostics) checkNodeManagement(sess *session, nid *ua.NodeID) ua.StatusCode {
	if d != nil && int(nid.Namespace()) == d.diagnosticsNamespace() {
		return ua.StatusBadUserAccessDenied
	}
	return d.checkWrite(sess, nid)
}

// isEnabledFlag reports whether a Write targets the Value of EnabledFlag.
func isEnabledFlag(wv *ua.WriteValue) bool {
	return wv != nil && wv.NodeID != nil && wv.NodeID.Namespace() == 0 &&
		wv.NodeID.Type() != ua.NodeIDTypeString && wv.NodeID.IntID() == id.ServerServerDiagnosticsEnabledFlag &&
		wv.AttributeID == ua.AttributeIDValue
}

// writeEnabledFlag applies a Write of EnabledFlag.
func (d *serverDiagnostics) writeEnabledFlag(wv *ua.WriteValue) ua.StatusCode {
	if wv.IndexRange != "" {
		return ua.StatusBadIndexRangeInvalid
	}
	if wv.Value == nil || wv.Value.Value == nil {
		return ua.StatusBadTypeMismatch
	}
	on, ok := wv.Value.Value.Value().(bool)
	if !ok {
		return ua.StatusBadTypeMismatch
	}
	d.setEnabled(on)
	d.s.ChangeNotification(wv.NodeID)
	return ua.StatusOK
}

// attributeAccess returns what is asked for an Attribute other than the Value,
// nil if CheckRead and CheckWrite are. An RBACAccessController that another
// type embeds is asked next to the CheckRead and CheckWrite of that type, which
// it must not pass by; see embeddedRBAC.
func (s *Server) attributeAccess(attr ua.AttributeID) AttributeAccessController {
	if attr == ua.AttributeIDValue {
		return nil
	}
	switch ac := s.cfg.accessController.(type) {
	case *RBACAccessController:
		return ac.Attributes()
	case AttributeAccessController:
		return ac
	}
	return nil
}

// checkRead runs the diagnostics access rules and the AccessController of
// the server for reading the Value of a node.
func (s *Server) checkRead(ctx context.Context, sess *session, nid *ua.NodeID) ua.StatusCode {
	return s.checkReadAttribute(ctx, sess, nid, ua.AttributeIDValue)
}

// checkReadAttribute is checkRead for an Attribute of a node.
func (s *Server) checkReadAttribute(ctx context.Context, sess *session, nid *ua.NodeID, attr ua.AttributeID) ua.StatusCode {
	return s.checkReadAttributeAfter(ctx, sess, nid, attr, nil)
}

// checkReadAttributeAfter is checkReadAttribute with what pre mandates checked
// after the permissions of the server and before the AccessController.
func (s *Server) checkReadAttributeAfter(ctx context.Context, sess *session, nid *ua.NodeID, attr ua.AttributeID, pre mandated) ua.StatusCode {
	if st := s.diag.checkRead(sess, nid); st != ua.StatusOK {
		return s.refusedBy(ctx, DecisionDiagnostics, nid, attr, st)
	}
	if st := s.push.checkRead(sess, nid); st != ua.StatusOK {
		return s.refusedBy(ctx, DecisionDiagnostics, nid, attr, st)
	}
	if st := s.checkRolePermission(sess, nid, readPermission(attr)); st != ua.StatusOK {
		return s.refusedBy(ctx, DecisionRolePermissions, nid, attr, st)
	}
	if st := s.beforeApplication(pre); st != ua.StatusOK {
		return s.refusedBy(ctx, DecisionMandated, nid, attr, st)
	}
	if ac := s.attributeAccess(attr); ac != nil {
		return s.decidedBy(ctx, DecisionAccessController, nid, attr, decided(ac.CheckReadAttribute(ctx, sess.handle(), nid, attr)))
	}
	if st := decided(s.cfg.accessController.CheckRead(ctx, sess.handle(), nid)); st != ua.StatusOK {
		return s.refusedBy(ctx, DecisionAccessController, nid, attr, st)
	}
	if rbac := s.embeddedRBAC(); rbac != nil && attr != ua.AttributeIDValue {
		return s.decidedBy(ctx, DecisionAccessController, nid, attr, decided(rbac.Attributes().CheckReadAttribute(ctx, sess.handle(), nid, attr)))
	}
	return s.allowedOp(ctx, nid, attr)
}

// checkWrite is checkRead for writing a node. When it allows the write,
// done tells the OperationGuards it is over; else it is a no-op.
func (s *Server) checkWrite(ctx context.Context, sess *session, nid *ua.NodeID) (ua.StatusCode, func()) {
	return s.checkWriteAttribute(ctx, sess, nid, ua.AttributeIDValue)
}

// checkWriteAttribute is checkWrite for an Attribute of a node.
func (s *Server) checkWriteAttribute(ctx context.Context, sess *session, nid *ua.NodeID, attr ua.AttributeID) (ua.StatusCode, func()) {
	return s.checkWriteAttributeAfter(ctx, sess, nid, attr, nil)
}

// checkWriteAttributeAfter is checkWriteAttribute with what pre mandates
// checked after the permissions of the server and before the AccessController
// and the Guards.
func (s *Server) checkWriteAttributeAfter(ctx context.Context, sess *session, nid *ua.NodeID, attr ua.AttributeID, pre mandated) (ua.StatusCode, func()) {
	if st := s.mayWriteAttributeAfter(ctx, sess, nid, attr, pre); st != ua.StatusOK {
		return st, noDone
	}
	st, done := s.guardWrite(ctx, sess, nid)
	if st == ua.StatusOK {
		s.reportAllowed(ctx, nid, attr)
	}
	return st, done
}

// mayWriteAttribute is checkWriteAttribute without the Guards, which are asked
// for an operation.
func (s *Server) mayWriteAttribute(ctx context.Context, sess *session, nid *ua.NodeID, attr ua.AttributeID) ua.StatusCode {
	return s.mayWriteAttributeAfter(ctx, sess, nid, attr, nil)
}

// mayWriteAttributeAfter is mayWriteAttribute with pre; see
// checkReadAttributeAfter.
func (s *Server) mayWriteAttributeAfter(ctx context.Context, sess *session, nid *ua.NodeID, attr ua.AttributeID, pre mandated) ua.StatusCode {
	if st := s.diag.checkWrite(sess, nid); st != ua.StatusOK {
		return s.refusedBy(ctx, DecisionDiagnostics, nid, attr, st)
	}
	if st := s.checkRolePermission(sess, nid, writePermission(attr)); st != ua.StatusOK {
		return s.refusedBy(ctx, DecisionRolePermissions, nid, attr, st)
	}
	if st := s.beforeApplication(pre); st != ua.StatusOK {
		return s.refusedBy(ctx, DecisionMandated, nid, attr, st)
	}
	if ac := s.attributeAccess(attr); ac != nil {
		return s.refusedBy(ctx, DecisionAccessController, nid, attr, decided(ac.CheckWriteAttribute(ctx, sess.handle(), nid, attr)))
	}
	if st := decided(s.cfg.accessController.CheckWrite(ctx, sess.handle(), nid)); st != ua.StatusOK {
		return s.refusedBy(ctx, DecisionAccessController, nid, attr, st)
	}
	if rbac := s.embeddedRBAC(); rbac != nil && attr != ua.AttributeIDValue {
		return s.refusedBy(ctx, DecisionAccessController, nid, attr, decided(rbac.Attributes().CheckWriteAttribute(ctx, sess.handle(), nid, attr)))
	}
	return ua.StatusOK
}

// checkWriteNow is checkWrite for a change that is over when it returns.
func (s *Server) checkWriteNow(ctx context.Context, sess *session, nid *ua.NodeID) ua.StatusCode {
	st, done := s.checkWrite(ctx, sess, nid)
	done()
	return st
}

// embeddedRBAC returns the RBACAccessController that the type of the
// AccessController embeds, nil if there is none. Attributes other than the Value
// and the history have their own permissions (Part 3 §8.55), which the CheckRead
// and CheckWrite of that type do not know.
func (s *Server) embeddedRBAC() *RBACAccessController {
	if _, ok := s.cfg.accessController.(*RBACAccessController); ok {
		return nil
	}
	if ac, ok := s.cfg.accessController.(interface{ rbac() *RBACAccessController }); ok {
		return ac.rbac()
	}
	return nil
}

// historyAccess returns what is asked for the history of a node, nil if CheckRead
// and CheckWrite are; see attributeAccess.
func (s *Server) historyAccess() HistoryAccessController {
	switch ac := s.cfg.accessController.(type) {
	case *RBACAccessController:
		return ac.History()
	case HistoryAccessController:
		return ac
	}
	return nil
}

// historyUpdatePermissions are the permissions to update history.
var historyUpdatePermissions = []ua.PermissionType{ua.PermissionTypeInsertHistory, ua.PermissionTypeModifyHistory, ua.PermissionTypeDeleteHistory}

// mayReadHistory is checkRead for the history of a node.
func (s *Server) mayReadHistory(ctx context.Context, sess *session, nid *ua.NodeID) ua.StatusCode {
	return s.mayReadHistoryAfter(ctx, sess, nid, nil)
}

// mayReadHistoryAfter is mayReadHistory with pre; see checkReadAttributeAfter.
func (s *Server) mayReadHistoryAfter(ctx context.Context, sess *session, nid *ua.NodeID, pre mandated) ua.StatusCode {
	if st := s.diag.checkRead(sess, nid); st != ua.StatusOK {
		return s.refusedBy(ctx, DecisionDiagnostics, nid, 0, st)
	}
	if st := s.push.checkRead(sess, nid); st != ua.StatusOK {
		return s.refusedBy(ctx, DecisionDiagnostics, nid, 0, st)
	}
	if st := s.checkRolePermission(sess, nid, ua.PermissionTypeReadHistory); st != ua.StatusOK {
		return s.refusedBy(ctx, DecisionRolePermissions, nid, 0, st)
	}
	if st := s.beforeApplication(pre); st != ua.StatusOK {
		return s.refusedBy(ctx, DecisionMandated, nid, 0, st)
	}
	if ac := s.historyAccess(); ac != nil {
		return s.decidedBy(ctx, DecisionAccessController, nid, 0, decided(ac.CheckReadHistory(ctx, sess.handle(), nid)))
	}
	if st := decided(s.cfg.accessController.CheckRead(ctx, sess.handle(), nid)); st != ua.StatusOK {
		return s.refusedBy(ctx, DecisionAccessController, nid, 0, st)
	}
	if rbac := s.embeddedRBAC(); rbac != nil {
		return s.decidedBy(ctx, DecisionAccessController, nid, 0, decided(rbac.History().CheckReadHistory(ctx, sess.handle(), nid)))
	}
	return s.allowedOp(ctx, nid, 0)
}

// mayUpdateHistory is mayWriteAttribute for an update of the history of a node
// that needs the permissions required.
func (s *Server) mayUpdateHistory(ctx context.Context, sess *session, nid *ua.NodeID, required ua.PermissionType) ua.StatusCode {
	return s.mayUpdateHistoryAfter(ctx, sess, nid, required, nil)
}

// mayUpdateHistoryAfter is mayUpdateHistory with pre; see
// checkReadAttributeAfter.
func (s *Server) mayUpdateHistoryAfter(ctx context.Context, sess *session, nid *ua.NodeID, required ua.PermissionType, pre mandated) ua.StatusCode {
	if st := s.diag.checkWrite(sess, nid); st != ua.StatusOK {
		return s.refusedBy(ctx, DecisionDiagnostics, nid, 0, st)
	}
	for _, p := range historyUpdatePermissions {
		if required&p != 0 {
			if st := s.checkRolePermission(sess, nid, p); st != ua.StatusOK {
				return s.refusedBy(ctx, DecisionRolePermissions, nid, 0, st)
			}
		}
	}
	if st := s.beforeApplication(pre); st != ua.StatusOK {
		return s.refusedBy(ctx, DecisionMandated, nid, 0, st)
	}
	ac := s.historyAccess()
	if ac == nil {
		if st := decided(s.cfg.accessController.CheckWrite(ctx, sess.handle(), nid)); st != ua.StatusOK {
			return s.refusedBy(ctx, DecisionAccessController, nid, 0, st)
		}
		rbac := s.embeddedRBAC()
		if rbac == nil {
			return ua.StatusOK
		}
		ac = rbac.History()
	}
	for _, p := range historyUpdatePermissions {
		if required&p != 0 {
			if st := decided(ac.CheckUpdateHistory(ctx, sess.handle(), nid, p)); st != ua.StatusOK {
				return s.refusedBy(ctx, DecisionAccessController, nid, 0, st)
			}
		}
	}
	return ua.StatusOK
}

// checkHistory authorizes a read (required is ReadHistory) or an update of the
// history of a node. over gets what tells the OperationGuards that an update is
// over; a read, which they are not asked about, needs none.
// pre is checked after the permissions of the server and before the
// AccessController and the Guards.
func (s *Server) checkHistory(ctx context.Context, sess *session, nid *ua.NodeID, required ua.PermissionType, over *operationsOver, pre mandated) ua.StatusCode {
	if required == ua.PermissionTypeReadHistory {
		return s.mayReadHistoryAfter(ctx, sess, nid, pre)
	}
	if st := s.mayUpdateHistoryAfter(ctx, sess, nid, required, pre); st != ua.StatusOK {
		return st
	}
	st, done := s.guardWrite(ctx, sess, nid)
	over.add(done)
	if st == ua.StatusOK {
		s.reportAllowed(ctx, nid, 0)
	}
	return st
}

// historyUpdatePermission returns the permissions that a HistoryUpdate needs:
// to "insert", "modify" or "delete" the history (Part 3 §8.55). An Update does
// either of the first two.
func historyUpdatePermission(perform ua.PerformUpdateType) ua.PermissionType {
	switch perform {
	case ua.PerformUpdateTypeInsert:
		return ua.PermissionTypeInsertHistory
	case ua.PerformUpdateTypeReplace:
		return ua.PermissionTypeModifyHistory
	case ua.PerformUpdateTypeRemove:
		return ua.PermissionTypeDeleteHistory
	default:
		return ua.PermissionTypeInsertHistory | ua.PermissionTypeModifyHistory
	}
}

// checkBrowse is checkRead for browsing a node, and for the References to it.
// pre is checked after the permissions of the server and before the
// AccessController.
func (s *Server) checkBrowse(ctx context.Context, sess *session, nid *ua.NodeID, pre mandated) ua.StatusCode {
	if nid != nil && int(nid.Namespace()) == s.diag.diagnosticsNamespace() {
		if st := s.diag.checkSessionNode(sess, nid); st != ua.StatusOK {
			return s.refusedBy(ctx, DecisionDiagnostics, nid, 0, st)
		}
	}
	// "The TransactionDiagnostics Object is only visible to Clients with
	// access to the SecurityAdmin Role" (Part 12 §7.10.3).
	if st := s.push.checkRead(sess, nid); st != ua.StatusOK {
		return s.refusedBy(ctx, DecisionDiagnostics, nid, 0, st)
	}
	if st := s.checkRolePermission(sess, nid, ua.PermissionTypeBrowse); st != ua.StatusOK {
		return s.refusedBy(ctx, DecisionRolePermissions, nid, 0, st)
	}
	if st := s.beforeApplication(pre); st != ua.StatusOK {
		return s.refusedBy(ctx, DecisionMandated, nid, 0, st)
	}
	return s.decidedBy(ctx, DecisionAccessController, nid, 0, decided(s.cfg.accessController.CheckBrowse(ctx, sess.handle(), nid)))
}
