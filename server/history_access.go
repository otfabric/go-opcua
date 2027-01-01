// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"slices"

	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// checkDataHistory authorizes one data history operation (HistoryRead of
// raw, modified, at-time or processed values; HistoryUpdate of data) on
// nodeID for the session, as Read and Write authorize the Value and
// eventHistoryNode authorizes event history:
//
//   - the diagnostics rules and the RolePermissions, then what the
//     specification makes the result for everyone (the AccessRestrictions and
//     the AccessLevel below), then the AccessController and the Guards
//     (checkHistory, with the permission required), whose refusal does not
//     replace those codes;
//   - the session of the request is still open and the server not closing;
//   - the AccessRestrictions of the node (Part 3 §5.2.11);
//   - the HistoryRead or HistoryWrite bit of AccessLevel (Bad_NotReadable,
//     Bad_NotWritable) and UserAccessLevel (Bad_UserAccessDenied) when the
//     node carries them (Part 3 §5.6.2, §8.57). A node without these
//     attributes, as built with the Go API, is not restricted by them.
//
// A node the address space does not hold is left to the HistoryProvider,
// which may serve history of nodes of its own, once the AccessController
// and the defaults of its namespace have allowed it. The [Historian] serves no
// history of a node whose Node was deleted (Bad_NodeIdUnknown).
func (s *Server) checkDataHistory(ctx context.Context, sc *uasc.SecureChannel, sess *session, nodeID *ua.NodeID, required ua.PermissionType, over *operationsOver) ua.StatusCode {
	var bound decisionBinding
	return s.checkBoundHistory(ctx, sc, sess, nodeID, required, over, &bound)
}

// checkBoundHistory is checkDataHistory; bound is what its decision is bound
// to, for the service to check again where it carries the operation out.
func (s *Server) checkBoundHistory(ctx context.Context, sc *uasc.SecureChannel, sess *session, nodeID *ua.NodeID, required ua.PermissionType, over *operationsOver, bound *decisionBinding) ua.StatusCode {
	if nodeID == nil {
		return ua.StatusBadNodeIDInvalid
	}
	write := required != ua.PermissionTypeReadHistory
	var pre mandated
	if s.asksApplication() {
		pre = func() ua.StatusCode { return s.historyMandated(sc, nodeID, write) }
		*bound = s.bindDecision(sess, required, nodeID)
	}
	if st := s.checkHistory(s.withServiceCheck(ctx, func() ua.StatusCode { return s.historyStatus(sc, nodeID, write) }), sess, nodeID, required, over, pre); st != ua.StatusOK {
		return st
	}
	if st := s.stillAsked(ctx, sess); st != ua.StatusOK {
		return st
	}
	// The decision was about the Node that had the NodeId when it was asked,
	// with the Roles and the permissions of then.
	if st := s.holds(bound, required); st != ua.StatusOK {
		return st
	}
	n := s.Node(nodeID)
	if bn, ok := bound.node(0); ok {
		n = bn
	}
	if n == nil {
		return s.checkProviderNode(sc, sess, nodeID, required)
	}
	if st := s.checkAccessRestrictions(sc, n); st != ua.StatusOK {
		return st
	}
	if st := historyAccessStatus(n, write); st != ua.StatusOK {
		return st
	}
	if s.historyOfDeleted(nodeID) {
		// The history is that of another Node, which a client added in place of.
		return ua.StatusBadHistoryOperationUnsupported
	}
	return ua.StatusOK
}

// nodeDeleter is a HistoryProvider that knows the nodes of its stores that were
// deleted: a [Historian], or a provider that embeds one.
type nodeDeleter interface {
	nodeDeleted(nodeID *ua.NodeID)
	nodeAdded(nodeID *ua.NodeID)
	isDeleted(nodeID *ua.NodeID) bool
}

// historyDeleter returns the HistoryProvider if it is a nodeDeleter.
func (s *Server) historyDeleter() (nodeDeleter, bool) {
	if s == nil {
		return nil, false
	}
	h, _ := s.history()
	d, ok := h.(nodeDeleter)
	return d, ok
}

// historyNodeDeleted tells the HistoryProvider that a Node was deleted.
func (s *Server) historyNodeDeleted(nodeID *ua.NodeID) {
	if d, ok := s.historyDeleter(); ok {
		d.nodeDeleted(nodeID)
	}
}

// historyNodeAdded tells the HistoryProvider that the application added a Node.
// One that AddNodes added has none of the history of a deleted one.
func (s *Server) historyNodeAdded(nodeID *ua.NodeID) {
	if d, ok := s.historyDeleter(); ok {
		d.nodeAdded(nodeID)
	}
}

// historyOfDeleted reports whether nodeID has the history of a deleted Node.
func (s *Server) historyOfDeleted(nodeID *ua.NodeID) bool {
	d, ok := s.historyDeleter()
	return ok && d.isDeleted(nodeID)
}

// checkProviderNode authorizes a data history operation on a node that the
// address space does not hold.
func (s *Server) checkProviderNode(sc *uasc.SecureChannel, sess *session, nodeID *ua.NodeID, required ua.PermissionType) ua.StatusCode {
	if s.historyOfDeleted(nodeID) {
		return ua.StatusBadNodeIDUnknown
	}
	d := s.namespaceDefaults(nodeID.Namespace())
	if d == nil {
		return ua.StatusOK
	}
	if d.RolePermissions != nil {
		for _, p := range slices.Concat(historyUpdatePermissions, []ua.PermissionType{ua.PermissionTypeReadHistory}) {
			if required&p != 0 && !grants(sess, d.RolePermissions, p) {
				return ua.StatusBadUserAccessDenied
			}
		}
	}
	if d.HasAccessRestrictions {
		return restrictionsMet(d.AccessRestrictions, s.securityOf(sc))
	}
	return ua.StatusOK
}

// historyAccessStatus checks the HistoryRead (or HistoryWrite) bit of the
// AccessLevel and UserAccessLevel attributes of n, where present.
func historyAccessStatus(n *Node, write bool) ua.StatusCode {
	flag, refused := ua.AccessLevelTypeHistoryRead, ua.StatusBadNotReadable
	if write {
		flag, refused = ua.AccessLevelTypeHistoryWrite, ua.StatusBadNotWritable
	}
	if bits, ok := accessLevelByte(n, ua.AttributeIDAccessLevel); ok && bits&byte(flag) == 0 {
		return refused
	}
	if bits, ok := accessLevelByte(n, ua.AttributeIDUserAccessLevel); ok && bits&byte(flag) == 0 {
		return ua.StatusBadUserAccessDenied
	}
	return ua.StatusOK
}

// accessLevelByte returns an AccessLevel or UserAccessLevel attribute of n, 0 for
// one that is not a Byte, and whether n has it. [Node.Access] grants nothing with
// such a one either.
func accessLevelByte(n *Node, attr ua.AttributeID) (byte, bool) {
	a, err := n.Attribute(attr)
	if err != nil || a == nil || a.Value == nil {
		return 0, false
	}
	if a.Value.Value == nil {
		return 0, true
	}
	b, _ := a.Value.Value.Value().(byte)
	return b, true
}

// historyUpdateNodeID returns the NodeId of data HistoryUpdate details and the
// permissions they need, nil for other details.
func historyUpdateNodeID(v any) (*ua.NodeID, ua.PermissionType, bool) {
	switch d := v.(type) {
	case *ua.UpdateDataDetails:
		return d.NodeID, historyUpdatePermission(d.PerformInsertReplace), true
	case ua.UpdateDataDetails:
		return d.NodeID, historyUpdatePermission(d.PerformInsertReplace), true
	case *ua.DeleteRawModifiedDetails:
		return d.NodeID, ua.PermissionTypeDeleteHistory, true
	case ua.DeleteRawModifiedDetails:
		return d.NodeID, ua.PermissionTypeDeleteHistory, true
	case *ua.DeleteAtTimeDetails:
		return d.NodeID, ua.PermissionTypeDeleteHistory, true
	case ua.DeleteAtTimeDetails:
		return d.NodeID, ua.PermissionTypeDeleteHistory, true
	}
	return nil, 0, false
}

// historyMandated is mandated for the history of nodeID: the AccessRestrictions
// of the node and the HistoryRead or HistoryWrite bit of its AccessLevel. A
// node that is not in the address space is left to the HistoryProvider.
func (s *Server) historyMandated(sc *uasc.SecureChannel, nodeID *ua.NodeID, write bool) ua.StatusCode {
	n := s.Node(nodeID)
	if n == nil {
		return ua.StatusOK
	}
	if st := s.checkAccessRestrictions(sc, n); st != ua.StatusOK {
		return st
	}
	if st := historyAccessStatus(n, write); st != ua.StatusBadUserAccessDenied {
		return st
	}
	return ua.StatusOK
}
