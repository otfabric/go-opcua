// SPDX-License-Identifier: MIT

package server

import (
	"sync/atomic"

	"github.com/otfabric/go-opcua/ua"
)

// What a decision of the application holds for.
//
// The decision points of the application (the AccessController and its
// optional interfaces, the CallPrivileges, the Guards) may be asked without the
// lock of the request: other requests, the application and the RoleSet change
// the server meanwhile. A decision is about one operation of one session on
// the Nodes that are in the address space when it is asked, with the user and
// the Roles that the session has then, under the permissions that hold then. A
// decisionBinding records these before the decision is asked; the operation
// is carried out only if they are all the same when it is: the session is
// still open and was not activated again, its user and Roles did not change
// (a RoleSet change such as RemoveIdentity, an expired identity), the
// RolePermissions and the other access attributes and defaults did not
// change, and each Node is still the one that the decision was about, not
// another with the same NodeId. Otherwise the operation is refused with
// Bad_UserAccessDenied (Bad_SessionClosed for a closed session), "the user
// does not have permission to perform the requested operation" (Part 4
// §7.39), and is applied to no other Node. A Read, Write, HistoryRead,
// HistoryUpdate, MonitoredItem sample, Query, BrowseNext or node management
// operation whose Node was deleted meanwhile, with no other in its place, has
// the status the service has for a Node that does not exist instead, such as
// Bad_NodeIdUnknown (holdsUnlessDeleted, holdsOrGone). What was carried out before stays done.
//
// The NodeVersion Property cannot tell this: a Node need not have one, and a
// Node put in place of another may have the same. The server numbers the
// Nodes it adds to its namespaces instead (nodeIncarnations).

// nodeIncarnations numbers the additions of Nodes to the NodeNameSpaces of
// every server. A Node that is added, in place of another with its NodeId or
// again, gets the next number: it is another incarnation of the NodeId. A
// deletion and a change of the namespaces of a server take a number as well,
// so that while it stays the same no Node changed.
var nodeIncarnations atomic.Uint64

// nodeRef is a Node of a NodeNameSpace as an operation found it: the Node, nil
// when there was none, and the number of its incarnation. tracked is false for
// a NodeId of another namespace, whose Nodes the server does not number: a
// namespace of the application keeps its own.
type nodeRef struct {
	n       *Node
	inc     uint64
	tracked bool
}

// nodeRefOf returns the Node nid of the address space now.
func (s *Server) nodeRefOf(nid *ua.NodeID) nodeRef {
	if nid == nil {
		return nodeRef{}
	}
	v := s.nsView.Load()
	if v == nil {
		return nodeRef{}
	}
	namespaces := *v
	idx := int(nid.Namespace())
	if idx >= len(namespaces) {
		return nodeRef{}
	}
	as, ok := namespaces[idx].(*NodeNameSpace)
	if !ok {
		return nodeRef{}
	}
	n, inc := as.incarnation(nid)
	return nodeRef{n: n, inc: inc, tracked: true}
}

// maxBoundNodes is the most Nodes one decision is bound to: the Object and the
// Method of a call and of the call it stands for (callsOf).
const maxBoundNodes = 4

// decisionBinding is what an operation was authorized for; see above. Its
// zero value binds nothing.
type decisionBinding struct {
	bound bool
	sess  *session
	// op is the operation: the permission it needs (Part 3 §8.55).
	op ua.PermissionType
	// life and roles are the generations of the session (session.lifeGen,
	// session.rolesGen), perms that of the permissions of the server.
	life, roles, perms uint64
	// space is nodeIncarnations before the Nodes were looked up.
	space uint64
	nids  [maxBoundNodes]*ua.NodeID
	nodes [maxBoundNodes]nodeRef
	// nodePerms are the Node.permGen of nodes.
	nodePerms [maxBoundNodes]uint64
	n         int
}

// bindDecision records what a decision about the operation op of sess on the
// Nodes nids is made for. It is called before the decision is asked.
func (s *Server) bindDecision(sess *session, op ua.PermissionType, nids ...*ua.NodeID) decisionBinding {
	b := decisionBinding{bound: true, sess: sess, op: op, perms: s.permGen.Load(), space: nodeIncarnations.Load()}
	if sess != nil {
		b.life, b.roles = sess.lifeGen.Load(), sess.rolesGen.Load()
	}
	for _, nid := range nids {
		if b.n == maxBoundNodes {
			break
		}
		b.nids[b.n], b.nodes[b.n] = nid, s.nodeRefOf(nid)
		if n := b.nodes[b.n].n; n != nil {
			b.nodePerms[b.n] = n.permGen.Load()
		}
		b.n++
	}
	return b
}

// node returns the Node the decision was made for, the i-th of bindDecision,
// and whether the server numbers it; nil, false without a binding.
func (b *decisionBinding) node(i int) (*Node, bool) {
	if !b.bound || i >= b.n || !b.nodes[i].tracked {
		return nil, false
	}
	return b.nodes[i].n, true
}

// holds returns StatusOK when the operation op that b was made for may be
// carried out now, the status to refuse it with otherwise. Without a binding
// it is StatusOK.
func (s *Server) holds(b *decisionBinding, op ua.PermissionType) ua.StatusCode {
	if !b.bound {
		return ua.StatusOK
	}
	if b.sess != nil && !s.sb.has(b.sess) {
		return ua.StatusBadSessionClosed
	}
	if b.op != op || s.permGen.Load() != b.perms {
		return ua.StatusBadUserAccessDenied
	}
	if b.sess != nil && (b.sess.lifeGen.Load() != b.life || b.sess.rolesGen.Load() != b.roles) {
		return ua.StatusBadUserAccessDenied
	}
	for i := range b.n {
		if n := b.nodes[i].n; n != nil && n.permGen.Load() != b.nodePerms[i] {
			return ua.StatusBadUserAccessDenied
		}
	}
	if b.n == 0 || nodeIncarnations.Load() == b.space {
		return ua.StatusOK // no Node was added or deleted since
	}
	for i := range b.n {
		if b.nodes[i].tracked && s.nodeRefOf(b.nids[i]) != b.nodes[i] {
			return ua.StatusBadUserAccessDenied
		}
	}
	return ua.StatusOK
}

// deleted reports whether the i-th Node of b was in the address space when
// the decision was made and no Node has its NodeId now: it was deleted
// meanwhile, and no other took its place.
func (s *Server) deleted(b *decisionBinding, i int) bool {
	if !b.bound || i >= b.n || !b.nodes[i].tracked || b.nodes[i].n == nil {
		return false
	}
	return s.nodeRefOf(b.nids[i]).n == nil
}

// holdsUnlessDeleted is holds for an operation on the first Node of b: the
// Read or Write of an Attribute, the HistoryRead or HistoryUpdate of its
// values or events, the sample of a MonitoredItem.
// When that Node was deleted after the decision was made, and none took its
// NodeId, the operation is Bad_NodeIdUnknown: "The node id refers to a node
// that does not exist in the Server address space" (Part 4 §5.11.2.4 Read,
// §5.11.3.4 HistoryRead, §5.11.4.4 Write, §5.11.5.4 HistoryUpdate; a
// MonitoredItem samples its Node as a Read reads it), the result for every
// user once it is deleted (a node that does not exist has no
// RolePermissions to refuse it, checkRolePermission). It is not
// Bad_UserAccessDenied: the node was not refused to the session, it is gone.
// Nothing of the Node is returned or written either way. A binding made for
// another operation still refuses with Bad_UserAccessDenied.
func (s *Server) holdsUnlessDeleted(b *decisionBinding, op ua.PermissionType) ua.StatusCode {
	return s.holdsOrGone(b, op, ua.StatusBadNodeIDUnknown)
}

// holdsOrGone is holds for an operation on the Nodes of b, with gone[i] the
// status of the operation when the i-th Node was deleted after the decision
// was made and none took its NodeId: the status the service has for that
// Node when it does not exist, such as Bad_ParentNodeIdInvalid for the parent
// of AddNodes. Zero keeps Bad_UserAccessDenied. The first deleted Node with a
// status gives it.
func (s *Server) holdsOrGone(b *decisionBinding, op ua.PermissionType, gone ...ua.StatusCode) ua.StatusCode {
	st := s.holds(b, op)
	if st != ua.StatusBadUserAccessDenied || b.op != op {
		return st
	}
	for i, g := range gone {
		if g != 0 && s.deleted(b, i) {
			return g
		}
	}
	return st
}

// maxRedecisions is how often a decision that changes overtook is made again
// before the operation is refused.
const maxRedecisions = 3

// liveSession returns sess if it is open, nil otherwise: a Subscription
// outlives its session (Part 4 §5.14.7), and a decision for it without one is
// bound to the permissions and the Nodes only.
func (s *Server) liveSession(sess *session) *session {
	if sess != nil && !s.sb.has(sess) {
		return nil
	}
	return sess
}

// permissionsChanged starts a new generation of the permissions of the server:
// the defaults of a namespace or the Permissions of a Role changed. A change
// of the access attributes of a Node is one of that Node (Node.permGen).
func (s *Server) permissionsChanged() {
	if s != nil {
		s.permGen.Add(1)
	}
}

// accessAttribute reports whether attr is one that decides about the access
// of a session to a Node.
func accessAttribute(attr ua.AttributeID) bool {
	switch attr {
	case ua.AttributeIDRolePermissions, ua.AttributeIDAccessRestrictions,
		ua.AttributeIDAccessLevel, ua.AttributeIDUserAccessLevel, ua.AttributeIDAccessLevelEx,
		ua.AttributeIDWriteMask, ua.AttributeIDUserWriteMask,
		ua.AttributeIDExecutable, ua.AttributeIDUserExecutable:
		return true
	default:
		return false
	}
}

// boundNamespace is a NodeNameSpace in which an operation acts on the Node n,
// the one its decision was about, for the NodeId id, whatever the namespace
// holds for id meanwhile: the operation is carried out on the incarnation
// that was authorized or not at all.
type boundNamespace struct {
	*NodeNameSpace
	id *ua.NodeID
	n  *Node
}

func (b boundNamespace) Node(id *ua.NodeID) *Node {
	if sameNodeID(id, b.id) {
		return b.n
	}
	return b.NodeNameSpace.Node(id)
}

func (b boundNamespace) Attribute(id *ua.NodeID, attr ua.AttributeID) *ua.DataValue {
	if sameNodeID(id, b.id) {
		return b.attributeOf(b.n, id, attr)
	}
	return b.NodeNameSpace.Attribute(id, attr)
}

func (b boundNamespace) SetAttribute(id *ua.NodeID, attr ua.AttributeID, val *ua.DataValue) ua.StatusCode {
	if sameNodeID(id, b.id) {
		return b.setAttributeOf(b.n, id, attr, val)
	}
	return b.NodeNameSpace.SetAttribute(id, attr, val)
}

func (b boundNamespace) Browse(bd *ua.BrowseDescription) *ua.BrowseResult {
	if bd != nil && sameNodeID(bd.NodeID, b.id) {
		b.srv.cfg.logger.Debug("browse request", "node_id", bd.NodeID, "result_mask", bd.ResultMask)
		if stop := b.srv.cfg.testStop; stop != nil {
			stop("browse request", bd.NodeID)
		}
		return b.browseOf(b.n, bd)
	}
	return b.NodeNameSpace.Browse(bd)
}

// boundNode is the NodeNameSpace of the Node n, ns, as boundNamespace for the
// NodeId of n. It is the Node itself, so that it is a NameSpace without an
// allocation for each operation.
type boundNode Node

func (b *boundNode) node() *Node                            { return (*Node)(b) }
func (b *boundNode) space() *NodeNameSpace                  { return b.node().ns.(*NodeNameSpace) }
func (b *boundNode) Name() string                           { return b.space().Name() }
func (b *boundNode) AddNode(n *Node) *Node                  { return b.space().AddNode(n) }
func (b *boundNode) Objects() *Node                         { return b.space().Objects() }
func (b *boundNode) Root() *Node                            { return b.space().Root() }
func (b *boundNode) ID() uint16                             { return b.space().ID() }
func (b *boundNode) SetID(id uint16)                        { b.space().SetID(id) }
func (b *boundNode) DeleteNode(id *ua.NodeID) ua.StatusCode { return b.space().DeleteNode(id) }

func (b *boundNode) Node(id *ua.NodeID) *Node {
	if sameNodeID(id, b.node().ID()) {
		return b.node()
	}
	return b.space().Node(id)
}

func (b *boundNode) Attribute(id *ua.NodeID, attr ua.AttributeID) *ua.DataValue {
	if sameNodeID(id, b.node().ID()) {
		return b.space().attributeOf(b.node(), id, attr)
	}
	return b.space().Attribute(id, attr)
}

func (b *boundNode) SetAttribute(id *ua.NodeID, attr ua.AttributeID, val *ua.DataValue) ua.StatusCode {
	if sameNodeID(id, b.node().ID()) {
		return b.space().setAttributeOf(b.node(), id, attr, val)
	}
	return b.space().SetAttribute(id, attr, val)
}

func (b *boundNode) Browse(bd *ua.BrowseDescription) *ua.BrowseResult {
	if bd != nil && sameNodeID(bd.NodeID, b.node().ID()) {
		b.space().srv.cfg.logger.Debug("browse request", "node_id", bd.NodeID, "result_mask", bd.ResultMask)
		if stop := b.space().srv.cfg.testStop; stop != nil {
			stop("browse request", bd.NodeID)
		}
		return b.space().browseOf(b.node(), bd)
	}
	return b.space().Browse(bd)
}

// boundTo returns ns as the operation that b authorized sees it: the Node of
// the i-th NodeId of the binding for it, if the server numbers it. Otherwise,
// also without a binding, it returns ns.
func (b *decisionBinding) boundTo(ns NameSpace, i int) NameSpace {
	n, ok := b.node(i)
	as, isNodes := ns.(*NodeNameSpace)
	if !ok || !isNodes {
		return ns
	}
	if n != nil {
		if own, _ := n.ns.(*NodeNameSpace); own == as {
			return (*boundNode)(n)
		}
	}
	// The Node was not there when the decision was made (or is of another
	// namespace): the operation finds none.
	return boundNamespace{NodeNameSpace: as, id: b.nids[i], n: n}
}
