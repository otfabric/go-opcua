// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/server/attrs"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// NodeManagementService implements the Node Management Service Set.
//
// The service set is optional (Part 4 §5.8; the Node Management facets of
// Part 7) and off unless the server is created with [EnableNodeManagement]:
// without it AddNodes, AddReferences, DeleteNodes and DeleteReferences
// answer Bad_ServiceUnsupported. With it, each operation is authorized; see
// [NodeManagementAccessController].
//
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.8
type NodeManagementService struct {
	srv *Server
}

// EnableNodeManagement lets clients change the address space with the
// AddNodes, AddReferences, DeleteNodes and DeleteReferences services. Each
// operation is authorized:
//
//   - The RolePermissions of the nodes are checked under every AccessController:
//     AddReference for the parent of AddNodes and the source node of
//     AddReferences, RemoveReference for that of DeleteReferences, DeleteNode
//     for the node of DeleteNodes, and AddNode of the DefaultRolePermissions of
//     the namespace of a new node (Part 3 §8.55).
//   - An [AccessController] that implements [NodeManagementAccessController]
//     decides every operation ([RBACAccessController] does, from the
//     AddNode, DeleteNode, AddReference and RemoveReference permissions).
//     The RequestedNewNodeID of an AddNodesItem it is asked about is the one
//     that the server assigned, where the client requested none. Nodes of
//     namespace 0 also need these permissions, granted explicitly, under a
//     NodeManagementAccessController that is no RBACAccessController.
//   - Any other AccessController, the [DefaultAccessController] included, is
//     asked CheckWrite for the node the operation changes: the parent of
//     AddNodes, the node of DeleteNodes and the source node of
//     AddReferences and DeleteReferences. Nodes of namespace 0 cannot be
//     added or deleted and their references cannot be changed.
//
// The node at the other end of a Reference is authorized as well where that end
// changes (AddReferences, DeleteReferences with deleteBidirectional, DeleteNodes
// with deleteTargetReferences): by AddReference or RemoveReference, if the
// node has RolePermissions, and by CheckWrite under an AccessController that is no NodeManagementAccessController, outside of
// namespace 0. DeleteNodes leaves a Reference that the user may not remove and
// answers Uncertain_ReferenceNotDeleted. The AccessRestrictions of all these
// nodes apply (Part 3 §8.56), and the [Guard]s are asked CheckWrite for each.
//
// The TypeDefinitionNode of a node that AddNodes adds has to be one that the user
// may browse, as the node gets its Attributes and hierarchy
// (Bad_TypeDefinitionInvalid). Its Variables begin with the Values of their
// VariableType and InstanceDeclarations that the user may read, with null
// otherwise.
//
// DeleteNodes deletes the NodeVersion Property of a node with it. Its deletion is
// authorized as that of the node, and neither is deleted if one of them is refused.
//
// The diagnostics nodes of sessions are never changed. A refused
// operation answers Bad_UserAccessDenied (Part 4 §5.8.2 to §5.8.5).
func EnableNodeManagement() Option {
	return func(s *serverConfig) error {
		s.nodeManagement = true
		return nil
	}
}

// NodeManagementAccessController is an [AccessController] that also decides
// the operations of the Node Management services, which the server asks it
// once [EnableNodeManagement] is set. Return [ua.StatusOK] to allow the
// operation, or a Bad status (e.g. [ua.StatusBadUserAccessDenied]) as its
// result.
type NodeManagementAccessController interface {
	CheckAddNodes(ctx context.Context, session *Session, item *ua.AddNodesItem) ua.StatusCode
	CheckDeleteNodes(ctx context.Context, session *Session, item *ua.DeleteNodesItem) ua.StatusCode
	CheckAddReferences(ctx context.Context, session *Session, item *ua.AddReferencesItem) ua.StatusCode
	CheckDeleteReferences(ctx context.Context, session *Session, item *ua.DeleteReferencesItem) ua.StatusCode
}

// nodeManagementOp is one operation of the Node Management services.
type nodeManagementOp struct {
	// node is the node the operation changes: the parent of AddNodes, the
	// node of DeleteNodes, the source node of Add/DeleteReferences.
	node *ua.NodeID
	// created is the node AddNodes creates or DeleteNodes deletes, nil for
	// the reference services.
	created *ua.NodeID
	// other is the node at the other end of a Reference that the operation
	// changes there as well, nil for none, and permission what it has to grant.
	other      *ua.NodeID
	permission ua.PermissionType
	// required is the permission that node has to grant, and addNode that the
	// DefaultRolePermissions of the namespace of created have to grant AddNode.
	required ua.PermissionType
	// gone is the status of the operation when node, created or other was
	// deleted after the decision was made, with none in its place: what the
	// service has for that node when it does not exist (holdsOrGone), Part 4
	// §5.8.2.4 to §5.8.5.4.
	gone    [3]ua.StatusCode
	addNode bool
	// controller asks a NodeManagementAccessController.
	controller func(NodeManagementAccessController, *Session) ua.StatusCode
}

// checkNodeManagement authorizes one node management operation over sc: by the
// RolePermissions, the AccessRestrictions of the nodes it changes (Part 3
// §8.56), the AccessController and the Guards, in that order, so that a refusal
// of the application does not replace Bad_SecurityModeInsufficient. done tells
// the OperationGuards that it is over; it is a no-op unless the status is Good.
//
// The decision is bound (decision_binding.go) to the session, its Roles, the
// permissions and the nodes op.node, op.created and op.other, in that order,
// as they are before it is asked. It is refused unless the binding holds when
// the decisions are made, and the caller changes the nodes of the binding
// (boundNode), not others put in their place meanwhile.
//
// Application code that panics refuses the operation with Bad_InternalError;
// the other operations of the request go on.
func (s *NodeManagementService) checkNodeManagement(ctx context.Context, sc *uasc.SecureChannel, sess *session, op nodeManagementOp) (st ua.StatusCode, done func(), b decisionBinding) {
	b = s.srv.bindDecision(sess, op.required, op.node, op.created, op.other)
	// The decisions are asked without the lock of the request; b tells
	// whether they still hold.
	s.srv.outsideAccess(ctx, func(ctx context.Context) { st, done = s.decideNodeManagement(ctx, sc, sess, op) })
	if st == ua.StatusOK {
		if st = s.srv.holdsOrGone(&b, op.required, op.gone[:]...); st != ua.StatusOK {
			done()
			done = noDone
		}
	}
	return st, done, b
}

// The statuses of node management operations whose node, created or other
// node was deleted after their decision (nodeManagementOp.gone): the parent
// of AddNodes (Part 4 §5.8.2.4), the source and target of AddReferences and
// DeleteReferences (§5.8.3.4, §5.8.5.4), the node of DeleteNodes (§5.8.4.4).
var (
	addNodesGone    = [3]ua.StatusCode{ua.StatusBadParentNodeIDInvalid}
	referencesGone  = [3]ua.StatusCode{ua.StatusBadSourceNodeIDInvalid, 0, ua.StatusBadTargetNodeIDInvalid}
	deleteNodesGone = [3]ua.StatusCode{ua.StatusBadNodeIDUnknown, ua.StatusBadNodeIDUnknown}
)

// The NodeIds of the binding of checkNodeManagement: op.node, op.created (1)
// and op.other.
const (
	boundChanged = 0
	boundOther   = 2
)

// boundNode returns the node that the i-th NodeId of b, nid, was authorized
// for: the Node of the binding if the server numbers it, the one it has now
// for nid otherwise and without a binding.
func (s *Server) boundNode(ctx context.Context, b *decisionBinding, i int, nid *ua.NodeID) *Node {
	if b != nil {
		if n, ok := b.node(i); ok {
			return n
		}
	}
	return s.nodeIn(ctx, nid)
}

// decideNodeManagement asks the decisions of checkNodeManagement.
func (s *NodeManagementService) decideNodeManagement(ctx context.Context, sc *uasc.SecureChannel, sess *session, op nodeManagementOp) (st ua.StatusCode, done func()) {
	defer func() {
		if r := recover(); r != nil {
			logPanic(s.srv.cfg.logger, "authorizing a node management operation", r)
			st, done = ua.StatusBadInternalError, noDone
		}
	}()
	var changed []*ua.NodeID
	for _, nid := range []*ua.NodeID{op.node, op.created, op.other} {
		if nid == nil || slices.ContainsFunc(changed, nid.Equal) {
			continue
		}
		changed = append(changed, nid)
		if st := s.srv.diag.checkNodeManagement(sess, nid); st != ua.StatusOK {
			return st, noDone
		}
	}
	if st := s.permitted(sess, op); st != ua.StatusOK {
		return st, noDone
	}
	for _, nid := range changed {
		if st := s.srv.checkNodeRestrictions(sc, nid); st != ua.StatusOK {
			return st, noDone
		}
	}
	if st := s.allowed(ctx, sess, op); st != ua.StatusOK {
		return st, noDone
	}
	if st := s.mayChangeEnd(ctx, sess, op.other, op.permission); st != ua.StatusOK {
		return st, noDone
	}
	if st := s.srv.stillAsked(ctx, sess); st != ua.StatusOK {
		return st, noDone
	}
	// A node that AddNodes creates is not there to be guarded.
	changed = slices.DeleteFunc(changed, func(nid *ua.NodeID) bool { return s.srv.Node(nid) == nil })
	return s.guardNodes(ctx, sess, changed)
}

// guardNodes asks the Guards for a change of all nodes; see guardWrite.
func (s *NodeManagementService) guardNodes(ctx context.Context, sess *session, nodes []*ua.NodeID) (ua.StatusCode, func()) {
	var dones []func()
	done := func() {
		for _, f := range dones {
			f()
		}
	}
	for _, nid := range nodes {
		st, f := s.srv.guardWrite(ctx, sess, nid)
		if st != ua.StatusOK {
			done()
			return st, noDone
		}
		dones = append(dones, f)
	}
	return ua.StatusOK, done
}

// mayChangeEnd authorizes the change of the other end of a Reference, which is
// one of the node nid: AddReference and RemoveReference are permissions "to add
// [remove] references to a Node" (Part 3 §8.55). A NodeManagementAccessController
// has the whole item. For another AccessController it is a CheckWrite, as for the source node, outside of
// namespace 0, whose types and folders are targets of every address space.
func (s *NodeManagementService) mayChangeEnd(ctx context.Context, sess *session, nid *ua.NodeID, required ua.PermissionType) ua.StatusCode {
	if nid == nil {
		return ua.StatusOK
	}
	if st := s.srv.checkRolePermission(sess, nid, required); st != ua.StatusOK {
		return st
	}
	switch ac := s.srv.cfg.accessController.(type) {
	case NodeManagementAccessController:
		return ua.StatusOK
	default:
		if nid.Namespace() == 0 {
			return ua.StatusOK
		}
		return s.srv.refusedBy(ctx, DecisionAccessController, nid, 0, decided(ac.CheckWrite(ctx, sess.handle(), nid)))
	}
}

// permitted checks the RolePermissions for a node management operation (Part 3
// §8.55). AddNode is one of the DefaultRolePermissions only.
func (s *NodeManagementService) permitted(sess *session, op nodeManagementOp) ua.StatusCode {
	if op.addNode && op.created != nil {
		d := s.srv.namespaceDefaults(op.created.Namespace())
		if d != nil && d.RolePermissions != nil && !grants(sess, d.RolePermissions, ua.PermissionTypeAddNode) {
			return ua.StatusBadUserAccessDenied
		}
	}
	return s.srv.checkRolePermission(sess, op.node, op.required)
}

// allowed asks the AccessController for a node management operation.
func (s *NodeManagementService) allowed(ctx context.Context, sess *session, op nodeManagementOp) ua.StatusCode {
	// Namespace 0 is the standard address space: its nodes are not added
	// or deleted, and their references are not changed, unless their
	// RolePermissions grant it and a NodeManagementAccessController allows it.
	// AddNodes below a node of namespace 0 (the Objects folder) is allowed.
	standard := op.created != nil && op.created.Namespace() == 0 ||
		op.created == nil && op.node != nil && op.node.Namespace() == 0
	if nmac, ok := s.srv.cfg.accessController.(NodeManagementAccessController); ok {
		if st := decided(op.controller(nmac, sess.handle())); st != ua.StatusOK || !standard {
			return s.srv.refusedBy(ctx, DecisionAccessController, op.node, 0, st)
		}
		return op.controller(NewRBACAccessController(s.srv), sess.handle())
	}
	if standard {
		return ua.StatusBadUserAccessDenied
	}
	target := op.node
	if target == nil {
		target = op.created
	}
	if target == nil {
		return ua.StatusOK // an invalid item, refused by the service
	}
	return s.srv.refusedBy(ctx, DecisionAccessController, target, 0, decided(s.srv.cfg.accessController.CheckWrite(ctx, sess.handle(), target)))
}

// enabled returns Bad_ServiceUnsupported unless node management is on.
func (s *NodeManagementService) enabled() error {
	if !s.srv.cfg.nodeManagement {
		return ua.StatusBadServiceUnsupported
	}
	return nil
}

// expandedLocal returns the local NodeId of an ExpandedNodeId, nil if none.
func expandedLocal(e *ua.ExpandedNodeID) *ua.NodeID {
	if e == nil {
		return nil
	}
	return e.NodeID
}

// resolve returns e with the index of its NamespaceUri in the NamespaceArray as
// the NamespaceIndex: "If it is specified, then the NamespaceIndex inside the
// NodeId shall be ignored" (Part 6 §5.2.2.10). It returns false for a
// NamespaceUri the server does not have.
func (s *Server) resolve(e *ua.ExpandedNodeID) (*ua.ExpandedNodeID, bool) {
	if e == nil || e.NodeID == nil || e.NamespaceURI == "" {
		return e, true
	}
	for i, name := range s.NamespaceURIs() {
		if name != e.NamespaceURI {
			continue
		}
		n := nodeIDIn(e.NodeID, uint16(i))
		return ua.NewExpandedNodeID(n, "", e.ServerIndex), true
	}
	return nil, false
}

// nodeIDIn returns n with the NamespaceIndex ns.
func nodeIDIn(n *ua.NodeID, ns uint16) *ua.NodeID {
	switch n.Type() {
	case ua.NodeIDTypeTwoByte, ua.NodeIDTypeFourByte, ua.NodeIDTypeNumeric:
		return ua.NewNumericNodeID(ns, n.IntID())
	default:
		n = ua.NewNodeIDFromExpandedNodeID(ua.NewExpandedNodeID(n, "", 0))
		_ = n.SetNamespace(ns)
		return n
	}
}

// resolveItem returns item with the ExpandedNodeIds resolved.
func (s *NodeManagementService) resolveItem(item *ua.AddNodesItem) (*ua.AddNodesItem, ua.StatusCode) {
	it := *item
	for _, x := range []struct {
		id **ua.ExpandedNodeID
		st ua.StatusCode
	}{
		{&it.ParentNodeID, ua.StatusBadParentNodeIDInvalid},
		{&it.RequestedNewNodeID, ua.StatusBadNodeIDRejected},
		{&it.TypeDefinition, ua.StatusBadTypeDefinitionInvalid},
	} {
		// A Node of another server has no Node here to add to, and "the
		// serverIndex in the expanded NodeId shall be 0" of a new Node (Part 4
		// §5.8.2.2).
		e, ok := s.srv.resolve(*x.id)
		if !ok || e != nil && e.ServerIndex != 0 {
			return nil, x.st
		}
		*x.id = e
	}
	if isNullNodeID(expandedLocal(it.RequestedNewNodeID)) {
		ns := s.newNodeNamespace(&it)
		if ns == nil {
			return nil, ua.StatusBadNodeIDRejected
		}
		it.RequestedNewNodeID = ua.NewExpandedNodeID(ns.freeNodeID(), "", 0)
	}
	return &it, ua.StatusOK
}

// newNodeNamespace returns the namespace for a Node whose NodeId the server
// assigns: "If the Client does not want to request a NodeId, then it sets the
// value of this parameter to the null expanded NodeId" (Part 4 §5.8.2.2). It is
// the namespace of the parent, that of the BrowseName or the first of the
// application; those of namespace 0 are not the server's to assign. It is nil if
// there is none.
func (s *NodeManagementService) newNodeNamespace(item *ua.AddNodesItem) *NodeNameSpace {
	var candidates []int
	if p := expandedLocal(item.ParentNodeID); p != nil {
		candidates = append(candidates, int(p.Namespace()))
	}
	if item.BrowseName != nil {
		candidates = append(candidates, int(item.BrowseName.NamespaceIndex))
	}
	for i := range s.srv.Namespaces() {
		candidates = append(candidates, i)
	}
	for _, i := range candidates {
		if i == 0 {
			continue
		}
		if ns, err := s.srv.Namespace(i); err == nil {
			if nns, ok := ns.(*NodeNameSpace); ok {
				return nns
			}
		}
	}
	return nil
}

// AddNodes implements the OPC UA AddNodes service.
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.8.2
func (s *NodeManagementService) AddNodes(ctx context.Context, sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
	s.srv.cfg.logger.Debug("handling request", "type", fmt.Sprintf("%T", r))

	req, err := safeReq[*ua.AddNodesRequest](r)
	if err != nil {
		return nil, err
	}
	if err := s.enabled(); err != nil {
		return nil, err
	}
	sess := s.srv.sb.lookup(req.RequestHeader.AuthenticationToken, sc, reqID)

	// The request is one update: one GeneralModelChangeEvent reports the
	// nodes it adds (model_change.go).
	mc := s.srv.modelChanges()
	defer mc.flush()
	results := make([]*ua.AddNodesResult, len(req.NodesToAdd))
	// Application code that ends the goroutine (runtime.Goexit) ends the
	// request at the item it was called for: the items before it keep their
	// results, that one and the rest are Bad_InternalError.
	returned, cur := false, 0
	defer func() {
		if !returned {
			for i := cur; i < len(results); i++ {
				results[i] = &ua.AddNodesResult{StatusCode: ua.StatusBadInternalError}
			}
			answerOnExit(ctx, addNodesResponse(req, results))
		}
	}()
	for i, item := range req.NodesToAdd {
		cur = i
		if item == nil {
			results[i] = &ua.AddNodesResult{StatusCode: ua.StatusBadNodeIDInvalid}
			continue
		}
		item, st := s.resolveItem(item)
		if st != ua.StatusOK {
			results[i] = &ua.AddNodesResult{StatusCode: st}
			continue
		}
		st, done, bound := s.checkNodeManagement(ctx, sc, sess, nodeManagementOp{
			node:    expandedLocal(item.ParentNodeID),
			created: expandedLocal(item.RequestedNewNodeID),
			// The Reference to the new Node.
			required: ua.PermissionTypeAddReference,
			addNode:  true,
			gone:     addNodesGone,
			controller: func(c NodeManagementAccessController, h *Session) ua.StatusCode {
				return c.CheckAddNodes(ctx, h, item)
			},
		})
		if st != ua.StatusOK {
			results[i] = &ua.AddNodesResult{StatusCode: st}
			continue
		}
		switch {
		case !s.srv.seesReference(ctx, sc, sess, item.TypeDefinition):
			// The Node would have the initial Attributes and the hierarchy of
			// the type (Part 3 §6.4.2), which the user may not see: "This
			// implies that the Client is able to Read to Attributes other than
			// the Value" (§8.55, Browse). No AddReference: it is "the Node to
			// which the Reference is to be added" that has to grant it (Part 4
			// §5.8.3.2), and HasTypeDefinition is one of the new Node.
			results[i] = &ua.AddNodesResult{StatusCode: ua.StatusBadTypeDefinitionInvalid}
		default:
			// The decision of the application on the TypeDefinition is
			// made without the lock as well.
			if st := s.srv.holdsOrGone(&bound, ua.PermissionTypeAddReference, addNodesGone[:]...); st != ua.StatusOK {
				results[i] = &ua.AddNodesResult{StatusCode: st}
				break
			}
			parent := s.srv.boundNode(ctx, &bound, boundChanged, expandedLocal(item.ParentNodeID))
			still := func() ua.StatusCode {
				return s.srv.holdsOrGone(&bound, ua.PermissionTypeAddReference, addNodesGone[:]...)
			}
			results[i] = s.addNode(ctx, item, parent, mc, s.srv.readableValues(ctx, sc, sess), still)
		}
		done()
	}

	returned = true
	return addNodesResponse(req, results), nil
}

// checkNode checks what an AddNodesItem says of the Node to add below parent,
// nil if there is none, and returns its TypeDefinitionNode, nil for none, and
// its Attributes (Part 4 §5.8.2.4).
func (s *NodeManagementService) checkNode(item *ua.AddNodesItem, parent *Node) (typ *Node, attributes []nodeAttribute, st ua.StatusCode) {
	if _, ok := classNodeAttributes[item.NodeClass]; !ok {
		return nil, nil, ua.StatusBadNodeClassInvalid
	}
	if item.BrowseName == nil || item.BrowseName.Name == "" {
		return nil, nil, ua.StatusBadBrowseNameInvalid
	}
	attributes, ok := nodeAttributes(item)
	if !ok {
		return nil, nil, ua.StatusBadNodeAttributesInvalid
	}
	// "All Nodes are added as a Reference to an existing Node using a
	// hierarchical ReferenceType" (Part 4 §5.8.2.2).
	if parent == nil {
		return nil, nil, ua.StatusBadParentNodeIDInvalid
	}
	if !s.srv.isReferenceType(item.ReferenceTypeID) {
		return nil, nil, ua.StatusBadReferenceTypeIDInvalid
	}
	if !s.srv.isSubtypeOf(item.ReferenceTypeID, ua.NewNumericNodeID(0, id.HierarchicalReferences)) || s.srv.isAbstract(item.ReferenceTypeID) {
		return nil, nil, ua.StatusBadReferenceNotAllowed
	}
	if s.hasChild(parent, item.ReferenceTypeID, item.BrowseName) {
		return nil, nil, ua.StatusBadBrowseNameDuplicated
	}
	// "This parameter shall be null for all NodeClasses other than Object and
	// Variable in which case it shall be provided" (Part 4 §5.8.2.2).
	typeClass, typed := map[ua.NodeClass]ua.NodeClass{
		ua.NodeClassObject: ua.NodeClassObjectType, ua.NodeClassVariable: ua.NodeClassVariableType,
	}[item.NodeClass]
	if t := expandedLocal(item.TypeDefinition); typed || !isNullNodeID(t) {
		// Of an abstract type "no Objects", "no Variable of this type shall
		// exist" (Part 3 §5.5.2, §5.6.5).
		if typ = s.srv.Node(t); typ == nil || typ.NodeClass() != typeClass || typ.boolAttr(ua.AttributeIDIsAbstract) {
			return nil, nil, ua.StatusBadTypeDefinitionInvalid
		}
	}
	return typ, attributes, ua.StatusOK
}

// hasChild reports whether parent has a Node by the ReferenceType typ with the
// BrowseName name, which "is not unique among nodes that share the same
// relationship with the parent" then (Part 4 §5.8.2.4).
func (s *NodeManagementService) hasChild(parent *Node, typ *ua.NodeID, name *ua.QualifiedName) bool {
	for _, r := range parent.refsSnapshot() {
		if r == nil || !r.IsForward || r.NodeID == nil || r.BrowseName == nil || *r.BrowseName != *name || !sameNodeID(r.ReferenceTypeID, typ) {
			continue
		}
		// Not a Reference to a Node that is deleted.
		if s.srv.Node(r.NodeID.NodeID) != nil {
			return true
		}
	}
	return false
}

// addNode adds the Node of item below parent, the Node of its ParentNodeId
// that the operation was authorized for. initialOf returns the Value of a type
// or InstanceDeclaration that a new Node begins with. A NameSpace of the
// application is asked without the lock of the request.
func (s *NodeManagementService) addNode(ctx context.Context, item *ua.AddNodesItem, parent *Node, mc *modelChanges, initialOf func(*Node) ValueFunc, still func() ua.StatusCode) *ua.AddNodesResult {
	refused := func(st ua.StatusCode) *ua.AddNodesResult { return &ua.AddNodesResult{StatusCode: st} }
	nid := item.RequestedNewNodeID.NodeID
	ns, err := s.srv.Namespace(int(nid.Namespace()))
	if err != nil {
		// "The requested node id was rejected [...] because it was invalid"
		// (Part 4 §5.8.2.4).
		return refused(ua.StatusBadNodeIDRejected)
	}
	ns = inRequest(ctx, ns)

	// Check if node already exists.
	if ns.Node(nid) != nil {
		return refused(ua.StatusBadNodeIDExists)
	}
	nns, isNodeNS := ns.(*NodeNameSpace)
	versioned := isNodeNS && s.srv.cfg.addrSpace.nodeVersionOnAdd && mc != nil
	// The type system, which a NameSpace of the application may hold, is
	// asked without the lock of the request; the decision and the NodeId are
	// checked again after it.
	var (
		typ        *Node
		attributes []nodeAttribute
		st         ua.StatusCode
		children   []*instance
		planned    = true
		property   bool
	)
	s.srv.outsideSpaces(ctx, func(context.Context) {
		if typ, attributes, st = s.checkNode(item, parent); st != ua.StatusOK {
			return
		}
		if typ != nil {
			children, planned = s.srv.planInstance(typ)
		}
		property = versioned && s.srv.isProperty(item, typ)
	})
	if st != ua.StatusOK {
		return refused(st)
	}
	if s.srv.appSpaces.Load() {
		if st := still(); st != ua.StatusOK {
			return refused(st)
		}
		if ns.Node(nid) != nil {
			return refused(ua.StatusBadNodeIDExists)
		}
	}
	if typ != nil {
		if !planned {
			return refused(ua.StatusBadResourceUnavailable)
		}
		// The server assigns the NodeIds of the children in the namespace of
		// the Node, where it can.
		if len(children) > 0 && (!isNodeNS || nid.Namespace() == 0) {
			return refused(ua.StatusBadNodeIDRejected)
		}
	}

	n := newNode(nid, item, typ, attributes, initialOf)
	if isNodeNS {
		// The NodeVersion "does not apply to Properties" (Part 3 §5.6.2),
		// which "are not allowed to have Properties" (§4.5.2).
		if versioned && !property {
			nns.AddNodeVersion(n)
		}
		nns.addNode(n)
	} else if ns.AddNode(n); ns.Node(nid) == nil {
		// A namespace that keeps no Nodes, such as a MapNamespace.
		return refused(ua.StatusBadNodeIDRejected)
	}
	mc.noteAdded(n)

	if typ != nil {
		mc.addRef(n, typ, ua.NewNumericNodeID(0, id.HasTypeDefinition))
		s.srv.addInstances(n, nns, children, mc, initialOf)
	}
	mc.addRef(parent, n, item.ReferenceTypeID)

	return &ua.AddNodesResult{
		StatusCode:  ua.StatusGood,
		AddedNodeID: nid,
	}
}

// isProperty reports whether item adds a Property: a Variable of the PropertyType,
// or one that its parent references with HasProperty (Part 3 §4.5.2).
func (s *Server) isProperty(item *ua.AddNodesItem, typ *Node) bool {
	return item.NodeClass == ua.NodeClassVariable &&
		(s.isSubtypeOf(typ.ID(), ua.NewNumericNodeID(0, id.PropertyType)) ||
			s.isSubtypeOf(item.ReferenceTypeID, ua.NewNumericNodeID(0, id.HasProperty)))
}

// AddReferences implements the OPC UA AddReferences service.
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.8.3
func (s *NodeManagementService) AddReferences(ctx context.Context, sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
	s.srv.cfg.logger.Debug("handling request", "type", fmt.Sprintf("%T", r))

	req, err := safeReq[*ua.AddReferencesRequest](r)
	if err != nil {
		return nil, err
	}
	if err := s.enabled(); err != nil {
		return nil, err
	}
	sess := s.srv.sb.lookup(req.RequestHeader.AuthenticationToken, sc, reqID)

	mc := s.srv.modelChanges()
	defer mc.flush()
	results := make([]ua.StatusCode, len(req.ReferencesToAdd))
	// Application code that ends the goroutine (runtime.Goexit) ends the
	// request at the item it was called for: the items before it keep their
	// results, that one and the rest are Bad_InternalError.
	returned, cur := false, 0
	defer func() {
		if !returned {
			for i := cur; i < len(results); i++ {
				results[i] = ua.StatusBadInternalError
			}
			answerOnExit(ctx, addReferencesResponse(req, results))
		}
	}()
	for i, item := range req.ReferencesToAdd {
		cur = i
		if item == nil || item.SourceNodeID == nil {
			results[i] = ua.StatusBadSourceNodeIDInvalid
			continue
		}
		target, ok := s.target(item.TargetNodeID, item.TargetServerURI)
		if !ok {
			results[i] = ua.StatusBadTargetNodeIDInvalid
			continue
		}
		resolved := *item
		resolved.TargetNodeID = target
		item := &resolved
		op := nodeManagementOp{
			node:       item.SourceNodeID,
			required:   ua.PermissionTypeAddReference,
			permission: ua.PermissionTypeAddReference,
			gone:       referencesGone,
			controller: func(c NodeManagementAccessController, h *Session) ua.StatusCode {
				return c.CheckAddReferences(ctx, h, item)
			},
		}
		if !s.isRemote(item) {
			op.other = expandedLocal(item.TargetNodeID)
		}
		st, done, bound := s.checkNodeManagement(ctx, sc, sess, op)
		if st != ua.StatusOK {
			results[i] = st
			continue
		}
		results[i] = s.addReference(ctx, item, &bound, mc)
		done()
	}

	returned = true
	return addReferencesResponse(req, results), nil
}

// target returns the target of a Reference as the server keeps it: a Node of
// this server with its NamespaceIndex, one of another server, which serverURI or
// its ServerIndex names, with the NamespaceUri (Part 4 §5.8.3.2, §7.16). It
// returns false for a NamespaceUri the server does not have or that is missing.
func (s *NodeManagementService) target(e *ua.ExpandedNodeID, serverURI string) (*ua.ExpandedNodeID, bool) {
	if e == nil || e.NodeID == nil {
		return e, true
	}
	switch serverURI {
	case "":
		if e.ServerIndex == 0 {
			return s.srv.resolve(e)
		}
	case s.srv.cfg.applicationURI:
		return s.srv.resolve(ua.NewExpandedNodeID(e.NodeID, e.NamespaceURI, 0))
	}
	// "If the serverIndex indicates that the TargetNode is a remote Node, then
	// the nodeId shall contain the absolute namespace URI"; the namespaces
	// that the index stands for are those of the other server, but for 0.
	if e.NamespaceURI == "" && e.NodeID.Namespace() != 0 {
		return nil, false
	}
	return s.srv.canonical(e), true
}

// isRemote reports whether the resolved target of item is a Node of another
// server: TargetServerUri "overrides the serverIndex" (Part 4 §5.8.3.2).
func (s *NodeManagementService) isRemote(item *ua.AddReferencesItem) bool {
	uri := item.TargetServerURI
	return uri != "" && uri != s.srv.cfg.applicationURI || item.TargetNodeID != nil && item.TargetNodeID.ServerIndex != 0
}

// addReference adds the Reference of an AddReferencesItem with a resolved
// target (Part 4 §5.8.3) between the nodes that the operation was authorized
// for (checkNodeManagement).
func (s *NodeManagementService) addReference(ctx context.Context, item *ua.AddReferencesItem, bound *decisionBinding, mc *modelChanges) ua.StatusCode {
	if item.ReferenceTypeID == nil {
		return ua.StatusBadReferenceTypeIDInvalid
	}
	if item.TargetNodeID == nil || item.TargetNodeID.NodeID == nil {
		return ua.StatusBadTargetNodeIDInvalid
	}
	sourceNode := s.srv.boundNode(ctx, bound, boundChanged, item.SourceNodeID)
	if sourceNode == nil {
		return ua.StatusBadSourceNodeIDInvalid
	}
	remote := s.isRemote(item)
	var targetNode *Node
	if !remote {
		if targetNode = s.srv.boundNode(ctx, bound, boundOther, item.TargetNodeID.NodeID); targetNode == nil {
			return ua.StatusBadTargetNodeIDInvalid
		}
		if c := item.TargetNodeClass; c != ua.NodeClassUnspecified && c != targetNode.NodeClass() {
			return ua.StatusBadNodeClassInvalid
		}
	}

	// A ReferenceType of any namespace, which must exist as a
	// ReferenceType node (Part 4 §5.8.3).
	if !s.srv.isReferenceType(item.ReferenceTypeID) {
		return ua.StatusBadReferenceTypeIDInvalid
	}
	// "Abstract ReferenceTypes cannot be instantiated" (Part 3 §5.3.2).
	if s.srv.isAbstract(item.ReferenceTypeID) {
		return ua.StatusBadReferenceNotAllowed
	}
	if remote {
		return s.addRemoteReference(sourceNode, item, mc)
	}
	if st := s.srv.referenceModelStatus(sourceNode, targetNode, item.ReferenceTypeID, item.IsForward); st != ua.StatusOK {
		return st
	}
	if !sourceNode.addRef(targetNode, item.ReferenceTypeID, item.IsForward) {
		return ua.StatusBadDuplicateReferenceNotAllowed
	}
	// Both ends record the reference: "an added bidirectional
	// Reference is reflected by two changes" (Part 5 §12.16).
	mc.note(sourceNode, ua.ModelChangeStructureVerbMaskReferenceAdded)
	mc.note(targetNode, ua.ModelChangeStructureVerbMaskReferenceAdded)
	return ua.StatusOK
}

// addRemoteReference adds a Reference between n and a Node of another server,
// which has the other end: "remote Servers are identified by their URI and not by
// their ServerArray index" (Part 4 §5.8.3.1), or by an index of the array.
func (s *NodeManagementService) addRemoteReference(n *Node, item *ua.AddReferencesItem, mc *modelChanges) ua.StatusCode {
	target, uri := item.TargetNodeID, item.TargetServerURI
	if uri != "" {
		if u, err := url.Parse(uri); err != nil || u.Scheme == "" || len(uri) > maxServerURILength {
			return ua.StatusBadServerURIInvalid
		}
		index, ok := s.srv.serverIndex(uri)
		if !ok {
			return ua.StatusBadServerURIInvalid
		}
		target = ua.NewExpandedNodeID(target.NodeID, target.NamespaceURI, index)
	} else if !s.srv.knowsServer(target.ServerIndex) {
		return ua.StatusBadTargetNodeIDInvalid
	}
	// The NodeClass of a remote Node is not validated (Part 4 §5.8.3.2).
	class := item.TargetNodeClass
	if _, ok := classNodeAttributes[class]; !ok {
		class = ua.NodeClassUnspecified
	}
	// The BrowseName and TypeDefinition of a remote Node "may be null or
	// empty", but "the displayName shall be provided" (Part 4 §7.29).
	if !n.addRemoteRef(&ua.ReferenceDescription{
		ReferenceTypeID: item.ReferenceTypeID,
		IsForward:       item.IsForward,
		NodeID:          target,
		BrowseName:      &ua.QualifiedName{},
		DisplayName:     attrs.DisplayName(target.NodeID.String(), ""),
		NodeClass:       class,
		TypeDefinition:  ua.NewTwoByteExpandedNodeID(0),
	}) {
		return ua.StatusBadDuplicateReferenceNotAllowed
	}
	mc.note(n, ua.ModelChangeStructureVerbMaskReferenceAdded)
	return ua.StatusOK
}

// DeleteNodes implements the OPC UA DeleteNodes service. With
// deleteTargetReferences it deletes the references from the nodes of this server
// that the deleted node holds the inverse end of; "the Server cannot guarantee
// that it is able to delete all References from TargetNodes", and a reference
// from another server is Uncertain_ReferenceNotDeleted.
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.8.4
func (s *NodeManagementService) DeleteNodes(ctx context.Context, sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
	s.srv.cfg.logger.Debug("handling request", "type", fmt.Sprintf("%T", r))

	req, err := safeReq[*ua.DeleteNodesRequest](r)
	if err != nil {
		return nil, err
	}
	if err := s.enabled(); err != nil {
		return nil, err
	}
	sess := s.srv.sb.lookup(req.RequestHeader.AuthenticationToken, sc, reqID)

	mc := s.srv.modelChanges()
	defer mc.flush()
	results := make([]ua.StatusCode, len(req.NodesToDelete))
	// Application code that ends the goroutine (runtime.Goexit) ends the
	// request at the item it was called for: the items before it keep their
	// results, that one and the rest are Bad_InternalError.
	returned, cur := false, 0
	defer func() {
		if !returned {
			for i := cur; i < len(results); i++ {
				results[i] = ua.StatusBadInternalError
			}
			answerOnExit(ctx, deleteNodesResponse(req, results))
		}
	}()
	for i, item := range req.NodesToDelete {
		cur = i
		if item == nil || item.NodeID == nil {
			results[i] = ua.StatusBadNodeIDInvalid
			continue
		}
		results[i] = s.deleteItem(ctx, sc, sess, item, mc)
	}

	returned = true
	return deleteNodesResponse(req, results), nil
}

// deleteItem deletes the node of a DeleteNodesItem, if the user may, with its
// NodeVersion Property, which the user has to be allowed to delete, too: neither
// goes without the other.
func (s *NodeManagementService) deleteItem(ctx context.Context, sc *uasc.SecureChannel, sess *session, item *ua.DeleteNodesItem, mc *modelChanges) ua.StatusCode {
	st, done, bound := s.checkDelete(ctx, sc, sess, item)
	defer done()
	if st != ua.StatusOK {
		return st
	}
	// The node that the deletion was authorized for, not another put in
	// its place meanwhile.
	n := s.srv.boundNode(ctx, &bound, boundChanged, item.NodeID)
	var version *Node
	if vid := s.nodeVersionOf(n); vid != nil {
		st, done, vbound := s.checkDelete(ctx, sc, sess, &ua.DeleteNodesItem{NodeID: vid, DeleteTargetReferences: item.DeleteTargetReferences})
		defer done()
		if st != ua.StatusOK {
			return st
		}
		if st := s.srv.holdsOrGone(&bound, ua.PermissionTypeDeleteNode, deleteNodesGone[:]...); st != ua.StatusOK {
			return st
		}
		version = s.srv.boundNode(ctx, &vbound, boundChanged, vid)
	}
	ns, err := s.srv.Namespace(int(item.NodeID.Namespace()))
	if err != nil {
		return ua.StatusBadNodeIDUnknown
	}
	ns = inRequest(ctx, ns) // a NameSpace of the application: without the lock of the request
	// deleteTargetReferences: the references of which the node is the
	// target go from their source nodes too (Part 4 §5.8.4). Those of
	// which it is the source always go, with DeleteNode.
	var sources []*ua.ReferenceDescription
	if n != nil && item.DeleteTargetReferences {
		sources = n.allRefs()
	}
	if st = s.deleteNode(ns, n, item.NodeID, version, mc); st != ua.StatusGood {
		return st
	}
	self := ua.NewExpandedNodeID(item.NodeID, "", 0)
	for _, r := range sources {
		if r == nil || r.IsForward || r.NodeID == nil || r.NodeID.NodeID == nil {
			continue
		}
		if r.NodeID.ServerIndex != 0 {
			// The source node is on another server.
			st = ua.StatusUncertainReferenceNotDeleted
			continue
		}
		src := s.srv.nodeIn(ctx, r.NodeID.NodeID)
		if src == nil {
			continue
		}
		ended, done := s.checkEnd(ctx, sc, sess, src)
		if ended == ua.StatusBadNodeIDUnknown {
			continue // deleted meanwhile, with its end of the Reference
		}
		if ended != ua.StatusOK {
			st = ua.StatusUncertainReferenceNotDeleted
			continue
		}
		if src.removeRefEnd(self, r.ReferenceTypeID, true) {
			mc.note(src, ua.ModelChangeStructureVerbMaskReferenceDeleted)
		}
		done()
	}
	if n != nil {
		s.deleteInstances(ctx, sc, sess, n, item.DeleteTargetReferences, mc)
	}
	return st
}

// checkDelete authorizes the deletion of the node of item.
func (s *NodeManagementService) checkDelete(ctx context.Context, sc *uasc.SecureChannel, sess *session, item *ua.DeleteNodesItem) (ua.StatusCode, func(), decisionBinding) {
	return s.checkNodeManagement(ctx, sc, sess, nodeManagementOp{
		node:     item.NodeID,
		created:  item.NodeID,
		required: ua.PermissionTypeDeleteNode,
		gone:     deleteNodesGone,
		controller: func(c NodeManagementAccessController, h *Session) ua.StatusCode {
			return c.CheckDeleteNodes(ctx, h, item)
		},
	})
}

// nodeVersionOf returns the NodeId of the NodeVersion Property that is deleted with
// the node n: one of a NodeNameSpace that a node of a NodeNameSpace has.
func (s *NodeManagementService) nodeVersionOf(n *Node) *ua.NodeID {
	if _, ok := n.nodeNamespace(); !ok {
		return nil
	}
	vid := n.nodeVersionID()
	if _, ok := s.srv.Node(vid).nodeNamespace(); !ok {
		return nil
	}
	return vid
}

// checkEnd authorizes the removal of a Reference from the node n to one that
// is deleted. The decision is bound to n (decision_binding.go): it is refused
// unless n is still the node of its NodeId and the binding holds when it is
// made.
func (s *NodeManagementService) checkEnd(ctx context.Context, sc *uasc.SecureChannel, sess *session, n *Node) (ua.StatusCode, func()) {
	nid := n.ID()
	b := s.srv.bindDecision(sess, ua.PermissionTypeRemoveReference, nid)
	if m, ok := b.node(0); ok && m != n {
		return ua.StatusBadUserAccessDenied, noDone
	}
	if st := s.srv.diag.checkNodeManagement(sess, nid); st != ua.StatusOK {
		return st, noDone
	}
	// A Node of the application is looked up without the lock of the
	// request; b tells below whether the decision still holds.
	var restricted ua.StatusCode
	s.srv.outsideFor(ctx, nid, func(context.Context) { restricted = s.srv.checkNodeRestrictions(sc, nid) })
	if restricted != ua.StatusOK {
		return restricted, noDone
	}
	// The AccessController and the Guards decide without the lock of the
	// request; b tells below whether the decision still holds.
	var st ua.StatusCode
	done := noDone
	s.srv.outsideAccess(ctx, func(ctx context.Context) {
		if st = s.mayChangeEnd(ctx, sess, nid, ua.PermissionTypeRemoveReference); st == ua.StatusOK {
			st, done = s.guardNodes(ctx, sess, []*ua.NodeID{nid})
		}
	})
	if st == ua.StatusOK {
		if st = s.srv.holdsUnlessDeleted(&b, ua.PermissionTypeRemoveReference); st != ua.StatusOK {
			done()
			return st, noDone
		}
	}
	return st, done
}

// deleteInstances deletes the Nodes that AddNodes added beneath the deleted node
// n from its TypeDefinition: "Servers may delete additional Nodes [...] like
// child Nodes that exist based on a TypeDefinition" (Part 4 §5.8.4.1). One that
// another Node has too, or that the user may not delete, stays.
func (s *NodeManagementService) deleteInstances(ctx context.Context, sc *uasc.SecureChannel, sess *session, n *Node, targetReferences bool, mc *modelChanges) {
	for _, child := range n.takeInstances() {
		if s.srv.Node(child.ID()) != child || s.srv.hasParent(child) {
			continue
		}
		_ = s.deleteItem(ctx, sc, sess, &ua.DeleteNodesItem{NodeID: child.ID(), DeleteTargetReferences: targetReferences}, mc)
	}
}

// deleteNode deletes the node nid, n (nil if unknown), of the namespace ns
// and notes the change in mc: n, if ns is a NodeNameSpace, and no other node
// put in its place. Its NodeVersion Property version, which
// WithNodeVersionOnAddNodes may have given it, is deleted with it (nil for
// none), and so are the handlers of its Methods, or of it as a Method
// (unregisterMethodsOf).
func (s *NodeManagementService) deleteNode(ns NameSpace, n *Node, nid *ua.NodeID, version *Node, mc *modelChanges) ua.StatusCode {
	keys := s.srv.methodKeysOf(n)
	st := s.deleteNamespaceNode(ns, n, nid, version, mc)
	if st == ua.StatusGood {
		s.srv.unregisterMethodsOf(nid, keys)
	}
	return st
}

func (s *NodeManagementService) deleteNamespaceNode(ns NameSpace, n *Node, nid *ua.NodeID, version *Node, mc *modelChanges) ua.StatusCode {
	nns, ok := ns.(*NodeNameSpace)
	if !ok {
		return ns.DeleteNode(nid)
	}
	if n == nil {
		return ua.StatusBadNodeIDUnknown
	}
	st := nns.deleteNode(nid, n, mc)
	if st != ua.StatusGood {
		return st
	}
	if vns, ok := version.nodeNamespace(); ok {
		_ = vns.deleteNode(version.ID(), version, nil)
	}
	return st
}

// DeleteReferences implements the OPC UA DeleteReferences service.
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.8.5
func (s *NodeManagementService) DeleteReferences(ctx context.Context, sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
	s.srv.cfg.logger.Debug("handling request", "type", fmt.Sprintf("%T", r))

	req, err := safeReq[*ua.DeleteReferencesRequest](r)
	if err != nil {
		return nil, err
	}
	if err := s.enabled(); err != nil {
		return nil, err
	}
	sess := s.srv.sb.lookup(req.RequestHeader.AuthenticationToken, sc, reqID)

	mc := s.srv.modelChanges()
	defer mc.flush()
	results := make([]ua.StatusCode, len(req.ReferencesToDelete))
	// Application code that ends the goroutine (runtime.Goexit) ends the
	// request at the item it was called for: the items before it keep their
	// results, that one and the rest are Bad_InternalError.
	returned, cur := false, 0
	defer func() {
		if !returned {
			for i := cur; i < len(results); i++ {
				results[i] = ua.StatusBadInternalError
			}
			answerOnExit(ctx, deleteReferencesResponse(req, results))
		}
	}()
	for i, item := range req.ReferencesToDelete {
		cur = i
		if item == nil || item.SourceNodeID == nil {
			results[i] = ua.StatusBadSourceNodeIDInvalid
			continue
		}
		target, ok := s.target(item.TargetNodeID, "")
		if !ok {
			results[i] = ua.StatusBadTargetNodeIDInvalid
			continue
		}
		resolved := *item
		resolved.TargetNodeID = target
		item := &resolved
		op := nodeManagementOp{
			node:       item.SourceNodeID,
			required:   ua.PermissionTypeRemoveReference,
			permission: ua.PermissionTypeRemoveReference,
			gone:       referencesGone,
			controller: func(c NodeManagementAccessController, h *Session) ua.StatusCode {
				return c.CheckDeleteReferences(ctx, h, item)
			},
		}
		if item.DeleteBidirectional && target != nil && target.ServerIndex == 0 {
			op.other = target.NodeID
		}
		st, done, bound := s.checkNodeManagement(ctx, sc, sess, op)
		if st != ua.StatusOK {
			results[i] = st
			continue
		}
		results[i] = s.deleteReference(ctx, item, &bound, mc)
		done()
	}

	returned = true
	return deleteReferencesResponse(req, results), nil
}

// deleteReference deletes the Reference of a DeleteReferencesItem with a resolved
// target (Part 4 §5.8.5) from the nodes that the operation was authorized for
// (checkNodeManagement).
func (s *NodeManagementService) deleteReference(ctx context.Context, item *ua.DeleteReferencesItem, bound *decisionBinding, mc *modelChanges) ua.StatusCode {
	if item.ReferenceTypeID == nil {
		return ua.StatusBadReferenceTypeIDInvalid
	}
	if item.TargetNodeID == nil || item.TargetNodeID.NodeID == nil {
		return ua.StatusBadTargetNodeIDInvalid
	}
	sourceNode := s.srv.boundNode(ctx, bound, boundChanged, item.SourceNodeID)
	if sourceNode == nil {
		return ua.StatusBadSourceNodeIDInvalid
	}

	// The source end only, unless deleteBidirectional.
	remote := item.TargetNodeID.ServerIndex != 0
	if !sourceNode.removeRefEnd(item.TargetNodeID, item.ReferenceTypeID, item.IsForward) {
		if remote && !s.srv.knowsServer(item.TargetNodeID.ServerIndex) {
			return ua.StatusBadServerIndexInvalid
		}
		return ua.StatusBadNotFound
	}
	mc.note(sourceNode, ua.ModelChangeStructureVerbMaskReferenceDeleted)
	// The other end of a Reference to another server is on that server.
	if item.DeleteBidirectional && !remote {
		if targetNode := s.srv.boundNode(ctx, bound, boundOther, item.TargetNodeID.NodeID); targetNode != nil {
			inverseTarget := ua.NewExpandedNodeID(item.SourceNodeID, "", 0)
			if targetNode.removeRefEnd(inverseTarget, item.ReferenceTypeID, !item.IsForward) {
				mc.note(targetNode, ua.ModelChangeStructureVerbMaskReferenceDeleted)
			}
		}
	}
	return ua.StatusOK
}

// addNodesResponse is the response to an AddNodes request with its results.
func addNodesResponse(req *ua.AddNodesRequest, results []*ua.AddNodesResult) *ua.AddNodesResponse {
	return &ua.AddNodesResponse{
		ResponseHeader: &ua.ResponseHeader{
			Timestamp:          time.Now(),
			RequestHandle:      req.RequestHeader.RequestHandle,
			ServiceResult:      ua.StatusOK,
			ServiceDiagnostics: &ua.DiagnosticInfo{},
			StringTable:        []string{},
			AdditionalHeader:   ua.NewExtensionObject(nil),
		},
		Results:         results,
		DiagnosticInfos: []*ua.DiagnosticInfo{},
	}
}

// addReferencesResponse is the response to an AddReferences request with its results.
func addReferencesResponse(req *ua.AddReferencesRequest, results []ua.StatusCode) *ua.AddReferencesResponse {
	return &ua.AddReferencesResponse{
		ResponseHeader: &ua.ResponseHeader{
			Timestamp:          time.Now(),
			RequestHandle:      req.RequestHeader.RequestHandle,
			ServiceResult:      ua.StatusOK,
			ServiceDiagnostics: &ua.DiagnosticInfo{},
			StringTable:        []string{},
			AdditionalHeader:   ua.NewExtensionObject(nil),
		},
		Results:         results,
		DiagnosticInfos: []*ua.DiagnosticInfo{},
	}
}

// deleteNodesResponse is the response to a DeleteNodes request with its results.
func deleteNodesResponse(req *ua.DeleteNodesRequest, results []ua.StatusCode) *ua.DeleteNodesResponse {
	return &ua.DeleteNodesResponse{
		ResponseHeader: &ua.ResponseHeader{
			Timestamp:          time.Now(),
			RequestHandle:      req.RequestHeader.RequestHandle,
			ServiceResult:      ua.StatusOK,
			ServiceDiagnostics: &ua.DiagnosticInfo{},
			StringTable:        []string{},
			AdditionalHeader:   ua.NewExtensionObject(nil),
		},
		Results:         results,
		DiagnosticInfos: []*ua.DiagnosticInfo{},
	}
}

// deleteReferencesResponse is the response to a DeleteReferences request with its results.
func deleteReferencesResponse(req *ua.DeleteReferencesRequest, results []ua.StatusCode) *ua.DeleteReferencesResponse {
	return &ua.DeleteReferencesResponse{
		ResponseHeader: &ua.ResponseHeader{
			Timestamp:          time.Now(),
			RequestHandle:      req.RequestHeader.RequestHandle,
			ServiceResult:      ua.StatusOK,
			ServiceDiagnostics: &ua.DiagnosticInfo{},
			StringTable:        []string{},
			AdditionalHeader:   ua.NewExtensionObject(nil),
		},
		Results:         results,
		DiagnosticInfos: []*ua.DiagnosticInfo{},
	}
}
