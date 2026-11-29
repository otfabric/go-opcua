// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"fmt"
	"net/url"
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
//   - An [AccessController] that implements [NodeManagementAccessController]
//     decides every operation ([RBACAccessController] does, from the
//     AddNode, DeleteNode, AddReference and RemoveReference permissions).
//     The RequestedNewNodeID of an AddNodesItem it is asked about is the one
//     that the server assigned, where the client requested none.
//   - Any other AccessController, the [DefaultAccessController] included, is
//     asked CheckWrite for the node the operation changes: the parent of
//     AddNodes, the node of DeleteNodes and the source node of
//     AddReferences and DeleteReferences. Nodes of namespace 0 cannot be
//     added or deleted and their references cannot be changed.
//
// The diagnostics nodes of other sessions are never changed. A refused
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
	// controller asks a NodeManagementAccessController.
	controller func(NodeManagementAccessController, *Session) ua.StatusCode
}

// checkNodeManagement authorizes one node management operation.
func (s *NodeManagementService) checkNodeManagement(ctx context.Context, sess *session, op nodeManagementOp) ua.StatusCode {
	for _, nid := range []*ua.NodeID{op.node, op.created} {
		if nid != nil {
			if st := s.srv.diag.checkWrite(sess, nid); st != ua.StatusOK {
				return st
			}
		}
	}
	if nmac, ok := s.srv.cfg.accessController.(NodeManagementAccessController); ok {
		return op.controller(nmac, sess.handle())
	}
	// Namespace 0 is the standard address space: its nodes are not added
	// or deleted, and their references are not changed, unless a
	// NodeManagementAccessController allows it. AddNodes below a node of
	// namespace 0 (the Objects folder) is allowed.
	if op.created != nil && op.created.Namespace() == 0 {
		return ua.StatusBadUserAccessDenied
	}
	if op.created == nil && op.node != nil && op.node.Namespace() == 0 {
		return ua.StatusBadUserAccessDenied
	}
	target := op.node
	if target == nil {
		target = op.created
	}
	if target == nil {
		return ua.StatusOK // an invalid item, refused by the service
	}
	return s.srv.cfg.accessController.CheckWrite(ctx, sess.handle(), target)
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
	for i, ns := range s.Namespaces() {
		if ns.Name() != e.NamespaceURI {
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
	sess := s.srv.sb.Session(req.RequestHeader.AuthenticationToken)

	// The request is one update: one GeneralModelChangeEvent reports the
	// nodes it adds (model_change.go).
	mc := s.srv.modelChanges()
	defer mc.flush()
	results := make([]*ua.AddNodesResult, len(req.NodesToAdd))
	for i, item := range req.NodesToAdd {
		if item == nil {
			results[i] = &ua.AddNodesResult{StatusCode: ua.StatusBadNodeIDInvalid}
			continue
		}
		item, st := s.resolveItem(item)
		if st != ua.StatusOK {
			results[i] = &ua.AddNodesResult{StatusCode: st}
			continue
		}
		st = s.checkNodeManagement(ctx, sess, nodeManagementOp{
			node:    expandedLocal(item.ParentNodeID),
			created: expandedLocal(item.RequestedNewNodeID),
			controller: func(c NodeManagementAccessController, h *Session) ua.StatusCode {
				return c.CheckAddNodes(ctx, h, item)
			},
		})
		if st != ua.StatusOK {
			results[i] = &ua.AddNodesResult{StatusCode: st}
			continue
		}
		results[i] = s.addNode(item, mc)
	}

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
	}, nil
}

// checkNode checks what an AddNodesItem says of the Node to add, and returns its
// parent and its TypeDefinitionNode, nil for none, and its Attributes (Part 4
// §5.8.2.4).
func (s *NodeManagementService) checkNode(item *ua.AddNodesItem) (parent, typ *Node, attributes []nodeAttribute, st ua.StatusCode) {
	if _, ok := classNodeAttributes[item.NodeClass]; !ok {
		return nil, nil, nil, ua.StatusBadNodeClassInvalid
	}
	if item.BrowseName == nil || item.BrowseName.Name == "" {
		return nil, nil, nil, ua.StatusBadBrowseNameInvalid
	}
	attributes, ok := nodeAttributes(item)
	if !ok {
		return nil, nil, nil, ua.StatusBadNodeAttributesInvalid
	}
	// "All Nodes are added as a Reference to an existing Node using a
	// hierarchical ReferenceType" (Part 4 §5.8.2.2).
	if parent = s.srv.Node(expandedLocal(item.ParentNodeID)); parent == nil {
		return nil, nil, nil, ua.StatusBadParentNodeIDInvalid
	}
	if !s.srv.isReferenceType(item.ReferenceTypeID) {
		return nil, nil, nil, ua.StatusBadReferenceTypeIDInvalid
	}
	if !s.srv.isSubtypeOf(item.ReferenceTypeID, ua.NewNumericNodeID(0, id.HierarchicalReferences)) || s.srv.isAbstract(item.ReferenceTypeID) {
		return nil, nil, nil, ua.StatusBadReferenceNotAllowed
	}
	if s.hasChild(parent, item.ReferenceTypeID, item.BrowseName) {
		return nil, nil, nil, ua.StatusBadBrowseNameDuplicated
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
			return nil, nil, nil, ua.StatusBadTypeDefinitionInvalid
		}
	}
	return parent, typ, attributes, ua.StatusOK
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

func (s *NodeManagementService) addNode(item *ua.AddNodesItem, mc *modelChanges) *ua.AddNodesResult {
	refused := func(st ua.StatusCode) *ua.AddNodesResult { return &ua.AddNodesResult{StatusCode: st} }
	nid := item.RequestedNewNodeID.NodeID
	ns, err := s.srv.Namespace(int(nid.Namespace()))
	if err != nil {
		// "The requested node id was rejected [...] because it was invalid"
		// (Part 4 §5.8.2.4).
		return refused(ua.StatusBadNodeIDRejected)
	}

	// Check if node already exists.
	if ns.Node(nid) != nil {
		return refused(ua.StatusBadNodeIDExists)
	}
	parent, typ, attributes, st := s.checkNode(item)
	if st != ua.StatusOK {
		return refused(st)
	}
	nns, isNodeNS := ns.(*NodeNameSpace)
	var children []*instance
	if typ != nil {
		var ok bool
		if children, ok = s.srv.planInstance(typ); !ok {
			return refused(ua.StatusBadResourceUnavailable)
		}
		// The server assigns the NodeIds of the children in the namespace of
		// the Node, where it can.
		if len(children) > 0 && (!isNodeNS || nid.Namespace() == 0) {
			return refused(ua.StatusBadNodeIDRejected)
		}
	}

	n := newNode(nid, item, typ, attributes)
	if isNodeNS {
		// The NodeVersion "does not apply to Properties" (Part 3 §5.6.2),
		// which "are not allowed to have Properties" (§4.5.2).
		if s.srv.cfg.addrSpace.nodeVersionOnAdd && mc != nil && !s.srv.isProperty(item, typ) {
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
		s.srv.addInstances(n, nns, children, mc)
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
	sess := s.srv.sb.Session(req.RequestHeader.AuthenticationToken)

	mc := s.srv.modelChanges()
	defer mc.flush()
	results := make([]ua.StatusCode, len(req.ReferencesToAdd))
	for i, item := range req.ReferencesToAdd {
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
		if st := s.checkNodeManagement(ctx, sess, nodeManagementOp{
			node: item.SourceNodeID,
			controller: func(c NodeManagementAccessController, h *Session) ua.StatusCode {
				return c.CheckAddReferences(ctx, h, item)
			},
		}); st != ua.StatusOK {
			results[i] = st
			continue
		}
		results[i] = s.addReference(item, mc)
	}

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
	}, nil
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

// addReference adds the Reference of an AddReferencesItem with a resolved
// target (Part 4 §5.8.3).
func (s *NodeManagementService) addReference(item *ua.AddReferencesItem, mc *modelChanges) ua.StatusCode {
	if item.ReferenceTypeID == nil {
		return ua.StatusBadReferenceTypeIDInvalid
	}
	if item.TargetNodeID == nil || item.TargetNodeID.NodeID == nil {
		return ua.StatusBadTargetNodeIDInvalid
	}
	sourceNode := s.srv.Node(item.SourceNodeID)
	if sourceNode == nil {
		return ua.StatusBadSourceNodeIDInvalid
	}
	// TargetServerUri "overrides the serverIndex" (Part 4 §5.8.3.2).
	uri := item.TargetServerURI
	remote := uri != "" && uri != s.srv.cfg.applicationURI || item.TargetNodeID.ServerIndex != 0
	var targetNode *Node
	if !remote {
		if targetNode = s.srv.Node(item.TargetNodeID.NodeID); targetNode == nil {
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
		return s.addRemoteReference(sourceNode, item, uri, mc)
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
func (s *NodeManagementService) addRemoteReference(n *Node, item *ua.AddReferencesItem, uri string, mc *modelChanges) ua.StatusCode {
	target := item.TargetNodeID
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
	sess := s.srv.sb.Session(req.RequestHeader.AuthenticationToken)

	mc := s.srv.modelChanges()
	defer mc.flush()
	results := make([]ua.StatusCode, len(req.NodesToDelete))
	for i, item := range req.NodesToDelete {
		if item == nil || item.NodeID == nil {
			results[i] = ua.StatusBadNodeIDInvalid
			continue
		}
		if st := s.checkDeleteNodes(ctx, sess, item); st != ua.StatusOK {
			results[i] = st
			continue
		}
		results[i] = s.deleteItem(ctx, sess, item, mc)
	}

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
	}, nil
}

// deleteItem deletes the node of a DeleteNodesItem.
func (s *NodeManagementService) deleteItem(ctx context.Context, sess *session, item *ua.DeleteNodesItem, mc *modelChanges) ua.StatusCode {
	ns, err := s.srv.Namespace(int(item.NodeID.Namespace()))
	if err != nil {
		return ua.StatusBadNodeIDUnknown
	}
	// deleteTargetReferences: the references of which the node is the
	// target go from their source nodes too (Part 4 §5.8.4). Those of
	// which it is the source always go, with DeleteNode.
	n := s.srv.Node(item.NodeID)
	var sources []*ua.ReferenceDescription
	if n != nil && item.DeleteTargetReferences {
		sources = n.allRefs()
	}
	st := s.deleteNode(ns, n, item.NodeID, mc)
	if st != ua.StatusGood {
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
		if src := s.srv.Node(r.NodeID.NodeID); src != nil && src.removeRefEnd(self, r.ReferenceTypeID, true) {
			mc.note(src, ua.ModelChangeStructureVerbMaskReferenceDeleted)
		}
	}
	if n != nil {
		s.deleteInstances(ctx, sess, n, item.DeleteTargetReferences, mc)
	}
	return st
}

// deleteInstances deletes the Nodes that AddNodes added beneath the deleted node
// n from its TypeDefinition: "Servers may delete additional Nodes [...] like
// child Nodes that exist based on a TypeDefinition" (Part 4 §5.8.4.1). One that
// another Node has too, or that the user may not delete, stays.
func (s *NodeManagementService) deleteInstances(ctx context.Context, sess *session, n *Node, targetReferences bool, mc *modelChanges) {
	for _, child := range n.takeInstances() {
		if s.srv.Node(child.ID()) != child || s.srv.hasParent(child) {
			continue
		}
		item := &ua.DeleteNodesItem{NodeID: child.ID(), DeleteTargetReferences: targetReferences}
		if s.checkDeleteNodes(ctx, sess, item) == ua.StatusOK {
			_ = s.deleteItem(ctx, sess, item, mc)
		}
	}
}

// checkDeleteNodes authorizes an item of DeleteNodes.
func (s *NodeManagementService) checkDeleteNodes(ctx context.Context, sess *session, item *ua.DeleteNodesItem) ua.StatusCode {
	return s.checkNodeManagement(ctx, sess, nodeManagementOp{
		node:    item.NodeID,
		created: item.NodeID,
		controller: func(c NodeManagementAccessController, h *Session) ua.StatusCode {
			return c.CheckDeleteNodes(ctx, h, item)
		},
	})
}

// deleteNode deletes the node nid, n (nil if unknown), of the namespace ns
// and notes the change in mc. A NodeVersion Property that n has, which
// WithNodeVersionOnAddNodes may have given it, is deleted with it.
func (s *NodeManagementService) deleteNode(ns NameSpace, n *Node, nid *ua.NodeID, mc *modelChanges) ua.StatusCode {
	nns, ok := ns.(*NodeNameSpace)
	if !ok {
		return ns.DeleteNode(nid)
	}
	st := nns.deleteNode(nid, mc)
	if st != ua.StatusGood || n == nil {
		return st
	}
	if vid := n.nodeVersionID(); vid != nil {
		if vns, ok := s.srv.Node(vid).nodeNamespace(); ok {
			_ = vns.deleteNode(vid, nil)
		}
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
	sess := s.srv.sb.Session(req.RequestHeader.AuthenticationToken)

	mc := s.srv.modelChanges()
	defer mc.flush()
	results := make([]ua.StatusCode, len(req.ReferencesToDelete))
	for i, item := range req.ReferencesToDelete {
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
		if st := s.checkNodeManagement(ctx, sess, nodeManagementOp{
			node: item.SourceNodeID,
			controller: func(c NodeManagementAccessController, h *Session) ua.StatusCode {
				return c.CheckDeleteReferences(ctx, h, item)
			},
		}); st != ua.StatusOK {
			results[i] = st
			continue
		}
		if item.ReferenceTypeID == nil {
			results[i] = ua.StatusBadReferenceTypeIDInvalid
			continue
		}
		if item.TargetNodeID == nil || item.TargetNodeID.NodeID == nil {
			results[i] = ua.StatusBadTargetNodeIDInvalid
			continue
		}

		sourceNode := s.srv.Node(item.SourceNodeID)
		if sourceNode == nil {
			results[i] = ua.StatusBadSourceNodeIDInvalid
			continue
		}

		// The source end only, unless deleteBidirectional (Part 4 §5.8.5).
		removed := sourceNode.removeRefEnd(item.TargetNodeID, item.ReferenceTypeID, item.IsForward)
		remote := item.TargetNodeID.ServerIndex != 0
		if !removed {
			results[i] = ua.StatusBadNotFound
			if remote && !s.srv.knowsServer(item.TargetNodeID.ServerIndex) {
				results[i] = ua.StatusBadServerIndexInvalid
			}
			continue
		}
		mc.note(sourceNode, ua.ModelChangeStructureVerbMaskReferenceDeleted)
		// The other end of a Reference to another server is on that server.
		if item.DeleteBidirectional && !remote {
			if targetNode := s.srv.Node(item.TargetNodeID.NodeID); targetNode != nil {
				inverseTarget := ua.NewExpandedNodeID(item.SourceNodeID, "", 0)
				if targetNode.removeRefEnd(inverseTarget, item.ReferenceTypeID, !item.IsForward) {
					mc.note(targetNode, ua.ModelChangeStructureVerbMaskReferenceDeleted)
				}
			}
		}

		results[i] = ua.StatusOK
	}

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
	}, nil
}
