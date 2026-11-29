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
	return &it, ua.StatusOK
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
	if p := expandedLocal(item.ParentNodeID); !isNullNodeID(p) {
		if parent = s.srv.Node(p); parent == nil {
			return nil, nil, nil, ua.StatusBadParentNodeIDInvalid
		}
		if !s.srv.isReferenceType(item.ReferenceTypeID) {
			return nil, nil, nil, ua.StatusBadReferenceTypeIDInvalid
		}
		// "All Nodes are added as a Reference to an existing Node using a
		// hierarchical ReferenceType" (Part 4 §5.8.2.2).
		if !s.srv.isSubtypeOf(item.ReferenceTypeID, ua.NewNumericNodeID(0, id.HierarchicalReferences)) || s.srv.isAbstract(item.ReferenceTypeID) {
			return nil, nil, nil, ua.StatusBadReferenceNotAllowed
		}
	}
	if t := expandedLocal(item.TypeDefinition); !isNullNodeID(t) {
		// "This parameter shall be null for all NodeClasses other than Object
		// and Variable" (Part 4 §5.8.2.2).
		class := map[ua.NodeClass]ua.NodeClass{
			ua.NodeClassObject: ua.NodeClassObjectType, ua.NodeClassVariable: ua.NodeClassVariableType,
		}[item.NodeClass]
		if typ = s.srv.Node(t); typ == nil || typ.NodeClass() != class {
			return nil, nil, nil, ua.StatusBadTypeDefinitionInvalid
		}
	}
	return parent, typ, attributes, ua.StatusOK
}

func (s *NodeManagementService) addNode(item *ua.AddNodesItem, mc *modelChanges) *ua.AddNodesResult {
	if item.RequestedNewNodeID == nil || item.RequestedNewNodeID.NodeID == nil {
		return &ua.AddNodesResult{StatusCode: ua.StatusBadNodeIDInvalid}
	}
	nid := item.RequestedNewNodeID.NodeID
	ns, err := s.srv.Namespace(int(nid.Namespace()))
	if err != nil {
		return &ua.AddNodesResult{StatusCode: ua.StatusBadNodeIDUnknown}
	}

	// Check if node already exists.
	if ns.Node(nid) != nil {
		return &ua.AddNodesResult{StatusCode: ua.StatusBadNodeIDExists}
	}
	parent, typ, attributes, st := s.checkNode(item)
	if st != ua.StatusOK {
		return &ua.AddNodesResult{StatusCode: st}
	}

	n := newNode(nid, item, attributes)
	nns, isNodeNS := ns.(*NodeNameSpace)
	if isNodeNS {
		if s.srv.cfg.addrSpace.nodeVersionOnAdd && mc != nil {
			nns.AddNodeVersion(n)
		}
		nns.addNode(n)
	} else {
		ns.AddNode(n)
	}
	mc.noteAdded(n)

	if typ != nil && n.addRef(typ, ua.NewNumericNodeID(0, id.HasTypeDefinition), true) {
		mc.note(n, ua.ModelChangeStructureVerbMaskReferenceAdded)
		mc.note(typ, ua.ModelChangeStructureVerbMaskReferenceAdded)
	}
	// Add reference from parent if specified.
	if parent != nil && parent.addRef(n, item.ReferenceTypeID, true) {
		mc.note(parent, ua.ModelChangeStructureVerbMaskReferenceAdded)
		mc.note(n, ua.ModelChangeStructureVerbMaskReferenceAdded)
	}

	return &ua.AddNodesResult{
		StatusCode:  ua.StatusGood,
		AddedNodeID: nid,
	}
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
		if st := s.checkNodeManagement(ctx, sess, nodeManagementOp{
			node:    item.NodeID,
			created: item.NodeID,
			controller: func(c NodeManagementAccessController, h *Session) ua.StatusCode {
				return c.CheckDeleteNodes(ctx, h, item)
			},
		}); st != ua.StatusOK {
			results[i] = st
			continue
		}
		ns, err := s.srv.Namespace(int(item.NodeID.Namespace()))
		if err != nil {
			results[i] = ua.StatusBadNodeIDUnknown
			continue
		}
		// deleteTargetReferences: the references of which the node is the
		// target go from their source nodes too (Part 4 §5.8.4). Those of
		// which it is the source always go, with DeleteNode.
		n := s.srv.Node(item.NodeID)
		var sources []*ua.ReferenceDescription
		if n != nil && item.DeleteTargetReferences {
			sources = n.allRefs()
		}
		results[i] = s.deleteNode(ns, n, item.NodeID, mc)
		if results[i] == ua.StatusGood {
			self := ua.NewExpandedNodeID(item.NodeID, "", 0)
			for _, r := range sources {
				if r == nil || r.IsForward || r.NodeID == nil || r.NodeID.NodeID == nil {
					continue
				}
				if r.NodeID.ServerIndex != 0 {
					// The source node is on another server.
					results[i] = ua.StatusUncertainReferenceNotDeleted
					continue
				}
				if src := s.srv.Node(r.NodeID.NodeID); src != nil && src.removeRefEnd(self, r.ReferenceTypeID, true) {
					mc.note(src, ua.ModelChangeStructureVerbMaskReferenceDeleted)
				}
			}
		}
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
