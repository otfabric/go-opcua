// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

var (
	hasSubtype = ua.NewNumericNodeID(0, id.HasSubtype)
)

// ViewService implements the View Service Set.
//
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.8
type ViewService struct {
	srv *Server
	// cps holds the Browse continuation points: the references of a node
	// that did not fit RequestedMaxReferencesPerNode.
	cps *cpStore[[]*ua.ReferenceDescription]
}

// Browse implements the OPC UA Browse service.
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.8.2
func (s *ViewService) Browse(ctx context.Context, sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {

	req, err := safeReq[*ua.BrowseRequest](r)
	if err != nil {
		return nil, err
	}
	s.srv.cfg.logger.Debug("browse incoming")

	resp := &ua.BrowseResponse{
		ResponseHeader: &ua.ResponseHeader{
			Timestamp:          time.Now(),
			RequestHandle:      req.RequestHeader.RequestHandle,
			ServiceResult:      ua.StatusOK,
			ServiceDiagnostics: &ua.DiagnosticInfo{},
			StringTable:        []string{},
			AdditionalHeader:   ua.NewExtensionObject(nil),
		},
		Results: make([]*ua.BrowseResult, len(req.NodesToBrowse)),

		DiagnosticInfos: []*ua.DiagnosticInfo{},
	}

	maxRefs := req.RequestedMaxReferencesPerNode

	sess := s.srv.sb.Session(req.RequestHeader.AuthenticationToken)
	for i := range req.NodesToBrowse {
		br := req.NodesToBrowse[i]
		s.srv.cfg.logger.Debug("browse", "node_id", br.NodeID)

		if sc := s.srv.checkBrowse(context.Background(), sess, br.NodeID); sc != ua.StatusOK {
			resp.Results[i] = &ua.BrowseResult{StatusCode: sc}
			continue
		}

		ns, err := s.srv.Namespace(int(br.NodeID.Namespace()))
		if err != nil {
			// A node of a namespace the server does not have is unknown
			// (Part 4 §5.8.2.2: Bad_NodeIdUnknown).
			resp.Results[i] = &ua.BrowseResult{StatusCode: ua.StatusBadNodeIDUnknown}
			continue
		}

		if node := ns.Node(br.NodeID); node != nil {
			if st := checkAccessRestrictionsForBrowse(sc, node); st != ua.StatusOK {
				resp.Results[i] = &ua.BrowseResult{StatusCode: st}
				continue
			}
		}

		result := ns.Browse(br)
		s.srv.diag.filterBrowse(sess, br.NodeID, result)

		// Apply continuation point logic when maxRefs > 0 and there are more refs.
		if maxRefs > 0 && uint32(len(result.References)) > maxRefs {
			cp, ok := s.storeContinuation(sess, result.References[maxRefs:])
			if !ok {
				// Part 4 §5.8.2: all continuation points of the session
				// are in use.
				resp.Results[i] = &ua.BrowseResult{StatusCode: ua.StatusBadNoContinuationPoints}
				continue
			}
			result.ContinuationPoint = cp
			result.References = result.References[:maxRefs]
		}
		resp.Results[i] = result
	}

	return resp, nil
}

// storeContinuation saves remaining references for sess and returns a
// continuation point token, or false when sess holds all the continuation
// points it may (Part 4 §7.9).
func (s *ViewService) storeContinuation(sess *session, refs []*ua.ReferenceDescription) ([]byte, bool) {
	stored := make([]*ua.ReferenceDescription, len(refs))
	copy(stored, refs)
	return s.store().store(sessionKey(sess), s.srv.cfg.browseContinuationPointLimit(), stored)
}

// store returns the continuation point store, creating it for a ViewService
// that was built without one.
func (s *ViewService) store() *cpStore[[]*ua.ReferenceDescription] {
	if s.cps == nil {
		s.cps = newCPStore[[]*ua.ReferenceDescription]()
	}
	return s.cps
}

// BrowseNext implements the OPC UA BrowseNext service.
// https://reference.opcfoundation.org/specs/OPC-10000-4/5.9.3
func (s *ViewService) BrowseNext(ctx context.Context, sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
	s.srv.cfg.logger.Debug("handling request", "type", fmt.Sprintf("%T", r))

	req, err := safeReq[*ua.BrowseNextRequest](r)
	if err != nil {
		return nil, err
	}

	// One result per point, or none when the points are released: "the
	// results and diagnosticInfos arrays are empty" (Part 4 §5.9.3.2).
	results := []*ua.BrowseResult{}

	// A continuation point belongs to the session that created it (Part 4
	// §7.9): for any other session it is Bad_ContinuationPointInvalid.
	owner := sessionKey(s.srv.sb.Session(req.RequestHeader.AuthenticationToken))
	cps := s.store()
	for _, cpBytes := range req.ContinuationPoints {
		refs, ok := cps.take(owner, cpBytes)
		switch {
		case req.ReleaseContinuationPoints:
		case !ok:
			results = append(results, &ua.BrowseResult{StatusCode: ua.StatusBadContinuationPointInvalid})
		default:
			// Return all remaining references (no further pagination for simplicity).
			results = append(results, &ua.BrowseResult{StatusCode: ua.StatusGood, References: refs})
		}
	}

	return &ua.BrowseNextResponse{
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

func suitableRef(srv *Server, desc *ua.BrowseDescription, ref *ua.ReferenceDescription) bool {
	if !suitableDirection(desc.BrowseDirection, ref.IsForward) {
		srv.cfg.logger.Debug("not suitable because of direction", "ref", ref)
		return false
	}
	if !suitableRefType(srv, desc.ReferenceTypeID, ref.ReferenceTypeID, desc.IncludeSubtypes) {
		srv.cfg.logger.Debug("not suitable because of ref type", "ref", ref)
		return false
	}
	if desc.NodeClassMask > 0 && desc.NodeClassMask&uint32(ref.NodeClass) == 0 {
		srv.cfg.logger.Debug("not suitable because of node class", "ref", ref)
		return false
	}
	return true
}

// applyBrowseResultMask clears ReferenceDescription fields that are not
// requested by ResultMask (IEC 62541-4 Browse Service). NodeID is always kept.
// Omitted BrowseName/DisplayName use empty structs so the binary encoder does
// not panic on nil pointer receivers; clients observe empty/null-equivalent values.
func applyBrowseResultMask(rf *ua.ReferenceDescription, mask uint32) *ua.ReferenceDescription {
	if rf == nil {
		return nil
	}
	if mask == uint32(ua.BrowseResultMaskAll) {
		return rf
	}
	out := &ua.ReferenceDescription{NodeID: rf.NodeID}
	if mask&uint32(ua.BrowseResultMaskReferenceTypeID) != 0 {
		out.ReferenceTypeID = rf.ReferenceTypeID
	} else {
		out.ReferenceTypeID = ua.NewTwoByteNodeID(0)
	}
	if mask&uint32(ua.BrowseResultMaskIsForward) != 0 {
		out.IsForward = rf.IsForward
	}
	if mask&uint32(ua.BrowseResultMaskBrowseName) != 0 {
		out.BrowseName = rf.BrowseName
	} else {
		out.BrowseName = &ua.QualifiedName{}
	}
	if mask&uint32(ua.BrowseResultMaskDisplayName) != 0 {
		out.DisplayName = rf.DisplayName
	} else {
		out.DisplayName = &ua.LocalizedText{}
	}
	if mask&uint32(ua.BrowseResultMaskNodeClass) != 0 {
		out.NodeClass = rf.NodeClass
	}
	if mask&uint32(ua.BrowseResultMaskTypeDefinition) != 0 {
		out.TypeDefinition = rf.TypeDefinition
	} else {
		out.TypeDefinition = ua.NewTwoByteExpandedNodeID(0)
	}
	return out
}

func suitableDirection(bd ua.BrowseDirection, isForward bool) bool {
	switch {
	case bd == ua.BrowseDirectionBoth:
		return true
	case bd == ua.BrowseDirectionForward && isForward:
		return true
	case bd == ua.BrowseDirectionInverse && !isForward:
		return true
	default:
		return false
	}
}

func suitableRefType(srv *Server, ref1, ref2 *ua.NodeID, subtypes bool) bool {
	if ref1.Equal(ua.NewNumericNodeID(0, 0)) {
		// refType is not specified in browse description. Return all types
		return true
	}
	if ref1.Equal(ref2) {
		return true
	}
	// Part 4: when IncludeSubtypes is false, only the exact ReferenceType matches.
	if !subtypes {
		return false
	}
	oktypes := getSubRefs(srv, ref1)
	return slices.ContainsFunc(oktypes, func(nid *ua.NodeID) bool { return nid.Equal(ref2) })
}

func getSubRefs(srv *Server, nid *ua.NodeID) []*ua.NodeID {
	return getSubRefsVisited(srv, nid, make(map[string]bool))
}

func getSubRefsVisited(srv *Server, nid *ua.NodeID, visited map[string]bool) []*ua.NodeID {
	key := nid.String()
	if visited[key] {
		return nil
	}
	visited[key] = true

	ns, err := srv.Namespace(int(nid.Namespace()))
	if err != nil {
		// Namespace lookup failure is non-fatal here; the caller already filtered
		// to known reference type IDs, so an empty result is acceptable.
		return nil
	}
	node := ns.Node(nid)
	if node == nil {
		return nil
	}
	var refs []*ua.NodeID
	for _, ref := range node.refsSnapshot() {
		if ref.ReferenceTypeID.Equal(hasSubtype) && ref.IsForward && ref.NodeID != nil {
			refs = append(refs, ref.NodeID.NodeID)
			refs = append(refs, getSubRefsVisited(srv, ref.NodeID.NodeID, visited)...)
		}
	}
	return refs
}

// TranslateBrowsePathsToNodeIDs implements the OPC UA TranslateBrowsePathsToNodeIDs service.
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.8.4
func (s *ViewService) TranslateBrowsePathsToNodeIDs(ctx context.Context, sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
	s.srv.cfg.logger.Debug("handling request", "type", fmt.Sprintf("%T", r))

	req, err := safeReq[*ua.TranslateBrowsePathsToNodeIDsRequest](r)
	if err != nil {
		return nil, err
	}

	results := make([]*ua.BrowsePathResult, len(req.BrowsePaths))
	for i, bp := range req.BrowsePaths {
		results[i] = s.translatePath(bp)
	}

	return &ua.TranslateBrowsePathsToNodeIDsResponse{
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

func (s *ViewService) translatePath(bp *ua.BrowsePath) *ua.BrowsePathResult {
	if bp == nil {
		return &ua.BrowsePathResult{StatusCode: ua.StatusBadBrowseNameInvalid}
	}

	target, st := s.srv.resolveRelativePath(bp.StartingNode, bp.RelativePath)
	if st != ua.StatusGood {
		return &ua.BrowsePathResult{StatusCode: st}
	}

	return &ua.BrowsePathResult{
		StatusCode: ua.StatusGood,
		Targets: []*ua.BrowsePathTarget{
			{
				TargetID:           ua.NewExpandedNodeID(target, "", 0),
				RemainingPathIndex: 0xFFFFFFFF, // indicates complete resolution
			},
		},
	}
}

// RegisterNodes implements the OPC UA RegisterNodes service.
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.8.5
func (s *ViewService) RegisterNodes(ctx context.Context, sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
	s.srv.cfg.logger.Debug("handling request", "type", fmt.Sprintf("%T", r))

	req, err := safeReq[*ua.RegisterNodesRequest](r)
	if err != nil {
		return nil, err
	}

	// Per OPC-UA spec, RegisterNodes is a performance hint. The server may
	// create optimised handles but is not required to. Our implementation
	// validates that the requested nodes exist and returns the same NodeIDs.
	registered := make([]*ua.NodeID, len(req.NodesToRegister))
	for i, nid := range req.NodesToRegister {
		if nid == nil {
			continue
		}
		ns, nsErr := s.srv.Namespace(int(nid.Namespace()))
		if nsErr != nil {
			continue
		}
		n := ns.Node(nid)
		if n == nil {
			continue
		}
		registered[i] = nid
	}

	return &ua.RegisterNodesResponse{
		ResponseHeader:    responseHeader(req.RequestHeader.RequestHandle, ua.StatusOK),
		RegisteredNodeIDs: registered,
	}, nil
}

// UnregisterNodes implements the OPC UA UnregisterNodes service.
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.8.6
func (s *ViewService) UnregisterNodes(ctx context.Context, sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
	s.srv.cfg.logger.Debug("handling request", "type", fmt.Sprintf("%T", r))

	req, err := safeReq[*ua.UnregisterNodesRequest](r)
	if err != nil {
		return nil, err
	}

	// Per OPC-UA spec, UnregisterNodes releases any optimised handles
	// created by RegisterNodes. Since our RegisterNodes does not create
	// special handles, this is a no-op that always succeeds.
	_ = req.NodesToUnregister

	return &ua.UnregisterNodesResponse{
		ResponseHeader: responseHeader(req.RequestHeader.RequestHandle, ua.StatusOK),
	}, nil
}
