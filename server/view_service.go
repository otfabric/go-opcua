// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"encoding/base64"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

var (
	hasSubtype = ua.NewNumericNodeID(0, id.HasSubtype)
)

// ViewService implements the View Service Set.
//
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.9
type ViewService struct {
	srv *Server
	// cps holds the Browse continuation points: the references of a node
	// that did not fit RequestedMaxReferencesPerNode.
	cps *cpStore[browseContinuation]
}

// browseContinuation is a Browse operation that goes on: the node and its
// references left, and the RequestedMaxReferencesPerNode of the Browse, which
// holds for every BrowseNext too (Part 4 §5.9.3.1).
type browseContinuation struct {
	node *ua.NodeID
	// of is the Node that was browsed: refs are its References.
	of nodeRef
	// view is the View of the Browse, nil for the entire AddressSpace.
	view *ua.NodeID
	refs []*ua.ReferenceDescription
	max  uint32
	// mask is the ResultMask of the Browse: what refs say of their targets.
	mask uint32
}

// Browse implements the OPC UA Browse service.
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.9.2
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

	sess := s.srv.sb.lookup(req.RequestHeader.AuthenticationToken, sc, reqID)
	defer s.srv.releaseOfEnded(sess)
	view, st := s.srv.viewOf(ctx, sc, sess, req.View)
	if st != ua.StatusOK {
		return nil, st
	}
	in := s.srv.viewsOf(ctx, sc, sess)
	cps := s.begin(sess)
	for i := range req.NodesToBrowse {
		if cps.full() {
			resp.Results[i] = &ua.BrowseResult{StatusCode: ua.StatusBadNoContinuationPoints}
			s.srv.limitHit(limContinuationPointRejected, "", 1)
			continue
		}
		br := req.NodesToBrowse[i]
		s.srv.cfg.logger.Debug("browse", "node_id", br.NodeID)

		result, of, st := s.browseBound(ctx, sc, sess, br)
		if st != ua.StatusOK {
			resp.Results[i] = &ua.BrowseResult{StatusCode: st}
			continue
		}
		if result.StatusCode == ua.StatusGood && !in.of(view).hasNode(br.NodeID) {
			// "If a view is provided, it shall include this Node" (Part 4
			// §5.9.2.2).
			result = &ua.BrowseResult{StatusCode: ua.StatusBadNodeNotInView}
		}
		var cp []byte
		var refs []*ua.ReferenceDescription
		var ok bool
		s.srv.outsideSpaces(ctx, func(context.Context) {
			cp, refs, ok = s.page(ctx, cps, sc, sess, in.of(view), browseContinuation{node: br.NodeID, of: of, view: view, refs: result.References, max: maxRefs, mask: br.ResultMask}, false)
		})
		if !ok {
			// No room for the References left: "The operation could not
			// be processed because all continuation points have been
			// allocated" (Part 4 Table 179).
			result = &ua.BrowseResult{StatusCode: ua.StatusBadNoContinuationPoints}
			s.srv.limitHit(cps.refusal(), "", 1)
		}
		result.ContinuationPoint, result.References = cp, refs
		resp.Results[i] = result
	}

	return resp, nil
}

// browseBound reads the References of br while the decision to browse its
// Node holds, of the Node it was made for. A decision that a change overtook
// is refused, not made again. of is the Node the References are of.
func (s *ViewService) browseBound(ctx context.Context, sc *uasc.SecureChannel, sess *session, br *ua.BrowseDescription) (*ua.BrowseResult, nodeRef, ua.StatusCode) {
	st, bound := s.boundBrowseNodeAccess(ctx, sc, sess, br.NodeID)
	if st != ua.StatusOK {
		return nil, nodeRef{}, st
	}
	ns, err := s.srv.space(int(br.NodeID.Namespace()))
	if err != nil {
		// A node of a namespace the server does not have is unknown
		// (Part 4 §5.9.2.4: Bad_NodeIdUnknown).
		return nil, nodeRef{}, ua.StatusBadNodeIDUnknown
	}
	// The References are those of the Node the decision was about, read
	// while the decision was to hold. A NameSpace of the application, of the
	// Node, its ReferenceType or the targets, is asked without the lock of
	// the request.
	var result *ua.BrowseResult
	s.srv.outsideSpaces(ctx, func(context.Context) {
		if st = s.checkBrowseDescription(br); st == ua.StatusOK {
			result = inRequest(ctx, bound.boundTo(ns, 0)).Browse(br)
		}
	})
	if st != ua.StatusOK {
		return nil, nodeRef{}, st
	}
	if st := s.srv.holds(&bound, ua.PermissionTypeBrowse); st != ua.StatusOK {
		return nil, nodeRef{}, st
	}
	return result, bound.nodes[0], ua.StatusOK
}

// checkBrowseDescription checks the browseDirection and the referenceTypeId of
// a Browse operation: "the direction is not valid" is
// Bad_BrowseDirectionInvalid and a NodeId that "does not refer to a valid
// reference type node" Bad_ReferenceTypeIdInvalid (Part 4 §5.9.2.4, Table 179).
func (s *ViewService) checkBrowseDescription(d *ua.BrowseDescription) ua.StatusCode {
	switch d.BrowseDirection {
	case ua.BrowseDirectionForward, ua.BrowseDirectionInverse, ua.BrowseDirectionBoth:
	default:
		return ua.StatusBadBrowseDirectionInvalid
	}
	// A server may leave the ReferenceTypes of namespace 0 out of its
	// AddressSpace.
	t := d.ReferenceTypeID
	if t == nil || t.Equal(ua.NewTwoByteNodeID(0)) || s.srv.isReferenceType(t) || s.srv.Node(t) == nil && id.ReferenceTypeName(standardID(t)) != "" {
		return ua.StatusOK
	}
	return ua.StatusBadReferenceTypeIDInvalid
}

// isReferenceType reports whether n is a ReferenceType of the AddressSpace.
func (s *Server) isReferenceType(n *ua.NodeID) bool {
	if n == nil {
		return false
	}
	node := s.Node(n)
	return node != nil && node.NodeClass() == ua.NodeClassReferenceType
}

// browseNodeAccess returns the status of browsing the node of an operation of
// a request (Browse, the starting Node of TranslateBrowsePathsToNodeIds): that
// of browseAccess, with a node that does not exist Bad_NodeIdUnknown before
// the AccessController is asked, and Bad_SessionClosed or Bad_Shutdown when
// the session was closed or the server is closing once it answered.
func (s *ViewService) browseNodeAccess(ctx context.Context, sc *uasc.SecureChannel, sess *session, node *ua.NodeID) ua.StatusCode {
	st, _ := s.boundBrowseNodeAccess(ctx, sc, sess, node)
	return st
}

// boundBrowseNodeAccess is browseNodeAccess and what the decision of the
// application is bound to (decision_binding.go): one that was made for
// another Node, user, Roles or permissions than those of now refuses the
// operation with Bad_UserAccessDenied.
//
// The decision is bound also without application code in it: the application
// changes the AddressSpace and the Roles without the lock of the requests.
func (s *ViewService) boundBrowseNodeAccess(ctx context.Context, sc *uasc.SecureChannel, sess *session, node *ua.NodeID) (ua.StatusCode, decisionBinding) {
	bound := s.srv.bindDecision(sess, ua.PermissionTypeBrowse, node)
	if !s.srv.asksApplication() {
		st := s.srv.browseAccess(ctx, sc, sess, node)
		if st == ua.StatusOK {
			st = s.srv.holds(&bound, ua.PermissionTypeBrowse)
		}
		return st, bound
	}
	var st ua.StatusCode
	s.srv.outsideAccess(ctx, func(ctx context.Context) {
		st = s.srv.checkBrowse(ctx, sess, node, func() ua.StatusCode {
			n, st := s.srv.mandatedNode(node)
			if n == nil {
				return st
			}
			return s.srv.checkAccessRestrictionsForBrowse(sc, n)
		})
	})
	if st == ua.StatusOK {
		st = s.srv.stillAsked(ctx, sess)
	}
	if st != ua.StatusOK {
		return st, bound
	}
	return s.srv.holds(&bound, ua.PermissionTypeBrowse), bound
}

// browseAccess returns the status of browsing the node of a request of the
// session: what the server itself says, the AccessRestrictions of the node
// and what the AccessController says, in that order. A refusal of the
// AccessController does not replace Bad_SecurityModeInsufficient.
func (s *ViewService) browseAccess(ctx context.Context, sc *uasc.SecureChannel, sess *session, node *ua.NodeID) ua.StatusCode {
	return s.srv.browseAccess(ctx, sc, sess, node)
}

// boundBrowseAccess is browseAccess bound to what it decided for (the
// session, its Roles, the permissions and the Node): a decision that a change
// overtook refuses, and is not made again. A session that is not open, as of
// a Subscription, binds nothing of a session (liveSession).
func (s *Server) boundBrowseAccess(ctx context.Context, sc *uasc.SecureChannel, sess *session, node *ua.NodeID) ua.StatusCode {
	b := s.bindDecision(s.liveSession(sess), ua.PermissionTypeBrowse, node)
	if st := s.browseAccess(ctx, sc, sess, node); st != ua.StatusOK {
		return st
	}
	return s.holds(&b, ua.PermissionTypeBrowse)
}

// browseAccess returns the status of browsing a node: what the server itself
// says, the AccessRestrictions of the node, and what the AccessController
// and the Guards say, if the application has any.
//
// The AccessController and the Guards are asked without the lock of the
// request: the callers bind the decision (bindDecision) and check that it
// still holds afterwards. No caller holds another lock of the server.
func (s *Server) browseAccess(ctx context.Context, sc *uasc.SecureChannel, sess *session, node *ua.NodeID) (st ua.StatusCode) {
	ctx = s.withServiceCheck(ctx, func() ua.StatusCode { return s.browseStatus(sc, node) })
	if s.asksApplication() || s.ofApplication(node) {
		s.outsideAccess(ctx, func(ctx context.Context) {
			st = s.checkBrowse(ctx, sess, node, func() ua.StatusCode { return s.browseRestricted(sc, node) })
		})
		return st
	}
	if st := s.checkBrowse(ctx, sess, node, nil); st != ua.StatusOK {
		return st
	}
	return s.browseRestricted(sc, node)
}

// browseRestricted returns the AccessRestrictions of node for browsing over
// sc; StatusOK for a node that does not exist, which the service reports.
func (s *Server) browseRestricted(sc *uasc.SecureChannel, node *ua.NodeID) ua.StatusCode {
	if n := s.Node(node); n != nil {
		return s.checkAccessRestrictionsForBrowse(sc, n)
	}
	return ua.StatusOK
}

// seesReference reports whether the session and the channel may see a
// Reference to target: the Browse permission is that "to see the references to
// and from the Node" (Part 3 §8.55). A Node of another server has none here.
func (s *Server) seesReference(ctx context.Context, sc *uasc.SecureChannel, sess *session, target *ua.ExpandedNodeID) bool {
	seen, _ := s.seesTarget(ctx, sc, sess, target)
	return seen
}

// seesTarget is seesReference and the Node of this server that the decision
// was about, nil for one of another server or a namespace without Nodes, or
// for none: the target as the session may see it now.
func (s *Server) seesTarget(ctx context.Context, sc *uasc.SecureChannel, sess *session, target *ua.ExpandedNodeID) (bool, *Node) {
	if target == nil || target.NodeID == nil || target.ServerIndex != 0 {
		return true, nil
	}
	// Not to a session that is not open, as of a Subscription (liveSession).
	// A decision that a change overtook does not show the target.
	b := s.bindDecision(s.liveSession(sess), ua.PermissionTypeBrowse, target.NodeID)
	if s.browseAccess(ctx, sc, sess, target.NodeID) != ua.StatusOK {
		return false, nil
	}
	if s.holds(&b, ua.PermissionTypeBrowse) != ua.StatusOK {
		return false, nil
	}
	n, _ := b.node(0)
	return true, n
}

// describedAs returns r with what the ResultMask mask asks of its target
// taken from n, the target that the session was found to see: a Node put in
// place of the one the Reference was made to, with its NodeId, has its own
// BrowseName, DisplayName, NodeClass and TypeDefinition. r is not changed: it
// may be in use.
func describedAs(r *ua.ReferenceDescription, n *Node, mask uint32) *ua.ReferenceDescription {
	if r == nil || n == nil {
		return r
	}
	var out *ua.ReferenceDescription
	edit := func() *ua.ReferenceDescription {
		if out == nil {
			c := *r
			out = &c
		}
		return out
	}
	if mask&uint32(ua.BrowseResultMaskBrowseName) != 0 {
		if bn := n.BrowseName(); bn != nil && bn.Name != "" && (r.BrowseName == nil || *r.BrowseName != *bn) {
			edit().BrowseName = bn
		}
	}
	if mask&uint32(ua.BrowseResultMaskDisplayName) != 0 {
		if dn := n.DisplayName(); dn != nil && (r.DisplayName == nil || r.DisplayName.Text != dn.Text || r.DisplayName.Locale != dn.Locale) {
			edit().DisplayName = dn
		}
	}
	if mask&uint32(ua.BrowseResultMaskNodeClass) != 0 && r.NodeClass != n.NodeClass() {
		edit().NodeClass = n.NodeClass()
	}
	if mask&uint32(ua.BrowseResultMaskTypeDefinition) != 0 {
		if td := browseTypeDefinition(n); r.TypeDefinition == nil || !sameNodeID(r.TypeDefinition.NodeID, td.NodeID) {
			edit().TypeDefinition = td
		}
	}
	if out == nil {
		return r
	}
	return out
}

// page returns the first references of cont that the session and the channel
// may see, "only the References of the nodesToBrowse that are defined for that
// View" (Part 4 §5.9.2.2), and the continuation point of the others, nil when
// there are none. It is false, with neither, when there is no room for the
// point of an operation that begins; that of one that goes on, next, always
// has room.
func (s *ViewService) page(ctx context.Context, cps *cpRequest[browseContinuation], sc *uasc.SecureChannel, sess *session, in *viewContent, cont browseContinuation, next bool) ([]byte, []*ua.ReferenceDescription, bool) {
	refs := make([]*ua.ReferenceDescription, 0, len(cont.refs))
	for i, r := range cont.refs {
		if r != nil {
			if !in.has(r.NodeID) {
				continue
			}
			seen, target := s.srv.seesTarget(ctx, sc, sess, r.NodeID)
			if !seen {
				continue
			}
			// What the Reference says of its target is of the target that
			// was checked.
			r = describedAs(r, target, cont.mask)
		}
		if cont.max > 0 && uint32(len(refs)) == cont.max {
			cont.refs = slices.Clone(cont.refs[i:])
			if next {
				return cps.storeNext(cont, cont.memory()), refs, true
			}
			cp, ok := cps.store(cont, cont.memory())
			if !ok {
				return nil, nil, false
			}
			return cp, refs, true
		}
		refs = append(refs, r)
	}
	return nil, refs, true
}

// The memory of a Browse continuation point: the struct with the identifiers
// of the node and the View, and for each Reference left its
// ReferenceDescription, its place in the slice and its names. The NodeIds of
// a Reference are mostly those of the AddressSpace.
var (
	browseContinuationBytes = int64(reflect.TypeFor[browseContinuation]().Size()) + 2*int64(reflect.TypeFor[ua.NodeID]().Size())
	referenceBytes          = int64(reflect.TypeFor[ua.ReferenceDescription]().Size() + reflect.TypeFor[*ua.ReferenceDescription]().Size())
)

// memory is about how many bytes c holds.
func (c browseContinuation) memory() int64 {
	n := browseContinuationBytes + int64(len(c.refs))*referenceBytes
	for _, r := range c.refs {
		if r == nil {
			continue
		}
		if r.BrowseName != nil {
			n += int64(len(r.BrowseName.Name))
		}
		if r.DisplayName != nil {
			n += int64(len(r.DisplayName.Text) + len(r.DisplayName.Locale))
		}
	}
	return n
}

// next is the BrowseResult of a BrowseNext of cont. The user, the roles or
// the channel of the session may be others than those of the Browse: the
// rights are those of this request.
func (s *ViewService) next(ctx context.Context, cps *cpRequest[browseContinuation], sc *uasc.SecureChannel, sess *session, in *viewContent, cont browseContinuation) *ua.BrowseResult {
	bound := s.srv.bindDecision(sess, ua.PermissionTypeBrowse, cont.node)
	if st := s.browseAccess(ctx, sc, sess, cont.node); st != ua.StatusOK {
		return &ua.BrowseResult{StatusCode: st}
	}
	if st := s.srv.stillAsked(ctx, sess); st != ua.StatusOK {
		return &ua.BrowseResult{StatusCode: st}
	}
	if st := s.srv.holdsUnlessDeleted(&bound, ua.PermissionTypeBrowse); st != ua.StatusOK {
		return &ua.BrowseResult{StatusCode: st}
	}
	// The References left are those of the Node that was browsed: the
	// decision about another with its NodeId does not cover them.
	if cont.of.tracked && s.srv.nodeRefOf(cont.node) != cont.of {
		return &ua.BrowseResult{StatusCode: ua.StatusBadUserAccessDenied}
	}
	if !in.hasNode(cont.node) {
		// The View or the Node in it is gone since (Part 4 §5.9.3.4).
		return &ua.BrowseResult{StatusCode: ua.StatusBadNodeNotInView}
	}
	res := &ua.BrowseResult{StatusCode: ua.StatusGood}
	s.srv.outsideSpaces(ctx, func(context.Context) {
		res.ContinuationPoint, res.References, _ = s.page(ctx, cps, sc, sess, in, cont, true)
	})
	return res
}

// begin starts the use of the continuation points by a request of sess, with
// the limits of the server; it ends with done.
func (s *ViewService) begin(sess *session) *cpRequest[browseContinuation] {
	cfg := s.srv.cfg
	return s.store().begin(sessionKey(sess), cfg.browseContinuationPointLimit()).
		bounded(&s.srv.cpMemory, cfg.continuationPointBytesPerSession(), cfg.continuationPointBytes()).
		ofSource(sourceOf(sess), cfg.continuationPointBytesPerSource())
}

// store returns the continuation point store, creating it for a ViewService
// that was built without one.
func (s *ViewService) store() *cpStore[browseContinuation] {
	if s.cps == nil {
		s.cps = newCPStore[browseContinuation]()
		s.cps.evicted = s.srv.cpEvicted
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
	sess := s.srv.sb.lookup(req.RequestHeader.AuthenticationToken, sc, reqID)
	defer s.srv.releaseOfEnded(sess)
	cps := s.begin(sess)
	defer cps.done()
	in := s.srv.viewsOf(ctx, sc, sess)
	for _, cpBytes := range req.ContinuationPoints {
		cont, ok := cps.take(cpBytes)
		if ok {
			cps.settle()
		}
		switch {
		case req.ReleaseContinuationPoints:
		case !ok:
			results = append(results, &ua.BrowseResult{StatusCode: ua.StatusBadContinuationPointInvalid})
		default:
			results = append(results, s.next(ctx, cps, sc, sess, in.of(cont.view), cont))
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

// refFilter tells the References that a BrowseDescription asks for.
type refFilter struct {
	srv  *Server
	desc *ua.BrowseDescription
	// types are the ReferenceTypes asked for, resolved with the first
	// Reference that is of another type than the one of desc.
	types map[string]bool
}

func (f *refFilter) suitable(ref *ua.ReferenceDescription) bool {
	srv, desc := f.srv, f.desc
	if !suitableDirection(desc.BrowseDirection, ref.IsForward) {
		srv.cfg.logger.Debug("not suitable because of direction", "ref", ref)
		return false
	}
	if !f.suitableType(ref.ReferenceTypeID) {
		srv.cfg.logger.Debug("not suitable because of ref type", "ref", ref)
		return false
	}
	// "If the NodeClass is unknown for a remote Node, the nodeClassMask is
	// ignored" (Part 4 §5.9.2.2).
	unknown := ref.NodeClass == ua.NodeClassUnspecified && ref.NodeID != nil && ref.NodeID.ServerIndex != 0
	if desc.NodeClassMask > 0 && desc.NodeClassMask&uint32(ref.NodeClass) == 0 && !unknown {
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

func (f *refFilter) suitableType(typ *ua.NodeID) bool {
	want := f.desc.ReferenceTypeID
	if want == nil || want.Equal(ua.NewNumericNodeID(0, 0)) {
		// refType is not specified in browse description. Return all types
		return true
	}
	if want.Equal(typ) {
		return true
	}
	// Part 4: when IncludeSubtypes is false, only the exact ReferenceType matches.
	if !f.desc.IncludeSubtypes {
		return false
	}
	if f.types == nil {
		f.types = map[string]bool{}
		for _, t := range getSubRefs(f.srv, want) {
			f.types[t.String()] = true
		}
	}
	return f.types[typ.String()]
}

// TranslateBrowsePathsToNodeIDs implements the OPC UA TranslateBrowsePathsToNodeIDs service.
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.9.4
func (s *ViewService) TranslateBrowsePathsToNodeIDs(ctx context.Context, sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
	s.srv.cfg.logger.Debug("handling request", "type", fmt.Sprintf("%T", r))

	req, err := safeReq[*ua.TranslateBrowsePathsToNodeIDsRequest](r)
	if err != nil {
		return nil, err
	}

	sess := s.srv.sb.lookup(req.RequestHeader.AuthenticationToken, sc, reqID)
	results := make([]*ua.BrowsePathResult, len(req.BrowsePaths))
	for i, bp := range req.BrowsePaths {
		results[i] = s.translatePath(ctx, sc, sess, bp)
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

// translatePath follows a browse path along the References that the session
// and the channel may see: what Browse of the starting Node answers when it is
// refused is the result, and a Reference that Browse leaves out leads nowhere.
// A decision about the starting Node that a change overtook is refused, not
// made again.
func (s *ViewService) translatePath(ctx context.Context, sc *uasc.SecureChannel, sess *session, bp *ua.BrowsePath) *ua.BrowsePathResult {
	if bp == nil || bp.StartingNode == nil {
		return &ua.BrowsePathResult{StatusCode: ua.StatusBadBrowseNameInvalid}
	}
	st, bound := s.boundBrowseNodeAccess(ctx, sc, sess, bp.StartingNode)
	if st != ua.StatusOK {
		return &ua.BrowsePathResult{StatusCode: st}
	}

	// "The last element in the relativePath shall always have a targetName
	// specified" (Part 4 §5.9.4.2), as the others (§7.30), and "the relativePath
	// contained an empty list" is Bad_NothingToDo (Table 42).
	if bp.RelativePath == nil || len(bp.RelativePath.Elements) == 0 {
		return &ua.BrowsePathResult{StatusCode: ua.StatusBadNothingToDo}
	}
	// The path is followed from the Node the decision was about, and through
	// the Nodes the decisions about them were.
	w := s.srv.newPathWalk(nil)
	w.start, _ = bound.node(0)
	w.seen = func(id *ua.NodeID, n *Node) bool { return s.pathSees(ctx, sc, sess, id, n) }
	// A NameSpace of the application on the path is asked without the lock
	// of the request.
	var targets []*ua.BrowsePathTarget
	s.srv.outsideSpaces(ctx, func(context.Context) { targets, st = w.targets(bp.StartingNode, bp.RelativePath) })
	// The path was followed while the decision about its start was to hold.
	if hst := s.srv.holds(&bound, ua.PermissionTypeBrowse); hst != ua.StatusOK {
		return &ua.BrowsePathResult{StatusCode: hst}
	}
	return &ua.BrowsePathResult{StatusCode: st, Targets: targets}
}

// pathSees reports whether the session may follow a path of
// TranslateBrowsePathsToNodeIds through n, the Node of id the path found:
// the decision is bound to n, and refused when n is no longer the Node of id
// or a change overtook it.
func (s *ViewService) pathSees(ctx context.Context, sc *uasc.SecureChannel, sess *session, id *ua.NodeID, n *Node) bool {
	b := s.srv.bindDecision(sess, ua.PermissionTypeBrowse, id)
	if bn, tracked := b.node(0); tracked && bn != n {
		return false
	}
	return s.browseAccess(ctx, sc, sess, id) == ua.StatusOK && s.srv.holds(&b, ua.PermissionTypeBrowse) == ua.StatusOK
}

// RegisterNodes implements the OPC UA RegisterNodes service.
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.9.5
func (s *ViewService) RegisterNodes(ctx context.Context, sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
	s.srv.cfg.logger.Debug("handling request", "type", fmt.Sprintf("%T", r))

	req, err := safeReq[*ua.RegisterNodesRequest](r)
	if err != nil {
		return nil, err
	}

	// "RegisterNodes does not validate the NodeIds from the request. Servers
	// will simply copy unknown NodeIds in the response. Structural NodeId
	// errors (size violations, invalid id types) will cause the complete
	// Service to fail" (Part 4 §5.9.5.1). An invalid id type does not decode.
	// There is no optimised handle, so the response has the NodeIds of the
	// request (§5.9.5.2).
	for _, nid := range req.NodesToRegister {
		if nodeIDTooLong(nid) {
			return nil, ua.StatusBadNodeIDInvalid
		}
	}

	return &ua.RegisterNodesResponse{
		ResponseHeader:    responseHeader(req.RequestHeader.RequestHandle, ua.StatusOK),
		RegisteredNodeIDs: req.NodesToRegister,
	}, nil
}

// maxNodeIDLength is the longest identifier of a String NodeId in characters
// and of an Opaque one in bytes (Part 3 §8.2.4).
const maxNodeIDLength = 4096

// nodeIDTooLong reports whether the identifier of n is longer than Part 3
// §8.2.4 allows.
func nodeIDTooLong(n *ua.NodeID) bool {
	if n == nil {
		return false
	}
	switch n.Type() {
	case ua.NodeIDTypeString:
		return utf8.RuneCountInString(n.StringID()) > maxNodeIDLength
	case ua.NodeIDTypeByteString:
		id := n.StringID() // the bytes in base64
		return base64.StdEncoding.DecodedLen(len(id))-strings.Count(id, "=") > maxNodeIDLength
	default:
		return false
	}
}

// UnregisterNodes implements the OPC UA UnregisterNodes service.
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.9.6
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
