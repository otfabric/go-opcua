// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"fmt"
	"reflect"
	"slices"

	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// QueryService implements the Query Service Set. It is only served when the
// server is created WithQuery(true); otherwise QueryFirst and QueryNext
// answer Bad_ServiceUnsupported.
//
// Part 4 §5.10 deprecates the Service Set since 1.05.06 and refers to the
// informative description in Annex B.2.
//
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.10
type QueryService struct {
	srv *Server

	// cps holds the queries whose QueryDataSets did not fit within a client's
	// MaxDataSetsToReturn limit, to be retrieved via QueryNext.
	cps *cpStore[queryContinuation]
}

// queryContinuation is a query that goes on: the filter and the
// MaxDataSetsToReturn of the QueryFirst and the candidates left. Whether one
// is part of the result, and which of its values, is found when its
// QueryDataSet is built: the user, the roles or the channel of the session
// may be others in a QueryNext.
type queryContinuation struct {
	filter *ua.ContentFilter
	// view is the View of the query, nil for the entire AddressSpace.
	view *ua.NodeID
	max  int
	left []queryCandidate
}

// queryCandidate is a node of one of the types of a query.
type queryCandidate struct {
	node *Node
	td   *ua.NodeID
	ntd  *ua.NodeTypeDescription
}

// The limits of a query are those of this server.
const (
	// maxQueryNodeTypes is the most NodeTypes of a QueryFirst, and
	// maxQueryDataToReturn the most DataToReturn of all of them: each of them
	// may apply to every node.
	maxQueryNodeTypes    = 100
	maxQueryDataToReturn = 1000
	// maxQueryPageBytes is about how many bytes the QueryDataSets of a response
	// have, but for the last one.
	maxQueryPageBytes = 1 << 20
	// maxQueryDataSetBytes is how many bytes the values of a QueryDataSet have;
	// those beyond are Bad_ResponseTooLarge.
	maxQueryDataSetBytes = 16 << 20
	// queryValueBytes is what each value and each QueryDataSet counts beside its
	// bytes.
	queryValueBytes = 16
	// maxQueryPageReferences is how many References are looked at for the paths
	// of the QueryDataSets of a response; the values beyond are
	// Bad_QueryTooComplex.
	maxQueryPageReferences = 10 * maxPathReferences
)

// WithQuery enables the Query service set (QueryFirst, QueryNext, Part 4
// §5.10). It is off by default: Query is an optional facet, and a query
// scans the whole address space. When it is off, QueryFirst and QueryNext
// answer Bad_ServiceUnsupported.
//
// A query only returns nodes the session may browse and attribute values
// it may read: the AccessController, the diagnostics access rules and the
// AccessRestrictions of the nodes apply as for Browse and Read.
func WithQuery(enabled bool) Option {
	return func(s *serverConfig) error {
		s.query = enabled
		return nil
	}
}

// store returns the continuation point store, creating it for a
// QueryService that was built without one.
func (s *QueryService) store() *cpStore[queryContinuation] {
	if s.cps == nil {
		s.cps = newCPStore[queryContinuation]()
		s.cps.evicted = s.srv.cpEvicted
	}
	return s.cps
}

// queryScope is what one query may see: the session and channel it runs
// for.
type queryScope struct {
	ctx  context.Context
	sess *session
	sc   *uasc.SecureChannel
	// view is the View the query runs against, and views those of its filter:
	// "only data defined by the View is returned" (Part 4 B.2.2).
	view  *viewContent
	views *views
	// like keeps the patterns of the filter.
	like *likePatterns
	// references is how many References the paths of the QueryDataSets may still
	// look at.
	references int
}

// queryScope returns the scope of a query of a request.
func (s *Server) queryScope(ctx context.Context, sc *uasc.SecureChannel, sess *session) *queryScope {
	return &queryScope{ctx: ctx, sess: sess, sc: sc, views: s.viewsOf(ctx, sc, sess), like: &likePatterns{}, references: maxQueryPageReferences}
}

// QueryFirst implements the OPC UA QueryFirst service.
// https://reference.opcfoundation.org/specs/OPC-10000-4/b-2-3
func (s *QueryService) QueryFirst(ctx context.Context, sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
	s.srv.cfg.logger.Debug("handling request", "type", fmt.Sprintf("%T", r))

	req, err := safeReq[*ua.QueryFirstRequest](r)
	if err != nil {
		return nil, err
	}
	if !s.srv.cfg.query {
		return nil, ua.StatusBadServiceUnsupported
	}
	sess := s.srv.sb.lookup(req.RequestHeader.AuthenticationToken, sc, reqID)
	defer s.srv.releaseOfEnded(sess)
	scope := s.srv.queryScope(ctx, sc, sess)

	view, st := s.srv.viewOf(ctx, sc, sess, req.View)
	if st != ua.StatusOK {
		return nil, st
	}
	scope.view = scope.views.of(view)

	if len(req.NodeTypes) == 0 {
		return nil, ua.StatusBadNothingToDo
	}
	data := 0
	for _, ntd := range req.NodeTypes {
		if ntd != nil {
			data += len(ntd.DataToReturn)
		}
	}
	if len(req.NodeTypes) > maxQueryNodeTypes || data > maxQueryDataToReturn {
		return nil, ua.StatusBadTooManyOperations
	}

	// Validate the filter structurally before scanning any nodes.
	filterResult, filterOK := validateFilter(req.Filter)
	if !filterOK {
		return &ua.QueryFirstResponse{
			ResponseHeader: responseHeader(req.RequestHeader.RequestHandle, ua.StatusBadContentFilterInvalid),
			FilterResult:   filterResult,
			QueryDataSets:  []*ua.QueryDataSet{},
			ParsingResults: []*ua.ParsingResult{},
		}, nil
	}

	// Validate each NodeTypeDescription and build the parsing results. A
	// NameSpace of the application is asked, here and for the data sets,
	// without the lock of the request.
	parsing := make([]*ua.ParsingResult, len(req.NodeTypes))
	s.srv.outsideSpaces(ctx, func(context.Context) { s.parse(req, parsing) })

	resp := &ua.QueryFirstResponse{
		ResponseHeader:  responseHeader(req.RequestHeader.RequestHandle, ua.StatusOK),
		ParsingResults:  parsing,
		FilterResult:    filterResult,
		DiagnosticInfos: []*ua.DiagnosticInfo{},
	}

	// Apply MaxDataSetsToReturn and spill the overflow into a continuation.
	// A limit above the largest int is no limit, where int has 32 bits
	// too.
	var ok bool
	cps := s.begin(sess)
	s.srv.outsideSpaces(ctx, func(context.Context) {
		resp.ContinuationPoint, resp.QueryDataSets, ok = s.page(scope, cps, queryContinuation{
			filter: req.Filter,
			view:   view,
			max:    intOfUint32(req.MaxDataSetsToReturn),
			left:   s.scan(req, parsing),
		}, false)
	})
	if !ok {
		// No room for the nodes left: "Not enough memory to complete the
		// operation" (Part 4 Table 178).
		s.srv.limitHit(cps.refusal(), "", 1)
		return nil, ua.StatusBadOutOfMemory
	}

	return resp, nil
}

// parse validates the NodeTypeDescriptions of req and sets parsing, the
// ParsingResult of each.
func (s *QueryService) parse(req *ua.QueryFirstRequest, parsing []*ua.ParsingResult) {
	for k, ntd := range req.NodeTypes {
		pr := &ua.ParsingResult{
			StatusCode:          ua.StatusGood,
			DataStatusCodes:     []ua.StatusCode{},
			DataDiagnosticInfos: []*ua.DiagnosticInfo{},
		}
		if ntd != nil {
			// Without a node for a NamespaceUri the server does not have.
			resolved := *ntd
			resolved.TypeDefinitionNode, _ = s.srv.resolve(ntd.TypeDefinitionNode)
			ntd = &resolved
			req.NodeTypes[k] = ntd
		}
		if ntd == nil || ntd.TypeDefinitionNode == nil || ntd.TypeDefinitionNode.NodeID == nil ||
			ntd.TypeDefinitionNode.NodeID.Equal(ua.NewTwoByteNodeID(0)) || !s.isTypeNode(ntd.TypeDefinitionNode.NodeID) {
			// Part 4 Annex B.2.3: the NodeId does not reference an
			// appropriate type node (none, or not an ObjectType or
			// VariableType).
			pr.StatusCode = ua.StatusBadTypeDefinitionInvalid
		} else {
			pr.DataStatusCodes = make([]ua.StatusCode, len(ntd.DataToReturn))
			for d := range ntd.DataToReturn {
				pr.DataStatusCodes[d] = ua.StatusGood
			}
		}
		parsing[k] = pr
	}
}

// isTypeNode reports whether id is an ObjectType or VariableType of the
// address space.
func (s *QueryService) isTypeNode(id *ua.NodeID) bool {
	n := s.srv.Node(id)
	if n == nil {
		return false
	}
	c := n.NodeClass()
	return c == ua.NodeClassObjectType || c == ua.NodeClassVariableType
}

// scan enumerates the nodes of the types of a query.
func (s *QueryService) scan(req *ua.QueryFirstRequest, parsing []*ua.ParsingResult) []queryCandidate {
	var found []queryCandidate
	// The instances of a type have the same NodeTypeDescription.
	types := map[string]int{}

	for _, ns := range s.srv.spaceList() {
		en, ok := ns.(nodeEnumerator)
		if !ok {
			continue
		}
		for _, node := range en.Nodes() {
			td := nodeTypeDefinition(node)
			if td == nil {
				continue
			}

			key := td.String()
			k, ok := types[key]
			if !ok {
				k = s.matchNodeType(req.NodeTypes, parsing, td)
				types[key] = k
			}
			if k < 0 {
				continue
			}

			found = append(found, queryCandidate{node: node, td: td, ntd: req.NodeTypes[k]})
		}
	}

	return found
}

// matches reports whether a candidate is part of the result: a node the
// session may browse that the filter accepts.
func (s *QueryService) matches(scope *queryScope, c queryCandidate, filter *ua.ContentFilter) bool {
	return scope.canBrowse(s.srv)(c.node.ID()) && evalFilterFor(s.srv, c.node, filter, scope) == tvlTrue
}

// matchNodeType returns the index of the first NodeTypeDescription whose type
// (honoring IncludeSubTypes) matches td, or -1 if none match.
func (s *QueryService) matchNodeType(ntds []*ua.NodeTypeDescription, parsing []*ua.ParsingResult, td *ua.NodeID) int {
	for k, ntd := range ntds {
		if parsing[k].StatusCode != ua.StatusGood {
			continue
		}
		want := ntd.TypeDefinitionNode.NodeID
		if ntd.IncludeSubTypes {
			if s.srv.isSubtypeOf(td, want) {
				return k
			}
		} else if td.Equal(want) {
			return k
		}
	}
	return -1
}

// buildDataSet resolves the requested attributes for a matched node, and returns
// about how many bytes they have.
func (s *QueryService) buildDataSet(scope *queryScope, node *Node, td *ua.NodeID, ntd *ua.NodeTypeDescription) (*ua.QueryDataSet, int) {
	ds := &ua.QueryDataSet{
		NodeID:             ua.NewExpandedNodeID(node.ID(), "", 0),
		TypeDefinitionNode: ua.NewExpandedNodeID(td, "", 0),
		Values:             make([]*ua.Variant, len(ntd.DataToReturn)),
	}

	size := queryValueBytes
	for i, dd := range ntd.DataToReturn {
		v := s.readDataDescription(scope, node, dd)
		n := valueMemory(v.Value(), 0)
		if size+n > maxQueryDataSetBytes {
			v, n = ua.MustVariant(ua.StatusBadResponseTooLarge), 0
		}
		ds.Values[i] = v
		size += n + queryValueBytes
	}
	return ds, size
}

// canBrowse returns the browse check of the scope.
func (q *queryScope) canBrowse(srv *Server) func(*ua.NodeID) bool {
	return func(id *ua.NodeID) bool {
		return q.view.hasNode(id) && srv.boundBrowseAccess(q.ctx, q.sc, q.sess, id) == ua.StatusOK
	}
}

// readStatus is the status of reading an attribute of node id in the scope:
// the read check of the server and the AccessRestrictions of the node. The
// AccessController is asked without the lock of the request, and its decision
// counts only if it still holds afterwards (decisionBinding).
func (q *queryScope) readStatus(srv *Server, id *ua.NodeID, attr ua.AttributeID) ua.StatusCode {
	st, _ := q.readBound(srv, id, attr)
	return st
}

// readBound is readStatus, with the binding of the decision for the read.
func (q *queryScope) readBound(srv *Server, id *ua.NodeID, attr ua.AttributeID) (ua.StatusCode, decisionBinding) {
	b := srv.bindDecision(srv.liveSession(q.sess), readPermission(attr), id)
	var st ua.StatusCode
	srv.outsideAccess(q.ctx, func(ctx context.Context) { st = srv.checkReadAttribute(ctx, q.sess, id, attr) })
	if st != ua.StatusOK {
		return st, b
	}
	if st := srv.holdsUnlessDeleted(&b, readPermission(attr)); st != ua.StatusOK {
		return st, b
	}
	if n := srv.Node(id); n != nil {
		if st := srv.checkAccessRestrictions(q.sc, n); st != ua.StatusOK {
			return st, b
		}
	}
	return ua.StatusOK, b
}

// readDataDescription resolves one QueryDataDescription of a node. A value
// the session may not read is returned as the StatusCode of the denied read.
func (s *QueryService) readDataDescription(scope *queryScope, node *Node, dd *ua.QueryDataDescription) *ua.Variant {
	target := node.ID()
	if dd.RelativePath != nil && len(dd.RelativePath.Elements) > 0 {
		if scope.references < 0 {
			return ua.MustVariant(ua.StatusBadQueryTooComplex)
		}
		w := s.srv.newPathWalk(scope.canBrowse(s.srv))
		resolved, st := w.resolve(node.ID(), dd.RelativePath)
		scope.references -= w.looked()
		if st == ua.StatusBadQueryTooComplex {
			return ua.MustVariant(st)
		}
		if st != ua.StatusGood {
			return &ua.Variant{}
		}
		target = resolved
	}

	attr := dd.AttributeID
	if attr == 0 {
		attr = ua.AttributeIDValue
	}

	// The value is read from the Node the decision was about, and only while
	// the decision holds: the application changes the AddressSpace and the
	// Roles without the lock of the requests.
	bound := s.srv.bindDecision(scope.sess, readPermission(attr), target)
	if sameNodeID(target, node.ID()) {
		if n, tracked := bound.node(0); tracked && n != node {
			// The candidate is not the Node at its NodeId any more: it was
			// deleted, and is unknown as a Read of it is, or replaced.
			if n == nil {
				return ua.MustVariant(ua.StatusBadNodeIDUnknown)
			}
			return ua.MustVariant(ua.StatusBadUserAccessDenied)
		}
	}
	if st := scope.readStatus(s.srv, target, attr); st != ua.StatusOK {
		return ua.MustVariant(st)
	}
	if st := s.srv.holdsUnlessDeleted(&bound, readPermission(attr)); st != ua.StatusOK {
		return ua.MustVariant(st)
	}

	ns, err := s.srv.space(int(target.Namespace()))
	if err != nil {
		return &ua.Variant{}
	}
	ns = inRequest(scope.ctx, bound.boundTo(ns, 0))
	// A NameSpace or a value function of the application is called without
	// the lock of the request (readAttribute); the decision is checked after
	// it.
	dv := s.srv.forSession(scope.ctx, scope.sess, ns, target, attr, readAttribute(scope.ctx, ns, target, attr))
	if st := s.srv.holdsUnlessDeleted(&bound, readPermission(attr)); st != ua.StatusOK {
		return ua.MustVariant(st)
	}
	if dv == nil || dv.Value == nil {
		return &ua.Variant{}
	}
	return dv.Value
}

// begin starts the use of the continuation points by one request, with the
// limits of the server; it ends with done.
func (s *QueryService) begin(sess *session) *cpRequest[queryContinuation] {
	cfg := s.srv.cfg
	return s.store().begin(sessionKey(sess), cfg.queryContinuationPointLimit()).
		bounded(&s.srv.cpMemory, cfg.continuationPointBytesPerSession(), cfg.continuationPointBytes()).
		ofSource(sourceOf(sess), cfg.continuationPointBytesPerSource())
}

// The memory of a Query continuation point: the struct, each node left and
// the filter of the QueryFirst. The nodes, their types and the
// NodeTypeDescriptions are shared.
var (
	queryContinuationBytes = int64(reflect.TypeFor[queryContinuation]().Size())
	queryCandidateBytes    = int64(reflect.TypeFor[queryCandidate]().Size())
)

// memory is about how many bytes c holds.
func (c queryContinuation) memory() int64 {
	return queryContinuationBytes + int64(len(c.left))*queryCandidateBytes + int64(valueMemory(c.filter, 0))
}

// page returns the first data sets of cont, as many as the client,
// maxQueryPageBytes and maxQueryPageReferences allow, and the continuation point
// of the others, nil when there are none. It is false, with neither, when
// there is no room for the point of a QueryFirst; that of a QueryNext, next,
// always has room.
func (s *QueryService) page(scope *queryScope, cps *cpRequest[queryContinuation], cont queryContinuation, next bool) ([]byte, []*ua.QueryDataSet, bool) {
	sets := []*ua.QueryDataSet{}
	size := 0
	for i, c := range cont.left {
		if s.gone(c.node) || !s.matches(scope, c, cont.filter) {
			continue
		}
		if cont.max > 0 && len(sets) == cont.max || size >= maxQueryPageBytes || len(sets) > 0 && scope.references < 0 {
			cont.left = slices.Clone(cont.left[i:])
			if next {
				return cps.storeNext(cont, cont.memory()), sets, true
			}
			cp, ok := cps.store(cont, cont.memory())
			if !ok {
				return nil, nil, false
			}
			return cp, sets, true
		}
		set, n := s.buildDataSet(scope, c.node, c.td, c.ntd)
		sets = append(sets, set)
		size += n
	}
	return nil, sets, true
}

// gone reports whether node was deleted since the QueryFirst. A namespace
// other than a NodeNameSpace may make its Nodes for each call.
func (s *QueryService) gone(node *Node) bool {
	ns, err := s.srv.space(int(node.ID().Namespace()))
	nodes, ok := ns.(*NodeNameSpace)
	return err != nil || ok && nodes.Node(node.ID()) != node
}

// QueryNext implements the OPC UA QueryNext service.
// https://reference.opcfoundation.org/specs/OPC-10000-4/b-2-4
func (s *QueryService) QueryNext(ctx context.Context, sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
	s.srv.cfg.logger.Debug("handling request", "type", fmt.Sprintf("%T", r))

	req, err := safeReq[*ua.QueryNextRequest](r)
	if err != nil {
		return nil, err
	}

	if !s.srv.cfg.query {
		return nil, ua.StatusBadServiceUnsupported
	}

	if len(req.ContinuationPoint) == 0 {
		return nil, ua.StatusBadContinuationPointInvalid
	}

	// A continuation point belongs to the session that created it (Part 4
	// §7.9): for any other session it is Bad_ContinuationPointInvalid.
	sess := s.srv.sb.lookup(req.RequestHeader.AuthenticationToken, sc, reqID)
	defer s.srv.releaseOfEnded(sess)
	cps := s.begin(sess)
	defer cps.done()
	cont, ok := cps.take(req.ContinuationPoint)
	if !ok {
		return nil, ua.StatusBadContinuationPointInvalid
	}
	cps.settle()

	if req.ReleaseContinuationPoint {
		return &ua.QueryNextResponse{
			ResponseHeader: responseHeader(req.RequestHeader.RequestHandle, ua.StatusOK),
			QueryDataSets:  []*ua.QueryDataSet{},
		}, nil
	}

	scope := s.srv.queryScope(ctx, sc, sess)
	scope.view = scope.views.of(cont.view)
	var cp []byte
	var sets []*ua.QueryDataSet
	s.srv.outsideSpaces(ctx, func(context.Context) { cp, sets, _ = s.page(scope, cps, cont, true) })
	return &ua.QueryNextResponse{
		ResponseHeader:           responseHeader(req.RequestHeader.RequestHandle, ua.StatusOK),
		QueryDataSets:            sets,
		RevisedContinuationPoint: cp,
	}, nil
}
