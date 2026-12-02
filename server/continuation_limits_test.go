// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"math"
	"testing"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// browseOverflow is a Browse of the Server object with room for one
// reference, so that it needs a continuation point.
func browseOverflow(hdr *ua.RequestHeader) *ua.BrowseRequest {
	return &ua.BrowseRequest{
		RequestHeader:                 hdr,
		RequestedMaxReferencesPerNode: 1,
		NodesToBrowse: []*ua.BrowseDescription{{
			NodeID:          ua.NewNumericNodeID(0, id.Server),
			BrowseDirection: ua.BrowseDirectionForward,
			ReferenceTypeID: ua.NewNumericNodeID(0, id.HierarchicalReferences),
			IncludeSubtypes: true,
			ResultMask:      uint32(ua.BrowseResultMaskAll),
		}},
	}
}

func browseCP(t *testing.T, svc *ViewService, hdr *ua.RequestHeader) (ua.StatusCode, []byte) {
	t.Helper()
	resp, err := svc.Browse(context.Background(), nil, browseOverflow(hdr), 1)
	require.NoError(t, err)
	r := resp.(*ua.BrowseResponse).Results[0]
	return r.StatusCode, r.ContinuationPoint
}

func browseNext(t *testing.T, svc *ViewService, hdr *ua.RequestHeader, cp []byte) ua.StatusCode {
	t.Helper()
	resp, err := svc.BrowseNext(context.Background(), nil, &ua.BrowseNextRequest{
		RequestHeader: hdr, ContinuationPoints: [][]byte{cp}}, 1)
	require.NoError(t, err)
	return resp.(*ua.BrowseNextResponse).Results[0].StatusCode
}

// browseRelease releases cp: the response has no results (Part 4 §5.9.3.2).
func browseRelease(t *testing.T, svc *ViewService, hdr *ua.RequestHeader, cp []byte) {
	t.Helper()
	resp, err := svc.BrowseNext(context.Background(), nil, &ua.BrowseNextRequest{
		RequestHeader: hdr, ContinuationPoints: [][]byte{cp}, ReleaseContinuationPoints: true}, 1)
	require.NoError(t, err)
	require.Empty(t, resp.(*ua.BrowseNextResponse).Results)
	require.Empty(t, resp.(*ua.BrowseNextResponse).DiagnosticInfos)
}

func TestBrowseContinuationPointsSessionOwned(t *testing.T) {
	srv := newTestServer()
	srv.cfg.maxBrowseContinuationPoints = 2
	svc := &ViewService{srv: srv, cps: newCPStore[browseContinuation]()}
	srv.view = svc
	sess, hdr := activatedSession(t, srv)
	_, other := activatedSession(t, srv)

	st, cp1 := browseCP(t, svc, hdr)
	require.Equal(t, ua.StatusOK, st)
	require.NotEmpty(t, cp1)
	_, cp2 := browseCP(t, svc, hdr)
	require.NotEmpty(t, cp2)

	// "A Server shall automatically free ContinuationPoints from prior
	// requests from a Session if they are needed to process a new request"
	// (Part 4 §7.9): the oldest goes.
	st, cp3 := browseCP(t, svc, hdr)
	require.Equal(t, ua.StatusOK, st)
	require.NotEmpty(t, cp3)
	require.Equal(t, ua.StatusBadContinuationPointInvalid, browseNext(t, svc, hdr, cp1))
	cp1 = cp2
	// Another session has its own.
	st, cpOther := browseCP(t, svc, other)
	require.Equal(t, ua.StatusOK, st)

	// Another session cannot use or release them.
	browseRelease(t, svc, other, cp1)
	require.Equal(t, ua.StatusBadContinuationPointInvalid, browseNext(t, svc, other, cp1))
	require.Equal(t, ua.StatusGood, browseNext(t, svc, hdr, cp1))
	require.Equal(t, ua.StatusBadContinuationPointInvalid, browseNext(t, svc, hdr, cp1), "a used point is gone")

	// Closing the session releases its points.
	require.Equal(t, 3, svc.cps.len())
	srv.sessionRemoved(sess, SessionClosedByClient)
	require.Equal(t, 1, svc.cps.len())
	browseRelease(t, svc, other, cpOther)
	require.Equal(t, 0, svc.cps.len())
}

// TestContinuationPointsPerRequest is Part 4 §7.9 in one store: the points of
// earlier requests make room, the oldest first; those of the response and of
// the operations that go on do not.
func TestContinuationPointsPerRequest(t *testing.T) {
	var freed []int
	c := newCPStore[int]()
	c.onFree = func(n int) { freed = append(freed, n) }
	var q *cpRequest[int]
	store := func(n int) []byte {
		t.Helper()
		tok, ok := q.store(n, 0)
		require.True(t, ok, "no byte limit")
		return tok
	}

	q = c.begin("a", 3)
	a1, a2 := store(1), store(2)
	require.False(t, q.full())
	a3 := store(3)
	require.True(t, q.full())
	other, _ := c.begin("b", 3).store(10, 0)

	// A request that continues 2 and begins others.
	q = c.begin("a", 3)
	_, ok := q.take(other)
	require.False(t, ok, "of another session")
	_, ok = q.take([]byte("unknown"))
	require.False(t, ok)
	n, ok := q.take(a2)
	require.True(t, ok)
	require.Equal(t, 2, n)
	_, ok = q.take(a2)
	require.False(t, ok, "used")
	require.False(t, q.full())
	a4 := store(4)
	require.Equal(t, []int{1}, freed, "the oldest")
	require.False(t, q.full())
	a5 := store(5)
	require.Equal(t, []int{1, 3}, freed)
	require.True(t, q.full(), "the place of the operation that goes on is kept")
	q.settle()
	require.False(t, q.full())
	a6 := store(6)
	require.True(t, q.full())
	require.Equal(t, []int{1, 3}, freed)

	// More than the limit frees nothing of the response.
	a7 := store(7)
	require.Equal(t, []int{1, 3}, freed)
	q = c.begin("a", 3)
	for _, tok := range [][]byte{a1, a3} {
		_, ok = q.take(tok)
		require.False(t, ok)
	}
	for _, tok := range [][]byte{a4, a5, a6, a7} {
		_, ok = q.take(tok)
		require.True(t, ok)
		q.settle()
	}
	require.Empty(t, c.order["a"])

	c.releaseSession("nobody")
	require.Equal(t, 1, c.len())
	c.releaseSession("b")
	require.Equal(t, 0, c.len())
	require.Empty(t, c.order)
	require.Equal(t, []int{1, 3, 10}, freed)
}

// TestBrowse_NoContinuationPoints: "A Server shall process the operations
// until it uses the maximum number of continuation points in this response.
// Once that happens the Server shall return a Bad_NoContinuationPoints error
// for any remaining operations" (Part 4 §7.9).
func TestBrowse_NoContinuationPoints(t *testing.T) {
	srv := newTestServer()
	r := recordLimits(srv)
	srv.cfg.maxBrowseContinuationPoints = 2
	svc := &ViewService{srv: srv}
	srv.view = svc
	sess, hdr := activatedSession(t, srv)
	_, earlier := browseCP(t, svc, hdr)

	req := browseOverflow(hdr)
	one := req.NodesToBrowse[0]
	unknown := &ua.BrowseDescription{NodeID: ua.NewNumericNodeID(0, 4711000)}
	req.NodesToBrowse = []*ua.BrowseDescription{one, unknown, one, one, unknown}
	resp, err := svc.Browse(context.Background(), nil, req, 1)
	require.NoError(t, err)
	var got []ua.StatusCode
	for _, r := range resp.(*ua.BrowseResponse).Results {
		got = append(got, r.StatusCode)
	}
	require.Equal(t, []ua.StatusCode{ua.StatusOK, ua.StatusBadNodeIDUnknown, ua.StatusOK,
		ua.StatusBadNoContinuationPoints, ua.StatusBadNoContinuationPoints}, got)
	requireLimit(t, srv, r, LimitContinuationPointRejected, "", 2)
	requireLimit(t, srv, r, LimitContinuationPointEvicted, "", 1)
	require.Equal(t, 2, srv.ResourceUsage().BrowseContinuationPoints)
	require.Equal(t, ua.StatusBadContinuationPointInvalid, browseNext(t, svc, hdr, earlier))

	// BrowseNext keeps to the RequestedMaxReferencesPerNode of the Browse
	// (§5.9.3.1), and never answers Bad_NoContinuationPoints: all the
	// points at once, until the last reference.
	want, err := svc.Browse(context.Background(), nil, &ua.BrowseRequest{RequestHeader: hdr, NodesToBrowse: []*ua.BrowseDescription{one}}, 2)
	require.NoError(t, err)
	refs := len(want.(*ua.BrowseResponse).Results[0].References)
	require.Greater(t, refs, 3)
	cps := [][]byte{resp.(*ua.BrowseResponse).Results[0].ContinuationPoint, resp.(*ua.BrowseResponse).Results[2].ContinuationPoint}
	for n := 2; n <= refs; n++ {
		next, err := svc.BrowseNext(context.Background(), nil, &ua.BrowseNextRequest{RequestHeader: hdr, ContinuationPoints: cps}, 3)
		require.NoError(t, err)
		cps = nil
		for _, r := range next.(*ua.BrowseNextResponse).Results {
			require.Equal(t, ua.StatusOK, r.StatusCode)
			require.Len(t, r.References, 1)
			require.Equal(t, n == refs, len(r.ContinuationPoint) == 0)
			cps = append(cps, r.ContinuationPoint)
		}
		require.Len(t, cps, 2)
	}

	// A session that ends while its request is handled leaves no point.
	_, _ = browseCP(t, svc, hdr)
	require.Equal(t, 1, svc.cps.len())
	require.NoError(t, srv.sb.Close(sess.AuthTokenID))
	srv.releaseOfEnded(sess)
	require.Equal(t, 0, svc.cps.len())
	srv.releaseOfEnded(nil)
}

func TestContinuationPointCapabilities(t *testing.T) {
	srv, err := New(WithMaxBrowseContinuationPoints(3), WithMaxQueryContinuationPoints(2))
	require.NoError(t, err)
	val := func(n uint32) any {
		return srv.Node(ua.NewNumericNodeID(0, n)).Value().Value.Value()
	}
	require.Equal(t, uint16(3), val(id.ServerServerCapabilitiesMaxBrowseContinuationPoints))
	require.Equal(t, uint16(2), val(id.ServerServerCapabilitiesMaxQueryContinuationPoints))
}

func TestContinuationPointCapabilityUInt16(t *testing.T) {
	require.Equal(t, uint16(10), continuationPointCapability(10))
	require.Equal(t, uint16(math.MaxUint16-1), continuationPointCapability(math.MaxUint16-1))
	require.Equal(t, uint16(math.MaxUint16), continuationPointCapability(math.MaxUint16))
	require.Equal(t, uint16(math.MaxUint16), continuationPointCapability(math.MaxUint16+1))
}

// denyController denies reading and browsing one node.
type denyController struct {
	DefaultAccessController
	read, browse *ua.NodeID
}

func (d denyController) CheckRead(_ context.Context, _ *Session, n *ua.NodeID) ua.StatusCode {
	if d.read != nil && n.Equal(d.read) {
		return ua.StatusBadUserAccessDenied
	}
	return ua.StatusOK
}

func (d denyController) CheckBrowse(_ context.Context, _ *Session, n *ua.NodeID) ua.StatusCode {
	if d.browse != nil && n.Equal(d.browse) {
		return ua.StatusBadUserAccessDenied
	}
	return ua.StatusOK
}

func propertyQuery(hdr *ua.RequestHeader, max uint32) *ua.QueryFirstRequest {
	return &ua.QueryFirstRequest{
		RequestHeader:       hdr,
		MaxDataSetsToReturn: max,
		NodeTypes: []*ua.NodeTypeDescription{{
			TypeDefinitionNode: ua.NewExpandedNodeID(ua.NewNumericNodeID(0, id.PropertyType), "", 0),
			DataToReturn:       []*ua.QueryDataDescription{{AttributeID: ua.AttributeIDBrowseName}},
		}},
	}
}

func TestQueryDisabledByDefault(t *testing.T) {
	srv := newTestServer()
	require.False(t, srv.cfg.query)
	svc := &QueryService{srv: srv}
	_, hdr := activatedSession(t, srv)
	_, err := svc.QueryFirst(context.Background(), nil, propertyQuery(hdr, 1), 1)
	require.Equal(t, ua.StatusBadServiceUnsupported, err)
	_, err = svc.QueryNext(context.Background(), nil, &ua.QueryNextRequest{RequestHeader: hdr, ContinuationPoint: []byte("x")}, 1)
	require.Equal(t, ua.StatusBadServiceUnsupported, err)

	on, err := newServerNoNS(WithQuery(true))
	require.NoError(t, err)
	require.True(t, on.cfg.query)
}

func TestQueryRespectsAccessControl(t *testing.T) {
	srv := newTestServer()
	srv.cfg.query = true
	svc := &QueryService{srv: srv}
	_, hdr := activatedSession(t, srv)

	resp, err := svc.QueryFirst(context.Background(), nil, propertyQuery(hdr, 0), 1)
	require.NoError(t, err)
	sets := resp.(*ua.QueryFirstResponse).QueryDataSets
	require.Greater(t, len(sets), 2)
	baseline := map[string]any{}
	var readable []*ua.NodeID
	for _, ds := range sets {
		v := ds.Values[0].Value()
		baseline[ds.NodeID.NodeID.String()] = v
		if _, st := v.(ua.StatusCode); !st {
			readable = append(readable, ds.NodeID.NodeID)
		}
	}
	require.Greater(t, len(readable), 2)
	hidden, unreadable := readable[0], readable[1]

	srv.cfg.accessController = denyController{read: unreadable, browse: hidden}
	resp, err = svc.QueryFirst(context.Background(), nil, propertyQuery(hdr, 0), 2)
	require.NoError(t, err)
	got := resp.(*ua.QueryFirstResponse).QueryDataSets
	require.Len(t, got, len(sets)-1, "a node the session may not browse is left out")
	seen := false
	for _, ds := range got {
		require.False(t, ds.NodeID.NodeID.Equal(hidden))
		if ds.NodeID.NodeID.Equal(unreadable) {
			seen = true
			require.Equal(t, ua.StatusBadUserAccessDenied, ds.Values[0].Value())
		} else {
			require.Equal(t, baseline[ds.NodeID.NodeID.String()], ds.Values[0].Value())
		}
	}
	require.True(t, seen)

	// The filter cannot read what the session may not: the attribute is
	// NULL, so an IsNull filter matches the unreadable node and not the
	// readable ones.
	q := propertyQuery(hdr, 0)
	q.Filter = &ua.ContentFilter{Elements: []*ua.ContentFilterElement{{
		FilterOperator: ua.FilterOperatorIsNull,
		FilterOperands: []*ua.ExtensionObject{ua.NewExtensionObject(&ua.AttributeOperand{AttributeID: ua.AttributeIDBrowseName})},
	}}}
	resp, err = svc.QueryFirst(context.Background(), nil, q, 3)
	require.NoError(t, err)
	got = resp.(*ua.QueryFirstResponse).QueryDataSets
	matched := map[string]bool{}
	for _, ds := range got {
		matched[ds.NodeID.NodeID.String()] = true
	}
	require.True(t, matched[unreadable.String()])
	for _, n := range readable[2:] {
		require.False(t, matched[n.String()], n.String())
	}
}

func TestQueryContinuationPointsSessionOwned(t *testing.T) {
	srv := newTestServer()
	srv.cfg.query = true
	srv.cfg.maxQueryContinuationPoints = 1
	svc := &QueryService{srv: srv}
	srv.query = svc
	sess, hdr := activatedSession(t, srv)
	_, other := activatedSession(t, srv)

	resp, err := svc.QueryFirst(context.Background(), nil, propertyQuery(hdr, 1), 1)
	require.NoError(t, err)
	cp := resp.(*ua.QueryFirstResponse).ContinuationPoint
	require.NotEmpty(t, cp)

	// A point of an earlier request makes room for the new one (Part 4
	// §7.9).
	_, err = svc.QueryFirst(context.Background(), nil, propertyQuery(hdr, 1), 2)
	require.NoError(t, err)
	_, err = svc.QueryNext(context.Background(), nil, &ua.QueryNextRequest{RequestHeader: hdr, ContinuationPoint: cp}, 3)
	require.Equal(t, ua.StatusBadContinuationPointInvalid, err)

	// QueryNext returns no more than MaxDataSetsToReturn either.
	all, err := svc.QueryFirst(context.Background(), nil, propertyQuery(hdr, 0), 4)
	require.NoError(t, err)
	n := len(all.(*ua.QueryFirstResponse).QueryDataSets)
	resp, err = svc.QueryFirst(context.Background(), nil, propertyQuery(hdr, uint32(n-2)), 5)
	require.NoError(t, err)
	next, err := svc.QueryNext(context.Background(), nil, &ua.QueryNextRequest{RequestHeader: hdr,
		ContinuationPoint: resp.(*ua.QueryFirstResponse).ContinuationPoint}, 6)
	require.NoError(t, err)
	require.Len(t, next.(*ua.QueryNextResponse).QueryDataSets, 2)
	require.Empty(t, next.(*ua.QueryNextResponse).RevisedContinuationPoint)
	resp, err = svc.QueryFirst(context.Background(), nil, propertyQuery(hdr, 1), 7)
	require.NoError(t, err)
	next, err = svc.QueryNext(context.Background(), nil, &ua.QueryNextRequest{RequestHeader: hdr,
		ContinuationPoint: resp.(*ua.QueryFirstResponse).ContinuationPoint}, 8)
	require.NoError(t, err)
	require.Len(t, next.(*ua.QueryNextResponse).QueryDataSets, 1)
	cp = next.(*ua.QueryNextResponse).RevisedContinuationPoint
	require.NotEmpty(t, cp)

	_, err = svc.QueryNext(context.Background(), nil, &ua.QueryNextRequest{RequestHeader: other, ContinuationPoint: cp}, 3)
	require.Equal(t, ua.StatusBadContinuationPointInvalid, err)

	srv.sessionRemoved(sess, SessionTimedOut)
	require.Equal(t, 0, svc.store().len())
	_, err = svc.QueryNext(context.Background(), nil, &ua.QueryNextRequest{RequestHeader: hdr, ContinuationPoint: cp}, 4)
	require.Equal(t, ua.StatusBadContinuationPointInvalid, err)
}

// TestQueryRejectsOversizedFilter: a Query ContentFilter with more than
// maxFilterElements elements is Bad_ContentFilterInvalid.
func TestQueryRejectsOversizedFilter(t *testing.T) {
	srv := newTestServer()
	big := sharedChildFilter(maxFilterElements + 1)

	svc := &QueryService{srv: srv}
	srv.cfg.query = true
	_, hdr := activatedSession(t, srv)
	q := propertyQuery(hdr, 1)
	q.Filter = big
	resp, err := svc.QueryFirst(context.Background(), nil, q, 1)
	require.NoError(t, err)
	require.Equal(t, ua.StatusBadContentFilterInvalid, resp.(*ua.QueryFirstResponse).ResponseHeader.ServiceResult)
}
