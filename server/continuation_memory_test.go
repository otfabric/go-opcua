// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"fmt"
	"reflect"
	"testing"

	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

func TestContinuationPointBytesDefaults(t *testing.T) {
	cfg := &serverConfig{}
	require.Equal(t, int64(16<<20), cfg.continuationPointBytesPerSession())
	require.Equal(t, int64(128<<20), cfg.continuationPointBytes())

	srv, err := newServerNoNS(WithMaxContinuationPointBytesPerSession(-1), WithMaxContinuationPointBytes(0))
	require.NoError(t, err)
	require.Equal(t, int64(defaultMaxContinuationPointBytesPerSession), srv.cfg.continuationPointBytesPerSession(), "a negative value selects the default")
	require.Equal(t, int64(defaultMaxContinuationPointBytes), srv.cfg.continuationPointBytes(), "zero selects the default")

	srv, err = newServerNoNS(WithMaxContinuationPointBytesPerSession(1000), WithMaxContinuationPointBytes(5000))
	require.NoError(t, err)
	require.Equal(t, int64(1000), srv.cfg.continuationPointBytesPerSession())
	require.Equal(t, int64(5000), srv.cfg.continuationPointBytes())
}

// TestContinuationPointBytes is Part 4 §7.9 for the bytes of the points of
// one store: those of earlier requests of the session make room, the oldest
// first; a new point that does not fit without them is refused and frees
// none; an operation that goes on is never refused.
func TestContinuationPointBytes(t *testing.T) {
	var freed []int
	mem := &cpMemory{}
	c := newCPStore[int]()
	c.onFree = func(n int) { freed = append(freed, n) }
	begin := func(owner string) *cpRequest[int] { return c.begin(owner, 10).bounded(mem, 100, 150) }

	q := begin("a")
	a1, ok := q.store(1, 40)
	require.True(t, ok)
	a2, ok := q.store(2, 40)
	require.True(t, ok)
	_, ok = q.store(3, 40)
	require.False(t, ok, "the points of the request itself make no room")
	require.Empty(t, freed)
	require.Equal(t, int64(80), c.bytes["a"])
	require.Equal(t, int64(80), mem.used)

	// A later request frees the oldest point for its own.
	q = begin("a")
	_, ok = q.store(3, 40)
	require.True(t, ok)
	require.Equal(t, []int{1}, freed)
	_, ok = q.take(a1)
	require.False(t, ok)

	// More than the session may hold frees nothing.
	_, ok = begin("a").store(4, 101)
	require.False(t, ok)
	require.Equal(t, []int{1}, freed)

	// All sessions together: another session cannot free those of "a".
	q = begin("b")
	b1, ok := q.store(10, 70)
	require.True(t, ok)
	require.Equal(t, int64(150), mem.used)
	_, ok = begin("b").store(11, 80)
	require.False(t, ok, "only the points of b could make room, and they do not suffice")
	b2, ok := begin("b").store(11, 70)
	require.True(t, ok, "the earlier point of b makes room")
	require.Equal(t, []int{1, 10}, freed)
	_, ok = begin("b").take(b1)
	require.False(t, ok)

	// An operation that goes on is never refused, even beyond the limits:
	// the bytes of the point it takes make room first.
	q = begin("a").bounded(mem, 10, 10)
	n, ok := q.take(a2)
	require.True(t, ok)
	require.Equal(t, 2, n)
	q.settle()
	require.Equal(t, int64(150), mem.used, "the request holds the bytes of the point it took")
	a2 = q.storeNext(2, 30)
	require.NotEmpty(t, a2)
	require.Equal(t, []int{1, 10, 3}, freed, "older points make room as far as they can")
	require.Equal(t, int64(100), mem.used)
	require.Equal(t, int64(30), c.bytes["a"])
	q.done()
	require.Equal(t, int64(100), mem.used)

	// A point taken and not continued gives its bytes back at the end of the
	// request.
	q = begin("b")
	_, ok = q.take(b2)
	require.True(t, ok)
	q.settle()
	require.Equal(t, int64(100), mem.used)
	q.done()
	require.Equal(t, int64(30), mem.used)
	require.NotContains(t, c.bytes, "b")

	// A point of a store without a common budget, taken by a request with
	// one, holds nothing of it.
	plain, _ := c.begin("a", 10).store(5, 20)
	q = begin("a")
	_, ok = q.take(plain)
	require.True(t, ok)
	q.settle()
	q.done()
	require.Equal(t, int64(30), mem.used)

	// Closing the session gives its bytes back.
	c.releaseSession("a")
	require.Zero(t, mem.used)
	require.Empty(t, c.bytes)
	require.Zero(t, c.len())
}

func TestBrowseContinuationMemory(t *testing.T) {
	name := func(s string) *ua.QualifiedName { return &ua.QualifiedName{Name: s} }
	empty := browseContinuation{}.memory()
	require.Equal(t, browseContinuationBytes, empty)
	got := browseContinuation{refs: []*ua.ReferenceDescription{
		nil,
		{},
		{BrowseName: name("abc"), DisplayName: &ua.LocalizedText{Text: "de", Locale: "f"}},
	}}.memory()
	require.Equal(t, empty+3*referenceBytes+6, got)

	require.Equal(t, queryContinuationBytes+2*queryCandidateBytes, queryContinuation{left: make([]queryCandidate, 2)}.memory())
	filter := sharedChildFilter(8)
	require.Equal(t, queryContinuationBytes+int64(valueMemory(filter, 0)), queryContinuation{filter: filter}.memory())
	require.Greater(t, valueMemory(filter, 0), 8*int(reflect.TypeFor[ua.ContentFilterElement]().Size()), "the filter counts")
}

// browseAll returns the References of browseOverflow in pages of one, from a
// Browse and BrowseNexts of hdr.
func browseAll(t *testing.T, svc *ViewService, hdr *ua.RequestHeader) []*ua.ReferenceDescription {
	t.Helper()
	resp, err := svc.Browse(context.Background(), nil, browseOverflow(hdr), 1)
	require.NoError(t, err)
	r := resp.(*ua.BrowseResponse).Results[0]
	require.Equal(t, ua.StatusOK, r.StatusCode)
	refs := r.References
	for cp := r.ContinuationPoint; len(cp) > 0; {
		next, err := svc.BrowseNext(context.Background(), nil, &ua.BrowseNextRequest{RequestHeader: hdr, ContinuationPoints: [][]byte{cp}}, 2)
		require.NoError(t, err)
		r := next.(*ua.BrowseNextResponse).Results[0]
		require.Equal(t, ua.StatusOK, r.StatusCode)
		refs = append(refs, r.References...)
		cp = r.ContinuationPoint
	}
	return refs
}

func TestBrowse_ContinuationPointBytes(t *testing.T) {
	srv := newTestServer()
	svc := &ViewService{srv: srv}
	srv.view = svc
	sess, hdr := activatedSession(t, srv)
	_, other := activatedSession(t, srv)

	// Below the limits the pages are those of one Browse without a limit.
	whole, err := svc.Browse(context.Background(), nil, &ua.BrowseRequest{RequestHeader: hdr, NodesToBrowse: browseOverflow(hdr).NodesToBrowse}, 1)
	require.NoError(t, err)
	want := whole.(*ua.BrowseResponse).Results[0].References
	require.Greater(t, len(want), 3)
	require.Equal(t, want, browseAll(t, svc, hdr))
	require.Zero(t, srv.cpMemory.used, "all points are used up")

	// The size of the first point.
	_, cp := browseCP(t, svc, hdr)
	size := svc.cps.bytes[sessionKey(sess)]
	require.Positive(t, size)
	require.Equal(t, size, srv.cpMemory.used)
	require.Equal(t, size, srv.ResourceUsage().ContinuationPointBytes)
	browseRelease(t, svc, hdr, cp)
	require.Zero(t, srv.cpMemory.used)

	// Room for one point per session: a later request frees the earlier
	// one (Part 4 §7.9).
	srv.cfg.maxContinuationPointBytesSession = int(size)
	_, cp1 := browseCP(t, svc, hdr)
	st, cp2 := browseCP(t, svc, hdr)
	require.Equal(t, ua.StatusOK, st)
	require.Equal(t, ua.StatusBadContinuationPointInvalid, browseNext(t, svc, hdr, cp1))

	// In one request the second operation has no room, the others go on.
	req := browseOverflow(hdr)
	unknown := &ua.BrowseDescription{NodeID: ua.NewNumericNodeID(0, 4711000)}
	req.NodesToBrowse = append(req.NodesToBrowse, req.NodesToBrowse[0], unknown)
	resp, err := svc.Browse(context.Background(), nil, req, 3)
	require.NoError(t, err)
	res := resp.(*ua.BrowseResponse).Results
	require.Equal(t, ua.StatusOK, res[0].StatusCode)
	require.Equal(t, ua.StatusBadNoContinuationPoints, res[1].StatusCode)
	require.Empty(t, res[1].References)
	require.Empty(t, res[1].ContinuationPoint)
	require.Equal(t, ua.StatusBadNodeIDUnknown, res[2].StatusCode)
	require.Equal(t, uint64(1), srv.ResourceUsage().Rejected[LimitContinuationPointRejected], "the refused operation is counted")
	require.Equal(t, ua.StatusBadContinuationPointInvalid, browseNext(t, svc, hdr, cp2))

	// All sessions together: the other session has no room and frees none
	// of this one.
	srv.cfg.maxContinuationPointBytesSession = 0
	srv.cfg.maxContinuationPointBytes = int(size)
	st, _ = browseCP(t, svc, other)
	require.Equal(t, ua.StatusBadNoContinuationPoints, st)

	// BrowseNext goes on beyond the limits.
	srv.cfg.maxContinuationPointBytes = 1
	resp, err = svc.BrowseNext(context.Background(), nil, &ua.BrowseNextRequest{RequestHeader: hdr, ContinuationPoints: [][]byte{res[0].ContinuationPoint}}, 4)
	require.NoError(t, err)
	r := resp.(*ua.BrowseNextResponse).Results[0]
	require.Equal(t, ua.StatusOK, r.StatusCode)
	require.Equal(t, want[1:2], r.References)
	require.NotEmpty(t, r.ContinuationPoint)
	require.Less(t, srv.cpMemory.used, size)

	srv.sessionRemoved(sess, SessionClosedByClient)
	require.Zero(t, srv.cpMemory.used)
}

func TestQuery_ContinuationPointBytes(t *testing.T) {
	srv := newTestServer()
	srv.cfg.query = true
	svc := &QueryService{srv: srv}
	srv.query = svc
	sess, hdr := activatedSession(t, srv)

	first := func(max uint32) (*ua.QueryFirstResponse, error) {
		resp, err := svc.QueryFirst(context.Background(), nil, propertyQuery(hdr, max), 1)
		if err != nil {
			return nil, err
		}
		return resp.(*ua.QueryFirstResponse), nil
	}
	all, err := first(0)
	require.NoError(t, err)
	n := len(all.QueryDataSets)
	require.Greater(t, n, 3)

	// Below the limits QueryNext returns the rest of the same result.
	resp, err := first(uint32(n - 2))
	require.NoError(t, err)
	size := svc.cps.bytes[sessionKey(sess)]
	require.Positive(t, size)
	require.Equal(t, size, srv.cpMemory.used)
	next, err := svc.QueryNext(context.Background(), nil, &ua.QueryNextRequest{RequestHeader: hdr, ContinuationPoint: resp.ContinuationPoint}, 2)
	require.NoError(t, err)
	require.Equal(t, all.QueryDataSets, append(resp.QueryDataSets, next.(*ua.QueryNextResponse).QueryDataSets...))
	require.Zero(t, srv.cpMemory.used)

	// A point that does not fit: "Not enough memory to complete the
	// operation" (Part 4 Table 178).
	srv.cfg.maxContinuationPointBytesSession = int(size) - 1
	_, err = first(uint32(n - 2))
	require.Equal(t, ua.StatusBadOutOfMemory, err)
	require.Zero(t, srv.cpMemory.used)
	require.Equal(t, uint64(1), srv.ResourceUsage().Rejected[LimitContinuationPointRejected], "the refused QueryFirst is counted")

	// QueryNext goes on beyond the limits.
	srv.cfg.maxContinuationPointBytesSession = 0
	resp, err = first(1)
	require.NoError(t, err)
	srv.cfg.maxContinuationPointBytesSession = 1
	next, err = svc.QueryNext(context.Background(), nil, &ua.QueryNextRequest{RequestHeader: hdr, ContinuationPoint: resp.ContinuationPoint}, 3)
	require.NoError(t, err)
	require.Len(t, next.(*ua.QueryNextResponse).QueryDataSets, 1)
	require.NotEmpty(t, next.(*ua.QueryNextResponse).RevisedContinuationPoint)

	// Releasing the point gives its bytes back.
	_, err = svc.QueryNext(context.Background(), nil, &ua.QueryNextRequest{RequestHeader: hdr, ContinuationPoint: next.(*ua.QueryNextResponse).RevisedContinuationPoint, ReleaseContinuationPoint: true}, 4)
	require.NoError(t, err)
	require.Zero(t, srv.cpMemory.used)
}

// TestBrowse_ContinuationPointBytesInAll: the points of a 10000-reference
// folder, each of many sessions asking for as many as it may, hold no more
// than the limit of the server.
func TestBrowse_ContinuationPointBytesInAll(t *testing.T) {
	t.Parallel()
	srv := newTestServer()
	svc := &ViewService{srv: srv}
	srv.view = svc
	node := wideFolder(srv, 10000)
	sess, hdr := activatedSession(t, srv)
	_, err := svc.Browse(context.Background(), nil, browseWide(hdr, node, 1), 1)
	require.NoError(t, err)
	size := srv.cpMemory.used
	require.Greater(t, size, 9999*referenceBytes, "the References left with their names")
	require.Less(t, size, 9999*(referenceBytes+16))
	srv.sessionRemoved(sess, SessionClosedByClient)

	srv.cfg.maxContinuationPointBytes = int(3 * size)
	points := 0
	for i := range 5 {
		sess, hdr := activatedSession(t, srv)
		sess.source = fmt.Sprint("source ", i) // the share of a source has a test of its own
		resp, err := svc.Browse(context.Background(), nil, browseWide(hdr, node, srv.cfg.browseContinuationPointLimit()), 1)
		require.NoError(t, err)
		for _, r := range resp.(*ua.BrowseResponse).Results {
			if r.StatusCode == ua.StatusOK {
				points++
				require.Len(t, r.References, 1)
			} else {
				require.Equal(t, ua.StatusBadNoContinuationPoints, r.StatusCode)
			}
		}
	}
	require.Equal(t, 3, points)
	require.Equal(t, 3, svc.store().len())
	require.LessOrEqual(t, srv.cpMemory.used, int64(srv.cfg.maxContinuationPointBytes))
}
