// SPDX-License-Identifier: MIT

package opcua_test

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
	"github.com/stretchr/testify/require"
)

// requestCounter is a ClientMetrics that counts the requests of each service.
type requestCounter struct {
	mu sync.Mutex
	n  map[string]int
}

func (r *requestCounter) OnRequest(service string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.n == nil {
		r.n = map[string]int{}
	}
	r.n[service]++
}

func (r *requestCounter) OnResponse(string, time.Duration)     {}
func (r *requestCounter) OnError(string, time.Duration, error) {}
func (r *requestCounter) OnTimeout(string, time.Duration)      {}

// take returns the number of requests of service since the last take.
func (r *requestCounter) take(service string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := r.n[service]
	delete(r.n, service)
	return n
}

// TestHonourOperationLimits: the ConformanceUnit Base Info Client Honour
// Operation Limits of OPC 10000-7, "The Client shall honour Server limits
// described in ServerCapabilites Object of Server". The server refuses a
// Read, Write, Browse or BrowseNext with more operations than its
// OperationLimits (OPC 10000-5 §6.3.11) with Bad_TooManyOperations; the
// client reads the limits and sends such a request as several, and returns
// the results in the order of the operations.
//
// MaxNodesPerRead is 2, smaller than the eleven limits the client reads, so
// the client reads MaxNodesPerRead and then the others two at a time, after
// the server refused them together.
func TestHonourOperationLimits(t *testing.T) {
	t.Parallel()
	srv, url := testutil.NewTestServer(t, server.WithOperationLimits(server.OperationalLimits{
		MaxNodesPerRead:       2,
		MaxNodesPerWrite:      2,
		MaxNodesPerBrowse:     2,
		MaxNodesPerMethodCall: 1,
	}))
	ns := server.NewNodeNameSpace(srv, "urn:test:limits")
	root, err := srv.Namespace(0)
	require.NoError(t, err)
	root.Objects().AddRef(ns.Objects(), id.HasComponent, true)
	var ids []*ua.NodeID
	for i := range 5 {
		folder := ns.AddNewVariableStringNode(fmt.Sprintf("v%d", i), int32(i))
		ns.Objects().AddRef(folder, id.HasComponent, true)
		// Two Properties each, for continuation points.
		for j := range 2 {
			p := ns.AddNewVariableStringNode(fmt.Sprintf("v%d.p%d", i, j), int32(j))
			folder.AddRef(p, id.HasProperty, true)
		}
		ids = append(ids, folder.ID())
	}

	counter := &requestCounter{}
	c := connectCovClient(t, url, opcua.WithMetrics(counter))
	ctx := context.Background()
	counter.take("Read")

	values, err := c.ReadValues(ctx, ids...)
	require.NoError(t, err)
	for i, dv := range values {
		require.Equal(t, int32(i), dv.Value.Value(), i)
	}
	require.Equal(t, 1+1+5+3, counter.take("Read"), "the limits refused together, MaxNodesPerRead, the ten others two at a time, then three Reads of at most 2")

	values, err = c.ReadValues(ctx, ids...)
	require.NoError(t, err)
	require.Len(t, values, 5)
	require.Equal(t, 3, counter.take("Read"), "the limits are read once per session")

	writes := make([]*ua.WriteValue, len(ids))
	for i, nid := range ids {
		writes[i] = &ua.WriteValue{NodeID: nid, AttributeID: ua.AttributeIDValue, Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(int32(10 + i))}}
	}
	statuses, err := c.WriteValues(ctx, writes...)
	require.NoError(t, err)
	require.Equal(t, []ua.StatusCode{ua.StatusOK, ua.StatusOK, ua.StatusOK, ua.StatusOK, ua.StatusOK}, statuses)
	require.Equal(t, 3, counter.take("Write"))
	values, err = c.ReadValues(ctx, ids...)
	require.NoError(t, err)
	for i, dv := range values {
		require.Equal(t, int32(10+i), dv.Value.Value(), i)
	}

	browse := &ua.BrowseRequest{RequestedMaxReferencesPerNode: 1}
	for _, nid := range ids {
		browse.NodesToBrowse = append(browse.NodesToBrowse, &ua.BrowseDescription{
			NodeID: nid, BrowseDirection: ua.BrowseDirectionForward,
			ReferenceTypeID: ua.NewNumericNodeID(0, id.HasProperty), ResultMask: uint32(ua.BrowseResultMaskAll),
		})
	}
	br, err := c.Browse(ctx, browse)
	require.NoError(t, err)
	require.Equal(t, 3, counter.take("Browse"))
	require.Len(t, br.Results, 5)
	var cps [][]byte
	for i, r := range br.Results {
		require.Equal(t, ua.StatusOK, r.StatusCode, i)
		require.Len(t, r.References, 1, i)
		require.Equal(t, fmt.Sprintf("v%d.p0", i), r.References[0].BrowseName.Name)
		require.NotEmpty(t, r.ContinuationPoint, i)
		cps = append(cps, r.ContinuationPoint)
	}
	next, err := c.BrowseNext(ctx, &ua.BrowseNextRequest{ContinuationPoints: cps})
	require.NoError(t, err)
	require.Equal(t, 3, counter.take("BrowseNext"))
	require.Len(t, next.Results, 5)
	for i, r := range next.Results {
		require.Equal(t, ua.StatusOK, r.StatusCode, i)
		require.Len(t, r.References, 1, i)
		require.Equal(t, fmt.Sprintf("v%d.p1", i), r.References[0].BrowseName.Name)
	}

	// Call sends one Method per request, within MaxNodesPerMethodCall 1.
	_, err = c.CallMethod(ctx, ua.NewNumericNodeID(0, id.Server), ua.NewNumericNodeID(0, id.ServerGetMonitoredItems), uint32(1))
	require.NotErrorIs(t, err, ua.StatusBadTooManyOperations)
	require.Equal(t, 1, counter.take("Call"))

	// A request of one operation does not need the limits.
	c2 := connectCovClient(t, url, opcua.WithMetrics(counter))
	counter.take("Read")
	_, err = c2.ReadValue(ctx, ids[0])
	require.NoError(t, err)
	require.Equal(t, 1, counter.take("Read"))
}

// TestHonourOperationLimits_LimitsNotReadable: a server whose OperationLimits
// cannot be read gets every request whole, and a Read of the limits that
// fails is tried again by the next request.
func TestHonourOperationLimits_LimitsNotReadable(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	limitReads := 0
	isLimit := func(rv *ua.ReadValueID) bool {
		return rv.NodeID.Namespace() == 0 && rv.NodeID.IntID() == id.ServerServerCapabilitiesOperationLimitsMaxNodesPerRead
	}
	_, url := newScriptedServer(t, map[uint16]server.Handler{
		id.ReadRequestEncodingDefaultBinary: func(_ context.Context, _ *uasc.SecureChannel, r ua.Request, _ uint32) (ua.Response, error) {
			req := r.(*ua.ReadRequest)
			if isLimit(req.NodesToRead[0]) {
				mu.Lock()
				limitReads++
				n := limitReads
				mu.Unlock()
				if n == 1 {
					return nil, ua.StatusBadInternalError
				}
				// The Properties do not exist: no limit.
				res := &ua.ReadResponse{ResponseHeader: okHeader(req)}
				for range req.NodesToRead {
					res.Results = append(res.Results, &ua.DataValue{EncodingMask: ua.DataValueStatusCode, Status: ua.StatusBadNodeIDUnknown})
				}
				return res, nil
			}
			res := &ua.ReadResponse{ResponseHeader: okHeader(req)}
			for range req.NodesToRead {
				res.Results = append(res.Results, valueDV(int32(7)))
			}
			return res, nil
		},
	}, server.WithOperationLimits(server.OperationalLimits{}))
	c := connectCovClient(t, url, opcua.SkipNamespaceUpdate())
	ctx := context.Background()
	nodes := make([]*ua.NodeID, 40)
	for i := range nodes {
		nodes[i] = ua.NewStringNodeID(1, fmt.Sprintf("n%d", i))
	}
	for range 3 {
		values, err := c.ReadValues(ctx, nodes...)
		require.NoError(t, err)
		require.Len(t, values, 40)
	}
	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, 2, limitReads, "a failed Read of the limits is tried again, a Good one is kept")
}

// TestHonourOperationLimits_Errors: a request split by the OperationLimits
// fails when one of its requests fails or is answered with another number of
// results, and a request goes whole when the limits cannot be read.
func TestHonourOperationLimits_Errors(t *testing.T) {
	t.Parallel()
	limit := func(rv *ua.ReadValueID) bool {
		if rv.NodeID.Namespace() != 0 {
			return false
		}
		switch rv.NodeID.IntID() {
		case id.ServerServerCapabilitiesOperationLimitsMaxNodesPerRead,
			id.ServerServerCapabilitiesOperationLimitsMaxNodesPerWrite,
			id.ServerServerCapabilitiesOperationLimitsMaxNodesPerBrowse:
			return true
		}
		return false
	}
	// The first operation of a request says how to answer it: "fail" with a
	// ServiceFault, "short" with one result too few.
	answer := func(first string, ops int) (int, error) {
		switch first {
		case "fail":
			return 0, ua.StatusBadInternalError
		case "short":
			return ops - 1, nil
		}
		return ops, nil
	}
	var mu sync.Mutex
	limitMode := map[string]string{}
	handlers := map[uint16]server.Handler{
		id.ReadRequestEncodingDefaultBinary: func(_ context.Context, _ *uasc.SecureChannel, r ua.Request, _ uint32) (ua.Response, error) {
			req := r.(*ua.ReadRequest)
			res := &ua.ReadResponse{ResponseHeader: okHeader(req)}
			if limit(req.NodesToRead[0]) {
				mu.Lock()
				mode := limitMode[req.RequestHeader.AuditEntryID]
				mu.Unlock()
				switch {
				case mode == "refused" && len(req.NodesToRead) > 1:
					return nil, ua.StatusBadTooManyOperations
				case mode == "refused":
					return nil, ua.StatusBadInternalError
				case mode == "short":
					return res, nil
				}
				for range req.NodesToRead {
					res.Results = append(res.Results, valueDV(uint32(2)))
				}
				return res, nil
			}
			n, err := answer(req.NodesToRead[0].NodeID.StringID(), len(req.NodesToRead))
			for range n {
				res.Results = append(res.Results, valueDV(int32(1)))
			}
			return res, err
		},
		id.WriteRequestEncodingDefaultBinary: func(_ context.Context, _ *uasc.SecureChannel, r ua.Request, _ uint32) (ua.Response, error) {
			req := r.(*ua.WriteRequest)
			res := &ua.WriteResponse{ResponseHeader: okHeader(req)}
			n, err := answer(req.NodesToWrite[0].NodeID.StringID(), len(req.NodesToWrite))
			for range n {
				res.Results = append(res.Results, ua.StatusOK)
			}
			return res, err
		},
		id.BrowseRequestEncodingDefaultBinary: func(_ context.Context, _ *uasc.SecureChannel, r ua.Request, _ uint32) (ua.Response, error) {
			req := r.(*ua.BrowseRequest)
			res := &ua.BrowseResponse{ResponseHeader: okHeader(req)}
			n, err := answer(req.NodesToBrowse[0].NodeID.StringID(), len(req.NodesToBrowse))
			for range n {
				res.Results = append(res.Results, &ua.BrowseResult{})
			}
			return res, err
		},
		id.BrowseNextRequestEncodingDefaultBinary: func(_ context.Context, _ *uasc.SecureChannel, r ua.Request, _ uint32) (ua.Response, error) {
			req := r.(*ua.BrowseNextRequest)
			res := &ua.BrowseNextResponse{ResponseHeader: okHeader(req)}
			n, err := answer(string(req.ContinuationPoints[0]), len(req.ContinuationPoints))
			for range n {
				res.Results = append(res.Results, &ua.BrowseResult{})
			}
			return res, err
		},
	}
	_, url := newScriptedServer(t, handlers, server.WithOperationLimits(server.OperationalLimits{}))
	ctx := context.Background()

	// Five operations go as two, two and one: the last request is the one
	// that fails, "fail" or "short" being the name of its operation.
	for _, last := range []string{"fail", "short"} {
		want := ua.StatusBadInternalError
		if last == "short" {
			want = ua.StatusBadUnknownResponse
		}
		t.Run(last, func(t *testing.T) {
			c := connectCovClient(t, url, opcua.SkipNamespaceUpdate())
			var reads []*ua.ReadValueID
			var writes []*ua.WriteValue
			var browses []*ua.BrowseDescription
			var cps [][]byte
			for _, n := range []string{"a", "b", "c", "d", last} {
				nid := ua.NewStringNodeID(1, n)
				reads = append(reads, &ua.ReadValueID{NodeID: nid})
				writes = append(writes, &ua.WriteValue{NodeID: nid, AttributeID: ua.AttributeIDValue, Value: valueDV(int32(1))})
				browses = append(browses, &ua.BrowseDescription{NodeID: nid})
				cps = append(cps, []byte(n))
			}
			_, err := c.Read(ctx, &ua.ReadRequest{NodesToRead: reads})
			require.ErrorIs(t, err, want, "Read")
			_, err = c.Write(ctx, &ua.WriteRequest{NodesToWrite: writes})
			require.ErrorIs(t, err, want, "Write")
			_, err = c.Browse(ctx, &ua.BrowseRequest{NodesToBrowse: browses})
			require.ErrorIs(t, err, want, "Browse")
			_, err = c.BrowseNext(ctx, &ua.BrowseNextRequest{ContinuationPoints: cps})
			require.ErrorIs(t, err, want, "BrowseNext")

			// Without the failing operation the requests are split and
			// joined.
			res, err := c.Read(ctx, &ua.ReadRequest{NodesToRead: reads[:4]})
			require.NoError(t, err)
			require.Len(t, res.Results, 4)
		})
	}

	// The limits cannot be read: refused together and then one by one, or
	// answered without results. The request goes whole, which this server
	// takes.
	for _, mode := range []string{"refused", "short"} {
		t.Run("limits "+mode, func(t *testing.T) {
			mu.Lock()
			limitMode[mode] = mode
			mu.Unlock()
			// The AuditEntryId of the requests tells the server which
			// subtest sent them.
			c := connectCovClient(t, url, opcua.SkipNamespaceUpdate())
			res, err := c.Read(opcua.WithAuditEntryID(ctx, mode), &ua.ReadRequest{NodesToRead: []*ua.ReadValueID{
				{NodeID: ua.NewStringNodeID(1, "a")}, {NodeID: ua.NewStringNodeID(1, "b")}, {NodeID: ua.NewStringNodeID(1, "c")},
			}})
			require.NoError(t, err)
			require.Len(t, res.Results, 3)
		})
	}
}
