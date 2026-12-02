// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"testing"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/server/attrs"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

func TestQueryService_EmptyNodeTypes(t *testing.T) {
	srv := newTestServer()
	srv.cfg.query = true
	svc := &QueryService{srv: srv, cps: newCPStore[queryContinuation]()}

	_, err := svc.QueryFirst(context.Background(), nil, &ua.QueryFirstRequest{
		RequestHeader: reqHeader(),
	}, 1)
	require.Equal(t, ua.StatusBadNothingToDo, err)
}

func TestQueryService_UnknownView(t *testing.T) {
	srv := newTestServer()
	srv.cfg.query = true
	svc := &QueryService{srv: srv, cps: newCPStore[queryContinuation]()}

	_, err := svc.QueryFirst(context.Background(), nil, &ua.QueryFirstRequest{
		RequestHeader: reqHeader(),
		View:          &ua.ViewDescription{ViewID: ua.NewNumericNodeID(0, 9999)},
		NodeTypes: []*ua.NodeTypeDescription{{
			TypeDefinitionNode: ua.NewExpandedNodeID(ua.NewNumericNodeID(0, 63), "", 0),
		}},
	}, 1)
	require.Equal(t, ua.StatusBadViewIDUnknown, err)
}

func TestQueryService_InvalidFilter(t *testing.T) {
	srv := newTestServer()
	srv.cfg.query = true
	svc := &QueryService{srv: srv, cps: newCPStore[queryContinuation]()}

	resp, err := svc.QueryFirst(context.Background(), nil, &ua.QueryFirstRequest{
		RequestHeader: reqHeader(),
		NodeTypes: []*ua.NodeTypeDescription{{
			TypeDefinitionNode: ua.NewExpandedNodeID(ua.NewNumericNodeID(0, 63), "", 0),
		}},
		Filter: &ua.ContentFilter{
			Elements: []*ua.ContentFilterElement{{FilterOperator: ua.FilterOperator(99)}},
		},
	}, 1)
	require.NoError(t, err)
	qf := resp.(*ua.QueryFirstResponse)
	require.Equal(t, ua.StatusBadContentFilterInvalid, qf.ResponseHeader.ServiceResult)
}

func TestQueryService_QueryNextUnknownToken(t *testing.T) {
	srv := newTestServer()
	srv.cfg.query = true
	svc := &QueryService{srv: srv, cps: newCPStore[queryContinuation]()}

	_, err := svc.QueryNext(context.Background(), nil, &ua.QueryNextRequest{
		RequestHeader:     reqHeader(),
		ContinuationPoint: []byte("missing"),
	}, 1)
	require.Equal(t, ua.StatusBadContinuationPointInvalid, err)
}

func TestQueryService_ScanFindsNodes(t *testing.T) {
	srv := newTestServer()
	srv.cfg.query = true
	svc := &QueryService{srv: srv, cps: newCPStore[queryContinuation]()}

	// Query for PropertyType (id=68) — a leaf type in ns-0 with no subtypes.
	// Limiting MaxDataSetsToReturn avoids walking the entire address space.
	resp, err := svc.QueryFirst(context.Background(), nil, &ua.QueryFirstRequest{
		RequestHeader:       reqHeader(),
		MaxDataSetsToReturn: 5,
		NodeTypes: []*ua.NodeTypeDescription{{
			TypeDefinitionNode: ua.NewExpandedNodeID(ua.NewNumericNodeID(0, 68), "", 0),
			IncludeSubTypes:    false,
		}},
	}, 1)
	require.NoError(t, err)
	qfr := resp.(*ua.QueryFirstResponse)
	// ns-0 has many Property nodes; at least one should be returned.
	require.NotEmpty(t, qfr.QueryDataSets)
}

func TestQueryService_ContinuationPoint(t *testing.T) {
	srv := newTestServer()
	srv.cfg.query = true
	svc := &QueryService{srv: srv, cps: newCPStore[queryContinuation]()}

	// Limit to 1 result so we get a continuation point.
	// Use PropertyType (id=68, leaf type) with no subtype expansion to keep it fast.
	resp, err := svc.QueryFirst(context.Background(), nil, &ua.QueryFirstRequest{
		RequestHeader:       reqHeader(),
		MaxDataSetsToReturn: 1,
		NodeTypes: []*ua.NodeTypeDescription{{
			TypeDefinitionNode: ua.NewExpandedNodeID(ua.NewNumericNodeID(0, 68), "", 0),
			IncludeSubTypes:    false,
		}},
	}, 1)
	require.NoError(t, err)
	qfr := resp.(*ua.QueryFirstResponse)
	require.Len(t, qfr.QueryDataSets, 1)
	// Continuation point should be set.
	require.NotEmpty(t, qfr.ContinuationPoint)

	// Retrieve the next page.
	resp2, err := svc.QueryNext(context.Background(), nil, &ua.QueryNextRequest{
		RequestHeader:     reqHeader(),
		ContinuationPoint: qfr.ContinuationPoint,
	}, 2)
	require.NoError(t, err)
	qnr := resp2.(*ua.QueryNextResponse)
	require.NotEmpty(t, qnr.QueryDataSets)
}

// TestQueryService_DataSetBounds: the values of a QueryDataSet have a limit, and
// the paths to those of a response another one.
func TestQueryService_DataSetBounds(t *testing.T) {
	srv := newTestServer()
	svc := &QueryService{srv: srv, cps: newCPStore[queryContinuation]()}
	ns := NewNodeNameSpace(srv, "http://example.com/query")
	large := ns.AddNewVariableStringNode("large", make([]byte, 6<<20))
	child := ns.AddNewVariableStringNode("child", int32(7))
	large.AddRef(child, id.HasComponent, true)
	td := ua.NewNumericNodeID(0, id.BaseDataVariableType)
	value := &ua.QueryDataDescription{AttributeID: ua.AttributeIDValue}

	scope := srv.queryScope(context.Background(), nil, nil)
	set, size := svc.buildDataSet(scope, large, td, &ua.NodeTypeDescription{DataToReturn: []*ua.QueryDataDescription{value, value, value, value}})
	require.Len(t, set.Values[1].Value(), 6<<20)
	require.Equal(t, ua.StatusBadResponseTooLarge, set.Values[2].Value())
	require.Equal(t, ua.StatusBadResponseTooLarge, set.Values[3].Value())
	require.Equal(t, 12<<20+5*queryValueBytes, size)

	path := &ua.QueryDataDescription{AttributeID: ua.AttributeIDValue, RelativePath: &ua.RelativePath{Elements: []*ua.RelativePathElement{{
		ReferenceTypeID: ua.NewNumericNodeID(0, id.HasComponent), TargetName: child.BrowseName(),
	}}}}
	none := &ua.QueryDataDescription{AttributeID: ua.AttributeIDValue, RelativePath: &ua.RelativePath{Elements: []*ua.RelativePathElement{{
		TargetName: attrs.BrowseName("none"),
	}}}}
	ntd := &ua.NodeTypeDescription{DataToReturn: []*ua.QueryDataDescription{none, path, path}}
	scope = srv.queryScope(context.Background(), nil, nil)
	set, _ = svc.buildDataSet(scope, large, td, ntd)
	require.Nil(t, set.Values[0].Value())
	require.Equal(t, int32(7), set.Values[1].Value())
	require.Less(t, scope.references, maxQueryPageReferences)

	scope.references = (maxQueryPageReferences - scope.references) / 2
	cont := queryContinuation{filter: &ua.ContentFilter{}, left: []queryCandidate{{node: large, td: td, ntd: ntd}, {node: large, td: td, ntd: ntd}}}
	cp, sets, ok := svc.page(scope, svc.begin(nil), cont, false)
	require.True(t, ok)
	require.Len(t, sets, 1)
	require.NotEmpty(t, cp)
	require.Equal(t, int32(7), sets[0].Values[1].Value())
	require.Equal(t, ua.StatusBadQueryTooComplex, sets[0].Values[2].Value())

	// One path alone can be too long.
	for range maxPathReferences {
		large.refs = append(large.refs, large.refs[len(large.refs)-1])
	}
	set, _ = svc.buildDataSet(srv.queryScope(context.Background(), nil, nil), large, td, ntd)
	require.Equal(t, ua.StatusBadQueryTooComplex, set.Values[1].Value())
}
