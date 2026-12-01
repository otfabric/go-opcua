// SPDX-License-Identifier: MIT

package addrspace

import (
	"context"
	"testing"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/conformkit"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// setupQuery is setup with the Query service set enabled (server.WithQuery).
func setupQuery(t *testing.T) (*opcua.Client, *testutil.Fixture, context.Context) {
	t.Helper()
	srv, url := conformkit.NewServer(t, server.WithQuery(true))
	f := testutil.AddFixture(t, srv)
	return testutil.NewTestClient(t, url), f, context.Background()
}

// queryByType issues a QueryFirst for the given type, optionally including
// subtypes, returning the Value attribute of every matching node.
func queryByType(ctx context.Context, c *opcua.Client, typeID *ua.NodeID, subtypes bool, filter *ua.ContentFilter, max uint32) (*ua.QueryFirstResponse, error) {
	return c.QueryFirst(ctx, &ua.QueryFirstRequest{
		NodeTypes: []*ua.NodeTypeDescription{
			{
				TypeDefinitionNode: ua.NewExpandedNodeID(typeID, "", 0),
				IncludeSubTypes:    subtypes,
				DataToReturn: []*ua.QueryDataDescription{
					{AttributeID: ua.AttributeIDValue},
				},
			},
		},
		Filter:              filter,
		MaxDataSetsToReturn: max,
	})
}

func TestQuery_ByType(t *testing.T) {
	c, f, ctx := setupQuery(t)

	resp, err := queryByType(ctx, c, f.CustomVarType, false, nil, 0)
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, resp.ResponseHeader.ServiceResult)
	require.Len(t, resp.QueryDataSets, 2, "exact type match should return CustomVarA and CustomVarB")

	values := map[int32]bool{}
	for _, ds := range resp.QueryDataSets {
		require.Len(t, ds.Values, 1)
		v, ok := ds.Values[0].Value().(int32)
		require.True(t, ok)
		values[v] = true
	}
	require.True(t, values[10])
	require.True(t, values[20])
}

func TestQuery_IncludeSubTypes(t *testing.T) {
	c, f, ctx := setupQuery(t)

	without, err := queryByType(ctx, c, f.CustomVarType, false, nil, 0)
	require.NoError(t, err)
	require.Len(t, without.QueryDataSets, 2)

	with, err := queryByType(ctx, c, f.CustomVarType, true, nil, 0)
	require.NoError(t, err)
	require.Len(t, with.QueryDataSets, 3, "subtype match should also return CustomSubVar")
}

func TestQuery_Filter(t *testing.T) {
	c, f, ctx := setupQuery(t)

	// WHERE Value == 30 -> only CustomSubVar matches.
	filter := &ua.ContentFilter{
		Elements: []*ua.ContentFilterElement{
			{
				FilterOperator: ua.FilterOperatorEquals,
				FilterOperands: []*ua.ExtensionObject{
					attributeOperand(ua.AttributeIDValue),
					literalOperand(ua.MustVariant(int32(30))),
				},
			},
		},
	}

	resp, err := queryByType(ctx, c, f.CustomVarType, true, filter, 0)
	require.NoError(t, err)
	require.Len(t, resp.QueryDataSets, 1)
	require.Equal(t, int32(30), resp.QueryDataSets[0].Values[0].Value())
}

func TestQuery_FilterGreaterThan(t *testing.T) {
	c, f, ctx := setupQuery(t)

	// WHERE Value > 15 -> CustomVarB (20) and CustomSubVar (30).
	filter := &ua.ContentFilter{
		Elements: []*ua.ContentFilterElement{
			{
				FilterOperator: ua.FilterOperatorGreaterThan,
				FilterOperands: []*ua.ExtensionObject{
					attributeOperand(ua.AttributeIDValue),
					literalOperand(ua.MustVariant(int32(15))),
				},
			},
		},
	}

	resp, err := queryByType(ctx, c, f.CustomVarType, true, filter, 0)
	require.NoError(t, err)
	require.Len(t, resp.QueryDataSets, 2)
}

func TestQuery_DataToReturn_MultipleAttributes(t *testing.T) {
	c, f, ctx := setupQuery(t)

	resp, err := c.QueryFirst(ctx, &ua.QueryFirstRequest{
		NodeTypes: []*ua.NodeTypeDescription{
			{
				TypeDefinitionNode: ua.NewExpandedNodeID(f.CustomVarType, "", 0),
				DataToReturn: []*ua.QueryDataDescription{
					{AttributeID: ua.AttributeIDValue},
					{AttributeID: ua.AttributeIDBrowseName},
				},
			},
		},
	})
	require.NoError(t, err)
	require.Len(t, resp.QueryDataSets, 2)
	for _, ds := range resp.QueryDataSets {
		require.Len(t, ds.Values, 2)
		_, ok := ds.Values[0].Value().(int32)
		require.True(t, ok, "first value should be the Value attribute")
		qn, ok := ds.Values[1].Value().(*ua.QualifiedName)
		require.True(t, ok, "second value should be the BrowseName attribute")
		require.Contains(t, qn.Name, "CustomVar")
	}
}

func TestQuery_Pagination(t *testing.T) {
	c, f, ctx := setupQuery(t)

	first, err := queryByType(ctx, c, f.CustomVarType, true, nil, 1)
	require.NoError(t, err)
	require.Len(t, first.QueryDataSets, 1)
	require.NotEmpty(t, first.ContinuationPoint, "overflow must produce a continuation point")

	next, err := c.QueryNext(ctx, &ua.QueryNextRequest{
		ContinuationPoint: first.ContinuationPoint,
	})
	require.NoError(t, err)
	// QueryNext returns no more than MaxDataSetsToReturn either (OPC 10000-4
	// §7.9).
	require.Len(t, next.QueryDataSets, 1)
	last, err := c.QueryNext(ctx, &ua.QueryNextRequest{ContinuationPoint: next.RevisedContinuationPoint})
	require.NoError(t, err)
	require.Len(t, last.QueryDataSets, 1)
	require.Empty(t, last.RevisedContinuationPoint)

	// The continuation point is retired after use.
	_, err = c.QueryNext(ctx, &ua.QueryNextRequest{
		ContinuationPoint: first.ContinuationPoint,
	})
	require.Error(t, err)
}

// TestQuery_LargeValues: the server returns no more QueryDataSets in a response
// than have about 1 MiB of values, whatever the client asks for.
func TestQuery_LargeValues(t *testing.T) {
	c, f, ctx := setupQuery(t)
	typ := f.Srv.Node(f.CustomVarType)
	for _, name := range []string{"LargeA", "LargeB", "LargeC"} {
		f.NS.AddNewVariableStringNode(name, make([]byte, 1<<20)).AddRef(typ, id.HasTypeDefinition, true)
	}

	resp, err := queryByType(ctx, c, f.CustomVarType, false, nil, 0)
	require.NoError(t, err)
	sets, cp := resp.QueryDataSets, resp.ContinuationPoint
	require.Len(t, sets, 3, "CustomVarA, CustomVarB and the first large one")
	for range 2 {
		require.NotEmpty(t, cp)
		next, err := c.QueryNext(ctx, &ua.QueryNextRequest{ContinuationPoint: cp})
		require.NoError(t, err)
		require.Len(t, next.QueryDataSets, 1)
		require.Len(t, next.QueryDataSets[0].Values[0].Value(), 1<<20)
		cp = next.RevisedContinuationPoint
	}
	require.Empty(t, cp)
}

func TestQuery_ReleaseContinuationPoint(t *testing.T) {
	c, f, ctx := setupQuery(t)

	first, err := queryByType(ctx, c, f.CustomVarType, true, nil, 1)
	require.NoError(t, err)
	require.NotEmpty(t, first.ContinuationPoint)

	released, err := c.QueryNext(ctx, &ua.QueryNextRequest{
		ReleaseContinuationPoint: true,
		ContinuationPoint:        first.ContinuationPoint,
	})
	require.NoError(t, err)
	require.Empty(t, released.QueryDataSets)

	// After release the token is gone.
	_, err = c.QueryNext(ctx, &ua.QueryNextRequest{
		ContinuationPoint: first.ContinuationPoint,
	})
	require.Error(t, err)
}

// TestQuery_Errors exercises the fault paths. All subtests share one client:
// an operation-level ServiceFault must not tear down the connection, so the
// subsequent calls on the same client keep working.
func TestQuery_Errors(t *testing.T) {
	c, f, ctx := setupQuery(t)

	t.Run("empty node types", func(t *testing.T) {
		_, err := c.QueryFirst(ctx, &ua.QueryFirstRequest{})
		require.Error(t, err)
	})

	t.Run("too many node types, or data", func(t *testing.T) {
		query := func(types, data int) error {
			req := &ua.QueryFirstRequest{}
			for range types {
				req.NodeTypes = append(req.NodeTypes, &ua.NodeTypeDescription{
					TypeDefinitionNode: ua.NewExpandedNodeID(f.CustomVarType, "", 0),
				})
			}
			for range data {
				req.NodeTypes[0].DataToReturn = append(req.NodeTypes[0].DataToReturn,
					&ua.QueryDataDescription{AttributeID: ua.AttributeIDValue})
			}
			_, err := c.QueryFirst(ctx, req)
			return err
		}
		require.NoError(t, query(100, 1000))
		require.ErrorIs(t, query(101, 0), ua.StatusBadTooManyOperations)
		require.ErrorIs(t, query(1, 1001), ua.StatusBadTooManyOperations)
	})

	t.Run("null type definition", func(t *testing.T) {
		// A null TypeDefinition is reported per-NodeType in ParsingResults; the
		// overall service call still succeeds and returns no data sets.
		resp, err := c.QueryFirst(ctx, &ua.QueryFirstRequest{
			NodeTypes: []*ua.NodeTypeDescription{
				{TypeDefinitionNode: ua.NewTwoByteExpandedNodeID(0)},
			},
		})
		require.NoError(t, err)
		require.Empty(t, resp.QueryDataSets)
		require.Len(t, resp.ParsingResults, 1)
		require.Equal(t, ua.StatusBadTypeDefinitionInvalid, resp.ParsingResults[0].StatusCode)
	})

	t.Run("type definition that is no type", func(t *testing.T) {
		// Part 4 Annex B.2.3: a NodeId that does not reference an ObjectType or
		// VariableType, unknown or of another NodeClass.
		for _, nid := range []*ua.NodeID{ua.NewNumericNodeID(0, 999999), ua.NewNumericNodeID(0, id.ObjectsFolder)} {
			resp, err := c.QueryFirst(ctx, &ua.QueryFirstRequest{
				NodeTypes: []*ua.NodeTypeDescription{{TypeDefinitionNode: ua.NewExpandedNodeID(nid, "", 0)}},
			})
			require.NoError(t, err)
			require.Empty(t, resp.QueryDataSets)
			require.Len(t, resp.ParsingResults, 1)
			require.Equal(t, ua.StatusBadTypeDefinitionInvalid, resp.ParsingResults[0].StatusCode, "%s", nid)
		}
	})

	t.Run("invalid filter operator", func(t *testing.T) {
		_, err := c.QueryFirst(ctx, &ua.QueryFirstRequest{
			NodeTypes: []*ua.NodeTypeDescription{
				{TypeDefinitionNode: ua.NewExpandedNodeID(f.CustomVarType, "", 0)},
			},
			Filter: &ua.ContentFilter{
				Elements: []*ua.ContentFilterElement{
					{FilterOperator: ua.FilterOperator(99)},
				},
			},
		})
		require.Error(t, err)
	})

	t.Run("unknown continuation point", func(t *testing.T) {
		_, err := c.QueryNext(ctx, &ua.QueryNextRequest{
			ContinuationPoint: []byte("does-not-exist"),
		})
		require.Error(t, err)
	})

	t.Run("unknown view", func(t *testing.T) {
		_, err := c.QueryFirst(ctx, &ua.QueryFirstRequest{
			View: &ua.ViewDescription{ViewID: ua.NewNumericNodeID(0, 9999)},
			NodeTypes: []*ua.NodeTypeDescription{
				{TypeDefinitionNode: ua.NewExpandedNodeID(f.CustomVarType, "", 0)},
			},
		})
		require.Error(t, err)
	})

	// The connection survived every fault above.
	t.Run("connection still usable", func(t *testing.T) {
		resp, err := queryByType(ctx, c, f.CustomVarType, false, nil, 0)
		require.NoError(t, err)
		require.Len(t, resp.QueryDataSets, 2)
	})
}

// --- operand builders -----------------------------------------------------

func attributeOperand(attr ua.AttributeID) *ua.ExtensionObject {
	return &ua.ExtensionObject{
		EncodingMask: ua.ExtensionObjectBinary,
		TypeID:       ua.NewNumericExpandedNodeID(0, id.AttributeOperandEncodingDefaultBinary),
		Value: ua.AttributeOperand{
			NodeID:      ua.NewTwoByteNodeID(0),
			AttributeID: attr,
		},
	}
}
