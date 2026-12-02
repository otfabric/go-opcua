// SPDX-License-Identifier: MIT

package addrspace

import (
	"context"
	"errors"
	"testing"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// readCapability reads a UInt32 ServerCapabilities variable.
func readCapability(t *testing.T, c *opcua.Client, n uint32) uint32 {
	t.Helper()
	dvs, err := c.ReadValues(context.Background(), ua.NewNumericNodeID(0, n))
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, dvs[0].Status)
	return dvs[0].Value.Value().(uint32)
}

// readContinuationCapability reads a continuation point limit, a UInt16
// (Part 5 §6.3.2).
func readContinuationCapability(t *testing.T, c *opcua.Client, n uint32) uint16 {
	t.Helper()
	dvs, err := c.ReadValues(context.Background(), ua.NewNumericNodeID(0, n))
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, dvs[0].Status)
	return dvs[0].Value.Value().(uint16)
}

func reads(n int, node *ua.NodeID) []*ua.ReadValueID {
	out := make([]*ua.ReadValueID, n)
	for i := range out {
		out[i] = &ua.ReadValueID{NodeID: node, AttributeID: ua.AttributeIDValue}
	}
	return out
}

// TestOperationLimits_EnforcedAndAdvertised: a request with more operations
// than its OperationLimit fails as a whole with Bad_TooManyOperations (Part 4
// §7.38), and the limit is the one published in ServerCapabilities. Such a
// request goes out with Client.Send: Client.Read and Client.Browse honour the
// limits and split it.
func TestOperationLimits_EnforcedAndAdvertised(t *testing.T) {
	c, f, _, _ := setupWith(t, nil, server.WithOperationLimits(server.OperationalLimits{
		MaxNodesPerRead:   4,
		MaxNodesPerBrowse: 2,
	}))
	ctx := context.Background()

	require.Equal(t, uint32(4), readCapability(t, c, id.ServerServerCapabilitiesOperationLimitsMaxNodesPerRead))
	require.Equal(t, uint32(2), readCapability(t, c, id.ServerServerCapabilitiesOperationLimitsMaxNodesPerBrowse))
	require.Equal(t, uint32(0), readCapability(t, c, id.ServerServerCapabilitiesOperationLimitsMaxNodesPerWrite), "zero: no limit")

	resp, err := c.Read(ctx, &ua.ReadRequest{NodesToRead: reads(4, f.Int32)})
	require.NoError(t, err)
	require.Len(t, resp.Results, 4)
	raw := reads(5, f.Int32)
	for _, rv := range raw {
		rv.DataEncoding = &ua.QualifiedName{}
	}
	ignore := func(ua.Response) error { return nil }
	err = c.Send(ctx, &ua.ReadRequest{NodesToRead: raw}, ignore)
	require.True(t, errors.Is(err, ua.StatusBadTooManyOperations), "got %v", err)
	resp, err = c.Read(ctx, &ua.ReadRequest{NodesToRead: reads(5, f.Int32)})
	require.NoError(t, err, "the client sends 4 and 1")
	require.Len(t, resp.Results, 5)

	desc := &ua.BrowseDescription{NodeID: ua.NewNumericNodeID(0, id.ObjectsFolder), BrowseDirection: ua.BrowseDirectionForward,
		ReferenceTypeID: ua.NewNumericNodeID(0, id.HierarchicalReferences), IncludeSubtypes: true, ResultMask: uint32(ua.BrowseResultMaskAll)}
	err = c.Send(ctx, &ua.BrowseRequest{View: &ua.ViewDescription{ViewID: ua.NewTwoByteNodeID(0)}, NodesToBrowse: []*ua.BrowseDescription{desc, desc, desc}}, ignore)
	require.True(t, errors.Is(err, ua.StatusBadTooManyOperations), "got %v", err)
	br, err := c.Browse(ctx, &ua.BrowseRequest{NodesToBrowse: []*ua.BrowseDescription{desc, desc, desc}})
	require.NoError(t, err, "the client sends 2 and 1")
	require.Len(t, br.Results, 3)

	// The connection stays usable.
	_, err = c.Read(ctx, &ua.ReadRequest{NodesToRead: reads(1, f.Int32)})
	require.NoError(t, err)
}

// TestOperationLimits_DefaultMonitoredItemsPerCall: the default
// MaxMonitoredItemsPerCall is 32. A request with more goes out with
// Client.Send: Subscription.Monitor splits it.
func TestOperationLimits_DefaultMonitoredItemsPerCall(t *testing.T) {
	c, f, ctx := setup(t)
	require.Equal(t, uint32(32), readCapability(t, c, id.ServerServerCapabilitiesOperationLimitsMaxMonitoredItemsPerCall))
	sub, err := c.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: fastInterval}, make(chan *opcua.PublishNotificationData, 64))
	require.NoError(t, err)
	reqs := make([]*ua.MonitoredItemCreateRequest, 33)
	for i := range reqs {
		reqs[i] = opcua.NewMonitoredItemCreateRequestWithDefaults(f.Int32, ua.AttributeIDValue, uint32(i))
	}
	err = c.Send(ctx, &ua.CreateMonitoredItemsRequest{
		SubscriptionID: sub.SubscriptionID, TimestampsToReturn: ua.TimestampsToReturnNeither, ItemsToCreate: reqs,
	}, func(ua.Response) error { return nil })
	require.True(t, errors.Is(err, ua.StatusBadTooManyOperations), "got %v", err)
	for _, n := range []int{32, 33} {
		resp, err := sub.Monitor(ctx, ua.TimestampsToReturnNeither, reqs[:n]...)
		require.NoError(t, err)
		require.Len(t, resp.Results, n)
	}
}

// TestOperationLimits_SubscriptionIDs: the services that take SubscriptionIds
// take as many as there may be subscriptions (Part 4 Tables 87, 95 and 98).
func TestOperationLimits_SubscriptionIDs(t *testing.T) {
	c, _, _, _ := setupWith(t, nil, server.WithMaxSubscriptions(1500))
	ctx := context.Background()
	ids := make([]uint32, 1501)
	for name, send := range map[string]func(ids []uint32) error{
		"SetPublishingMode": func(ids []uint32) error {
			_, err := c.SetPublishingMode(ctx, true, ids...)
			return err
		},
		"TransferSubscriptions": func(ids []uint32) error {
			_, err := c.TransferSubscriptions(ctx, ids, false)
			return err
		},
		"DeleteSubscriptions": func(ids []uint32) error {
			return c.Send(ctx, &ua.DeleteSubscriptionsRequest{SubscriptionIDs: ids}, func(ua.Response) error { return nil })
		},
	} {
		require.NoError(t, send(ids[:1500]), name)
		require.ErrorIs(t, send(ids), ua.StatusBadTooManyOperations, name)
	}
}

// TestMonitoredItemLimits: CreateMonitoredItems answers
// Bad_TooManyMonitoredItems for the items beyond a limit (Part 4 §5.13.2).
func TestMonitoredItemLimits(t *testing.T) {
	c, f, _, _ := setupWith(t, nil,
		server.WithMaxMonitoredItemsPerSubscription(3),
		server.WithMaxMonitoredItemsPerSession(4),
		server.WithMaxMonitoredItems(100))
	ctx := context.Background()
	require.Equal(t, uint32(3), readCapability(t, c, id.ServerServerCapabilitiesMaxMonitoredItemsPerSubscription))
	require.Equal(t, uint32(100), readCapability(t, c, id.ServerServerCapabilitiesMaxMonitoredItems))

	create := func(sub *opcua.Subscription, n int) []ua.StatusCode {
		reqs := make([]*ua.MonitoredItemCreateRequest, n)
		for i := range reqs {
			reqs[i] = opcua.NewMonitoredItemCreateRequestWithDefaults(f.Int32, ua.AttributeIDValue, uint32(i))
		}
		resp, err := sub.Monitor(ctx, ua.TimestampsToReturnNeither, reqs...)
		require.NoError(t, err)
		out := make([]ua.StatusCode, n)
		for i, r := range resp.Results {
			out[i] = r.StatusCode
		}
		return out
	}
	sub1, err := c.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: fastInterval}, make(chan *opcua.PublishNotificationData, 16))
	require.NoError(t, err)
	sub2, err := c.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: fastInterval}, make(chan *opcua.PublishNotificationData, 16))
	require.NoError(t, err)

	require.Equal(t, []ua.StatusCode{ua.StatusOK, ua.StatusOK, ua.StatusOK, ua.StatusBadTooManyMonitoredItems}, create(sub1, 4))
	require.Equal(t, []ua.StatusCode{ua.StatusOK, ua.StatusBadTooManyMonitoredItems}, create(sub2, 2), "the session limit")
}

// TestBrowseContinuationPoints_SessionBound: Browse continuation points are
// limited per session, those of earlier requests make room for new ones, and
// they belong to their session (Part 4 §7.9).
func TestBrowseContinuationPoints_SessionBound(t *testing.T) {
	c, _, _, url := setupWith(t, nil, server.WithMaxBrowseContinuationPoints(1))
	other := testutil.NewTestClient(t, url)
	ctx := context.Background()
	require.Equal(t, uint16(1), readContinuationCapability(t, c, id.ServerServerCapabilitiesMaxBrowseContinuationPoints))

	browse := func(c *opcua.Client) *ua.BrowseResult {
		resp, err := c.Browse(ctx, &ua.BrowseRequest{
			RequestedMaxReferencesPerNode: 1,
			NodesToBrowse: []*ua.BrowseDescription{{NodeID: ua.NewNumericNodeID(0, id.Server), BrowseDirection: ua.BrowseDirectionForward,
				ReferenceTypeID: ua.NewNumericNodeID(0, id.HierarchicalReferences), IncludeSubtypes: true, ResultMask: uint32(ua.BrowseResultMaskAll)}},
		})
		require.NoError(t, err)
		return resp.Results[0]
	}
	first := browse(c)
	require.Equal(t, ua.StatusOK, first.StatusCode)
	require.NotEmpty(t, first.ContinuationPoint)
	// A point of an earlier request makes room for a new one; a request
	// that needs more than the maximum is Bad_NoContinuationPoints.
	earlier := first
	first = browse(c)
	require.Equal(t, ua.StatusOK, first.StatusCode)
	freed, err := c.BrowseNext(ctx, &ua.BrowseNextRequest{ContinuationPoints: [][]byte{earlier.ContinuationPoint}})
	require.NoError(t, err)
	require.Equal(t, ua.StatusBadContinuationPointInvalid, freed.Results[0].StatusCode)

	next := func(c *opcua.Client) ua.StatusCode {
		resp, err := c.BrowseNext(ctx, &ua.BrowseNextRequest{ContinuationPoints: [][]byte{first.ContinuationPoint}})
		require.NoError(t, err)
		return resp.Results[0].StatusCode
	}
	require.Equal(t, ua.StatusBadContinuationPointInvalid, next(other))
	require.Equal(t, ua.StatusOK, next(c))
	require.Equal(t, ua.StatusOK, browse(c).StatusCode, "a used point frees its place")
}

// TestQuery_ContinuationPointsSessionBound: QueryFirst continuation points
// are limited per session and belong to their session.
func TestQuery_ContinuationPointsSessionBound(t *testing.T) {
	c, f, _, url := setupWith(t, nil, server.WithQuery(true), server.WithMaxQueryContinuationPoints(1))
	other := testutil.NewTestClient(t, url)
	ctx := context.Background()
	require.Equal(t, uint16(1), readContinuationCapability(t, c, id.ServerServerCapabilitiesMaxQueryContinuationPoints))

	resp, err := queryByType(ctx, c, f.CustomVarType, true, nil, 1)
	require.NoError(t, err)
	require.NotEmpty(t, resp.ContinuationPoint)
	earlier := resp.ContinuationPoint
	resp, err = queryByType(ctx, c, f.CustomVarType, true, nil, 1)
	require.NoError(t, err)
	_, err = c.QueryNext(ctx, &ua.QueryNextRequest{ContinuationPoint: earlier})
	require.True(t, errors.Is(err, ua.StatusBadContinuationPointInvalid), "got %v", err)

	_, err = other.QueryNext(ctx, &ua.QueryNextRequest{ContinuationPoint: resp.ContinuationPoint})
	require.True(t, errors.Is(err, ua.StatusBadContinuationPointInvalid), "got %v", err)
	next, err := c.QueryNext(ctx, &ua.QueryNextRequest{ContinuationPoint: resp.ContinuationPoint})
	require.NoError(t, err)
	require.NotEmpty(t, next.QueryDataSets)
}

// TestQuery_DisabledByDefault: without server.WithQuery the Query service
// set is not served.
func TestQuery_DisabledByDefault(t *testing.T) {
	c, f, ctx := setup(t)
	_, err := queryByType(ctx, c, f.CustomVarType, true, nil, 0)
	require.True(t, errors.Is(err, ua.StatusBadServiceUnsupported), "got %v", err)
}

// TestServerCapabilities_Mandatory: a client reads every Mandatory
// Property of the ServerCapabilities with its DataType (Part 5 §6.3.2):
// the ServerProfileArray and LocaleIdArray of the options,
// MinSupportedSampleRate 0, the continuation point limits as UInt16 and
// no SoftwareCertificates.
func TestServerCapabilities_Mandatory(t *testing.T) {
	const profile = "http://opcfoundation.org/UA-Profile/Server/MicroEmbeddedDevice2017"
	c, _, _, _ := setupWith(t, nil, server.WithServerProfiles(profile), server.WithLocaleIDs("en", "de"))
	nodes := []uint32{
		id.ServerServerCapabilitiesServerProfileArray,
		id.ServerServerCapabilitiesLocaleIDArray,
		id.ServerServerCapabilitiesMinSupportedSampleRate,
		id.ServerServerCapabilitiesMaxBrowseContinuationPoints,
		id.ServerServerCapabilitiesMaxQueryContinuationPoints,
		id.ServerServerCapabilitiesMaxHistoryContinuationPoints,
		id.ServerServerCapabilitiesSoftwareCertificates,
	}
	ids := make([]*ua.NodeID, len(nodes))
	for i, n := range nodes {
		ids[i] = ua.NewNumericNodeID(0, n)
	}
	dvs, err := c.ReadValues(context.Background(), ids...)
	require.NoError(t, err)
	for i, dv := range dvs {
		require.Equal(t, ua.StatusOK, dv.Status, "node %d", nodes[i])
	}
	require.Equal(t, []string{profile}, dvs[0].Value.Value())
	require.Equal(t, []string{"en", "de"}, dvs[1].Value.Value())
	require.Equal(t, float64(0), dvs[2].Value.Value())
	require.Equal(t, uint16(10), dvs[3].Value.Value())
	require.Equal(t, uint16(5), dvs[4].Value.Value())
	require.Equal(t, uint16(100), dvs[5].Value.Value())
	require.Equal(t, ua.TypeIDExtensionObject, dvs[6].Value.Type())
	require.Equal(t, int32(0), dvs[6].Value.ArrayLength())
}

// TestServerCapabilities_ConformanceUnits: a client reads the Optional
// ConformanceUnits Property as a QualifiedName array (Part 5 §6.3.2): the
// units the server evidences and its configuration provides, or those of
// WithConformanceUnits.
func TestServerCapabilities_ConformanceUnits(t *testing.T) {
	node := ua.NewNumericNodeID(0, id.ServerServerCapabilitiesConformanceUnits)
	read := func(opts ...server.Option) []string {
		c, _, _, _ := setupWith(t, nil, opts...)
		dv, err := c.ReadValue(context.Background(), node)
		require.NoError(t, err)
		require.Equal(t, ua.StatusOK, dv.Status)
		require.Equal(t, ua.TypeIDQualifiedName, dv.Value.Type())
		names := []string{}
		if dv.Value.ArrayLength() > 0 {
			for _, u := range dv.Value.Value().([]*ua.QualifiedName) {
				require.Zero(t, u.NamespaceIndex)
				names = append(names, u.Name)
			}
		}
		return names
	}
	units := read(server.WithMaxSessions(1))
	require.Contains(t, units, "View Basic 2")
	require.Contains(t, units, "Monitor Items 2")
	require.NotContains(t, units, "Session Multiple", "one Session only")
	require.Equal(t, []string{"View Basic 2"}, read(server.WithConformanceUnits(&ua.QualifiedName{Name: "View Basic 2"})))
	require.Empty(t, read(server.WithConformanceUnits()))
}

// TestBrowseContinuationPoints_MemoryBound: a Browse whose continuation point
// does not fit the memory limits is Bad_NoContinuationPoints, "all
// continuation points have been allocated" (Part 4 Table 179), and a Browse
// that needs no point is answered as before.
func TestBrowseContinuationPoints_MemoryBound(t *testing.T) {
	for name, opt := range map[string]server.Option{
		"per session": server.WithMaxContinuationPointBytesPerSession(1),
		"in all":      server.WithMaxContinuationPointBytes(1),
	} {
		t.Run(name, func(t *testing.T) {
			c, _, _, _ := setupWith(t, nil, opt)
			browse := func(max uint32) *ua.BrowseResult {
				resp, err := c.Browse(context.Background(), &ua.BrowseRequest{
					RequestedMaxReferencesPerNode: max,
					NodesToBrowse: []*ua.BrowseDescription{{NodeID: ua.NewNumericNodeID(0, id.Server), BrowseDirection: ua.BrowseDirectionForward,
						ReferenceTypeID: ua.NewNumericNodeID(0, id.HierarchicalReferences), IncludeSubtypes: true, ResultMask: uint32(ua.BrowseResultMaskAll)}},
				})
				require.NoError(t, err)
				return resp.Results[0]
			}
			paged := browse(1)
			require.Equal(t, ua.StatusBadNoContinuationPoints, paged.StatusCode)
			require.Empty(t, paged.ContinuationPoint)
			whole := browse(0)
			require.Equal(t, ua.StatusOK, whole.StatusCode)
			require.Greater(t, len(whole.References), 1)
		})
	}
}
