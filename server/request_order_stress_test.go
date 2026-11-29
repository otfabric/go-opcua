// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// TestSessionMultipleServices: several Sessions use the services at the same
// time, on shared nodes: View (Browse with continuation points, BrowseNext,
// TranslateBrowsePaths, RegisterNodes), Attribute (Read of the diagnostics,
// Write), Method, NodeManagement and Subscription. Run with -race, it shows
// that the services handle requests of different Sessions in parallel
// safely.
func TestSessionMultipleServices(t *testing.T) {
	t.Parallel()
	srv, err := New(EndPoint("localhost", 0), InsecureNoSecurity(),
		EnableAuthMode(ua.UserTokenTypeAnonymous), EnableNodeManagement())
	require.NoError(t, err)
	ns, obj := addTestNamespace(srv)
	shared := ns.AddNewVariableStringNode("shared", int32(0))
	require.NoError(t, shared.SetAttribute(ua.AttributeIDAccessLevel, DataValueFromValue(byte(ua.AccessLevelTypeCurrentRead|ua.AccessLevelTypeCurrentWrite))))
	require.NoError(t, shared.SetAttribute(ua.AttributeIDUserAccessLevel, DataValueFromValue(byte(ua.AccessLevelTypeCurrentRead|ua.AccessLevelTypeCurrentWrite))))
	obj.AddRef(shared, id.HasComponent, true)
	require.NoError(t, shared.SetAttribute(ua.AttributeIDWriteMask, DataValueFromValue(uint32(ua.AttributeWriteMaskDescription))))
	echo := ua.NewStringNodeID(ns.ID(), "echo")
	method := NewFolderNode(echo, "echo")
	method.SetNodeClass(ua.NodeClassMethod)
	ns.AddNode(method)
	obj.AddRef(method, RefType(id.HasComponent), true)
	srv.RegisterMethod(obj.ID(), echo, func(_ context.Context, _, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		return args, ua.StatusOK
	})
	require.NoError(t, srv.Start(context.Background()))
	cleanup.Register(t, func() { _ = srv.Close() })
	url := srv.Endpoints()[0].EndpointURL

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	const clients, rounds = 4, 4
	var wg sync.WaitGroup
	errs := make(chan error, clients)
	for i := range clients {
		c, err := opcua.NewClient(url, opcua.InsecureNoSecurity(), opcua.AutoReconnect(false), opcua.RequestTimeout(30*time.Second))
		require.NoError(t, err)
		require.NoError(t, c.Connect(ctx))
		cleanup.Register(t, func() { _ = c.Close(context.Background()) })
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- sessionRounds(ctx, c, ns.ID(), obj.ID(), shared.ID(), echo, i, rounds)
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
}

// sessionRounds is the work of one client of TestSessionMultipleServices.
func sessionRounds(ctx context.Context, c *opcua.Client, nsID uint16, obj, shared, echo *ua.NodeID, client, rounds int) error {
	notify := make(chan *opcua.PublishNotificationData, 256)
	for r := range rounds {
		// Browse a page at a time, through the continuation points.
		br, err := c.Browse(ctx, &ua.BrowseRequest{RequestedMaxReferencesPerNode: 2, NodesToBrowse: []*ua.BrowseDescription{{
			NodeID: obj, BrowseDirection: ua.BrowseDirectionForward, ResultMask: uint32(ua.BrowseResultMaskAll),
		}}})
		if err != nil {
			return fmt.Errorf("browse: %w", err)
		}
		for cp := br.Results[0].ContinuationPoint; len(cp) > 0; {
			next, err := c.BrowseNext(ctx, &ua.BrowseNextRequest{ContinuationPoints: [][]byte{cp}})
			if err != nil {
				return fmt.Errorf("browse next: %w", err)
			}
			cp = next.Results[0].ContinuationPoint
		}
		if _, err := c.Node(ua.NewNumericNodeID(0, id.ObjectsFolder)).TranslateBrowsePathsToNodeIDs(ctx,
			[]*ua.QualifiedName{{Name: "Server"}}); err != nil {
			return fmt.Errorf("translate: %w", err)
		}
		reg, err := c.RegisterNodes(ctx, &ua.RegisterNodesRequest{NodesToRegister: []*ua.NodeID{shared}})
		if err != nil {
			return fmt.Errorf("register: %w", err)
		}
		if _, err := c.UnregisterNodes(ctx, &ua.UnregisterNodesRequest{NodesToUnregister: reg.RegisteredNodeIDs}); err != nil {
			return fmt.Errorf("unregister: %w", err)
		}

		// Attributes: the diagnostics and the shared Variable.
		if _, err := c.Read(ctx, &ua.ReadRequest{NodesToRead: []*ua.ReadValueID{
			{NodeID: ua.NewNumericNodeID(0, id.ServerServerDiagnosticsServerDiagnosticsSummary), AttributeID: ua.AttributeIDValue},
			{NodeID: ua.NewNumericNodeID(0, id.ServerServerDiagnosticsSessionsDiagnosticsSummarySessionDiagnosticsArray), AttributeID: ua.AttributeIDValue},
			{NodeID: ua.NewNumericNodeID(0, id.ServerServerStatus), AttributeID: ua.AttributeIDValue},
			{NodeID: shared, AttributeID: ua.AttributeIDValue},
		}}); err != nil {
			return fmt.Errorf("read: %w", err)
		}
		if st, err := c.WriteValue(ctx, shared, &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(int32(client*100 + r))}); err != nil || st != ua.StatusOK {
			return fmt.Errorf("write: %v %w", st, err)
		}

		// An Attribute other than the Value.
		if _, err := c.Write(ctx, &ua.WriteRequest{NodesToWrite: []*ua.WriteValue{{NodeID: shared, AttributeID: ua.AttributeIDDescription,
			Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(ua.NewLocalizedText(fmt.Sprint(client)))}}}}); err != nil {
			return fmt.Errorf("write description: %w", err)
		}

		// A Method.
		res, err := c.Call(ctx, &ua.CallMethodRequest{ObjectID: obj, MethodID: echo})
		if err != nil || res.StatusCode != ua.StatusOK {
			return fmt.Errorf("call: %v %w", res, err)
		}

		// Node management: a node of its own, added and deleted.
		nid := ua.NewStringNodeID(nsID, fmt.Sprintf("added-%d-%d", client, r))
		add, err := c.AddNodes(ctx, &ua.AddNodesRequest{NodesToAdd: []*ua.AddNodesItem{{
			ParentNodeID:       ua.NewExpandedNodeID(obj, "", 0),
			ReferenceTypeID:    ua.NewNumericNodeID(0, id.HasComponent),
			RequestedNewNodeID: ua.NewExpandedNodeID(nid, "", 0),
			BrowseName:         &ua.QualifiedName{NamespaceIndex: nsID, Name: nid.StringID()},
			NodeClass:          ua.NodeClassVariable,
			TypeDefinition:     ua.NewExpandedNodeID(ua.NewNumericNodeID(0, id.BaseDataVariableType), "", 0),
		}}})
		if err != nil || add.Results[0].StatusCode != ua.StatusOK {
			return fmt.Errorf("add nodes: %w", err)
		}
		if _, err := c.DeleteNodes(ctx, &ua.DeleteNodesRequest{NodesToDelete: []*ua.DeleteNodesItem{{NodeID: nid, DeleteTargetReferences: true}}}); err != nil {
			return fmt.Errorf("delete nodes: %w", err)
		}

		// A Subscription on the shared Variable.
		sub, err := c.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: 10 * time.Millisecond}, notify)
		if err != nil {
			return fmt.Errorf("subscribe: %w", err)
		}
		if _, err := sub.Monitor(ctx, ua.TimestampsToReturnBoth, opcua.NewMonitoredItemCreateRequestWithDefaults(shared, ua.AttributeIDValue, uint32(r+1))); err != nil {
			return fmt.Errorf("monitor: %w", err)
		}
		if err := sub.Cancel(ctx); err != nil {
			return fmt.Errorf("cancel: %w", err)
		}
	}
	return nil
}
