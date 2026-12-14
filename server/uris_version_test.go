// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
)

// uint32Value reads the UInt32 Value of the node i=n of srv.
func uint32Value(t *testing.T, srv *Server, n uint32) uint32 {
	t.Helper()
	node := srv.Node(ua.NewNumericNodeID(0, n))
	require.NotNil(t, node, "i=%d", n)
	v, ok := node.Value().Value.Value().(uint32)
	require.True(t, ok, "i=%d is a UInt32", n)
	return v
}

// TestUrisVersion: the UrisVersion of the Server Object is "updated to a value
// greater than the previous value" each time the NamespaceArray or the
// ServerArray changes (OPC 10000-5 §6.3.1), and does not change otherwise.
// It is a VersionTime (OPC 10000-4 §7.43): 0 before Start, the time of the
// Start after it.
func TestUrisVersion(t *testing.T) {
	srv, err := New(InsecureNoSecurity(), EndPoint("localhost", 0))
	require.NoError(t, err)
	version := func() uint32 { return uint32Value(t, srv, id.ServerURIsVersion) }

	// Before Start: no version information, also for a namespace added.
	require.Zero(t, version())
	NewNodeNameSpace(srv, "urn:test:uris:before")
	require.Zero(t, version())

	before := versionTime(time.Now())
	require.NoError(t, srv.Start(context.Background()))
	cleanup.Register(t, func() { _ = srv.Close() })
	started := version()
	require.GreaterOrEqual(t, started, before)
	require.LessOrEqual(t, started, versionTime(time.Now()))
	require.Equal(t, started, version(), "read again")

	// A namespace added.
	ns := NewNodeNameSpace(srv, "urn:test:uris:after")
	added := version()
	require.Greater(t, added, started)
	require.Contains(t, srv.Node(ua.NewNumericNodeID(0, id.ServerNamespaceArray)).Value().Value.Value(), "urn:test:uris:after")
	// The same one again, and nodes added to it, change no array.
	require.Equal(t, int(ns.ID()), srv.AddNamespace(ns))
	ns.AddNewVariableStringNode("v", int32(1))
	require.Equal(t, added, version())

	// A server added to the server table.
	idx, ok := srv.serverIndex("urn:test:uris:remote")
	require.True(t, ok)
	remote := version()
	require.Greater(t, remote, added)
	require.Equal(t, []string{srv.ApplicationURI(), "urn:test:uris:remote"}, srv.Node(ua.NewNumericNodeID(0, id.ServerServerArray)).Value().Value.Value())
	again, ok := srv.serverIndex("urn:test:uris:remote")
	require.True(t, ok)
	require.Equal(t, idx, again)
	require.Equal(t, remote, version())

	// Start again keeps the version.
	require.NoError(t, srv.Close())
	require.NoError(t, srv.Start(context.Background()))
	require.Equal(t, remote, version())
}

// TestUrisVersion_Raise: a change takes the VersionTime of its time, or one
// more than the version when that is not greater, and the largest
// VersionTime stays.
func TestUrisVersion_Raise(t *testing.T) {
	srv := newTestServer()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	srv.urisVersion.Store(versionTime(now))

	srv.raiseUrisVersionAt(now)
	require.Equal(t, versionTime(now)+1, srv.urisVersion.Load(), "two changes in a second")
	srv.raiseUrisVersionAt(now.Add(-time.Hour))
	require.Equal(t, versionTime(now)+2, srv.urisVersion.Load(), "a clock set back")
	srv.raiseUrisVersionAt(now.Add(time.Hour))
	require.Equal(t, versionTime(now.Add(time.Hour)), srv.urisVersion.Load())

	srv.urisVersion.Store(math.MaxUint32)
	srv.raiseUrisVersionAt(now)
	require.Equal(t, uint32(math.MaxUint32), srv.urisVersion.Load())

	// The first Start does not lower or replace a version.
	srv.startUrisVersion()
	require.Equal(t, uint32(math.MaxUint32), srv.urisVersion.Load())
}

// TestUrisVersion_Notified: a MonitoredItem of the UrisVersion and one of the
// NamespaceArray are sampled when a namespace is added.
func TestUrisVersion_Notified(t *testing.T) {
	srv := startedServer(t)
	mis := srv.MonitoredItemService
	sub, hdr := newItemTestSub(t, srv, 1)
	for _, n := range []uint32{id.ServerURIsVersion, id.ServerNamespaceArray} {
		resp, err := mis.CreateMonitoredItems(context.Background(), nil, &ua.CreateMonitoredItemsRequest{
			RequestHeader: hdr, SubscriptionID: sub.ID, TimestampsToReturn: ua.TimestampsToReturnBoth,
			ItemsToCreate: []*ua.MonitoredItemCreateRequest{{
				ItemToMonitor:  &ua.ReadValueID{NodeID: ua.NewNumericNodeID(0, n), AttributeID: ua.AttributeIDValue},
				MonitoringMode: ua.MonitoringModeReporting,
				// SamplingInterval 0: sampled at each change, none postponed.
				RequestedParameters: &ua.MonitoringParameters{ClientHandle: n, QueueSize: 10, SamplingInterval: 0},
			}},
		}, 1)
		require.NoError(t, err)
		require.Equal(t, ua.StatusOK, resp.(*ua.CreateMonitoredItemsResponse).Results[0].StatusCode)
	}
	queued := func() map[uint32]int {
		mis.Mu.Lock()
		defer mis.Mu.Unlock()
		out := map[uint32]int{}
		for _, item := range mis.Subs[sub.ID] {
			out[item.Req.RequestedParameters.ClientHandle] = len(item.queue)
		}
		return out
	}
	first := queued()
	NewNodeNameSpace(srv, "urn:test:uris:notified")
	waitAnnounced(t, srv)
	after := queued()
	for _, n := range []uint32{id.ServerURIsVersion, id.ServerNamespaceArray} {
		require.Equal(t, first[n]+1, after[n], "i=%d", n)
	}
}

// TestEventFilterCapabilities: MaxSelectClauseParameters and
// MaxWhereClauseParameters (OPC 10000-5 §6.3.2) are the limits an EventFilter
// is refused beyond.
func TestEventFilterCapabilities(t *testing.T) {
	srv, err := New()
	require.NoError(t, err)
	maxSelect := uint32Value(t, srv, id.ServerServerCapabilitiesMaxSelectClauseParameters)
	maxWhere := uint32Value(t, srv, id.ServerServerCapabilitiesMaxWhereClauseParameters)
	require.Equal(t, uint32(1024), maxSelect)
	require.Equal(t, uint32(256), maxWhere)

	sel := &ua.SimpleAttributeOperand{
		TypeDefinitionID: ua.NewNumericNodeID(0, id.BaseEventType),
		BrowsePath:       []*ua.QualifiedName{{Name: "Message"}},
		AttributeID:      ua.AttributeIDValue,
	}
	el := &ua.ContentFilterElement{
		FilterOperator: ua.FilterOperatorIsNull,
		FilterOperands: []*ua.ExtensionObject{ua.NewExtensionObject(&ua.LiteralOperand{Value: ua.MustVariant(int32(1))})},
	}
	filter := func(selects, elements int) *ua.EventFilter {
		f := &ua.EventFilter{WhereClause: &ua.ContentFilter{}}
		for range selects {
			f.SelectClauses = append(f.SelectClauses, sel)
		}
		for range elements {
			f.WhereClause.Elements = append(f.WhereClause.Elements, el)
		}
		return f
	}
	for _, c := range []struct {
		selects, elements int
		st                ua.StatusCode
	}{
		{int(maxSelect), int(maxWhere), ua.StatusOK},
		{int(maxSelect) + 1, 1, ua.StatusBadEventFilterInvalid},
		{1, int(maxWhere) + 1, ua.StatusBadEventFilterInvalid},
	} {
		_, _, st := srv.validateEventFilter(filter(c.selects, c.elements))
		require.Equal(t, c.st, st, "%d SelectClauses, %d elements", c.selects, c.elements)
	}
}

// TestAddNamespace_First: the first namespace of a server gets index 0, and
// one already added keeps its index.
func TestAddNamespace_First(t *testing.T) {
	srv, err := newServerNoNS()
	require.NoError(t, err)
	ns := NewNameSpace("urn:test:uris:first")
	require.Equal(t, 0, srv.AddNamespace(ns))
	require.Equal(t, 0, srv.AddNamespace(ns))
	require.Len(t, srv.Namespaces(), 1)
}
