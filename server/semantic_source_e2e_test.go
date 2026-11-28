// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"sync"
	"testing"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// TestSemanticChangeFromDataSourceOverTheWire: the EngineeringUnits of a
// Variable come from a data source (a ValueFunc), which announces a new unit
// with ChangeNotification. The client receives a SemanticChangeEvent and the
// next data change Notification of the Variable carries the SemanticsChanged
// bit, once (Part 3 §5.6.2, §9.33; Part 4 §7.38.1; Part 8 §5.3.2.2).
func TestSemanticChangeFromDataSourceOverTheWire(t *testing.T) {
	t.Parallel()
	srv, err := server.New(server.EndPoint("localhost", 0),
		server.InsecureNoSecurity(),
		server.EnableAuthMode(ua.UserTokenTypeAnonymous))
	require.NoError(t, err)
	ns := server.NewNodeNameSpace(srv, "urn:e2e:semantic-source")
	flow := ns.AddNewVariableStringNode("Flow", 1.5)
	ns.Objects().AddRef(flow, id.HasComponent, true)
	var mu sync.Mutex
	unit := &ua.EUInformation{NamespaceURI: "http://www.opcfoundation.org/UA/units/un/cefact", UnitID: 4666675, DisplayName: ua.NewLocalizedText("m³/h")}
	eu := server.NewVariableNode(ua.NewStringNodeID(ns.ID(), "Flow.EngineeringUnits"), "EngineeringUnits", server.ValueFunc(func() *ua.DataValue {
		mu.Lock()
		defer mu.Unlock()
		return server.DataValueFromValue(ua.NewExtensionObject(unit))
	}))
	require.NoError(t, eu.SetAttribute(ua.AttributeIDAccessLevel, server.DataValueFromValue(byte(ua.AccessLevelTypeCurrentRead|ua.AccessLevelTypeSemanticChange))))
	ns.AddNode(eu)
	flow.AddRef(eu, id.HasProperty, true)
	require.NoError(t, srv.Start(context.Background()))
	cleanup.Register(t, func() { _ = srv.Close() })
	cc := newChangeClient(t, srv)

	res, err := cc.sub.Monitor(cc.ctx, ua.TimestampsToReturnBoth, &ua.MonitoredItemCreateRequest{
		ItemToMonitor:       &ua.ReadValueID{NodeID: flow.ID(), AttributeID: ua.AttributeIDValue},
		MonitoringMode:      ua.MonitoringModeReporting,
		RequestedParameters: &ua.MonitoringParameters{ClientHandle: 2, QueueSize: 1},
	})
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, res.Results[0].StatusCode)
	value := func() *ua.DataValue {
		t.Helper()
		for {
			select {
			case msg := <-cc.notify:
				require.NoError(t, msg.Error)
				if dcn, ok := msg.Value.(*ua.DataChangeNotification); ok && len(dcn.MonitoredItems) > 0 {
					return dcn.MonitoredItems[len(dcn.MonitoredItems)-1].Value
				}
			case <-cc.ctx.Done():
				t.Fatal("timeout waiting for a data change")
			}
		}
	}
	require.Zero(t, value().Status&(1<<14), "the initial value")

	// The data source changes the unit and announces it.
	mu.Lock()
	unit = &ua.EUInformation{NamespaceURI: unit.NamespaceURI, UnitID: 4665685, DisplayName: ua.NewLocalizedText("l/min")}
	mu.Unlock()
	srv.ChangeNotification(eu.ID())
	typ, eos := cc.event()
	require.Equal(t, uint32(id.SemanticChangeEventType), typ)
	require.Len(t, eos, 1)
	sc, ok := eos[0].Value.(*ua.SemanticChangeStructureDataType)
	require.True(t, ok, "%T", eos[0].Value)
	require.True(t, flow.ID().Equal(sc.Affected))

	require.Equal(t, ua.StatusOK, ns.SetAttribute(flow.ID(), ua.AttributeIDValue, server.DataValueFromValue(25.0)))
	dv := value()
	require.Equal(t, 25.0, dv.Value.Value())
	require.Equal(t, ua.StatusCode(1<<14), dv.Status&(1<<14), "SemanticsChanged")

	// Announced again, unchanged: no bit.
	srv.ChangeNotification(eu.ID())
	require.Equal(t, ua.StatusOK, ns.SetAttribute(flow.ID(), ua.AttributeIDValue, server.DataValueFromValue(26.0)))
	require.Zero(t, value().Status&(1<<14), "once")
}
