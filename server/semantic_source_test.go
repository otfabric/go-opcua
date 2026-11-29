// SPDX-License-Identifier: MIT

package server

import (
	"sync"
	"testing"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// TestSemanticChangeFromDataSource: a Property with the SemanticChange bit
// whose Value comes from a data source (a ValueFunc) is reported when the
// source announces a change with ChangeNotification and the Value differs
// from the one the server last saw (Part 3 §5.6.2, §9.33; Part 4 §7.38.1).
func TestSemanticChangeFromDataSource(t *testing.T) {
	s, ns := newModelChangeServer(t)
	rec := recordChanges(t, s)
	v := ns.AddNewVariableStringNode("flow", 1.5)
	eu := semanticProperty(t, ns, v, "EngineeringUnits", "m3/h")
	require.NoError(t, eu.SetAttribute(ua.AttributeIDValue, DataValueFromValue("m3/h")))
	var mu sync.Mutex
	unit := "m3/h"
	eu.SetValueFunc(func() *ua.DataValue {
		mu.Lock()
		defer mu.Unlock()
		return DataValueFromValue(unit)
	})
	setUnit := func(u string) {
		mu.Lock()
		unit = u
		mu.Unlock()
	}
	item := &MonitoredItem{ID: 5, queueSize: 2, discardOldest: true, Mode: ua.MonitoringModeReporting,
		Req: &ua.MonitoredItemCreateRequest{ItemToMonitor: &ua.ReadValueID{NodeID: v.ID(), AttributeID: ua.AttributeIDValue}}}
	s.MonitoredItemService.Mu.Lock()
	s.MonitoredItemService.Nodes[v.ID().String()] = []*MonitoredItem{item}
	s.MonitoredItemService.Mu.Unlock()
	pending := func() bool {
		s.MonitoredItemService.Mu.Lock()
		defer s.MonitoredItemService.Mu.Unlock()
		p := item.semanticsPending
		item.semanticsPending = false
		return p
	}
	rec.take(t)

	// SetAttribute set the value the server last saw: the same one at a
	// ChangeNotification is no change.
	s.ChangeNotification(eu.ID())
	require.Empty(t, rec.take(t))
	require.False(t, pending())

	// The data source changes the unit and announces it.
	setUnit("l/min")
	s.ChangeNotification(eu.ID())
	evs := rec.take(t)
	require.Len(t, evs, 1)
	require.Equal(t, uint32(id.SemanticChangeEventType), evs[0].eventType)
	require.Len(t, evs[0].semantic, 1)
	require.True(t, evs[0].semantic[0].Affected.Equal(v.ID()))
	require.True(t, pending(), "the next data change Notification carries SemanticsChanged")

	// Announced again without a change: nothing.
	s.ChangeNotification(eu.ID())
	require.Empty(t, rec.take(t))
	require.False(t, pending())

	// A Property with the bit whose Value the server never saw: the change
	// the source announces is taken as one.
	fresh := NewVariableNode(ua.NewStringNodeID(ns.ID(), "flow.EURange"), "EURange", ValueFunc(func() *ua.DataValue { return DataValueFromValue("0..10") }))
	require.NoError(t, fresh.SetAttribute(ua.AttributeIDAccessLevel, DataValueFromValue(byte(ua.AccessLevelTypeCurrentRead|ua.AccessLevelTypeSemanticChange))))
	ns.AddNode(fresh)
	v.AddRef(fresh, id.HasProperty, true)
	s.ChangeNotification(fresh.ID())
	require.Len(t, rec.take(t), 1)
	require.True(t, pending())
	s.ChangeNotification(fresh.ID())
	require.Empty(t, rec.take(t))

	// No value, no bit, no node, no NodeId: nothing.
	eu.SetValueFunc(nil)
	s.ChangeNotification(eu.ID())
	plain := ns.AddNewVariableStringNode("plain", "x")
	plain.SetValueFunc(func() *ua.DataValue { return DataValueFromValue("y") })
	s.ChangeNotification(plain.ID())
	s.ChangeNotification(ua.NewStringNodeID(ns.ID(), "none"))
	s.ChangeNotification(nil)
	require.Empty(t, rec.take(t))
	require.False(t, pending())
}

// TestSemanticChangeFromDataSourceOff: WithModelChangeEvents(false) reports
// no change of a data source either.
func TestSemanticChangeFromDataSourceOff(t *testing.T) {
	s, ns := newModelChangeServer(t, WithModelChangeEvents(false))
	rec := recordChanges(t, s)
	v := ns.AddNewVariableStringNode("flow", 1.5)
	eu := semanticProperty(t, ns, v, "EngineeringUnits", "m3/h")
	eu.SetValueFunc(func() *ua.DataValue { return DataValueFromValue("l/min") })
	s.ChangeNotification(eu.ID())
	require.Empty(t, rec.take(t))
}
