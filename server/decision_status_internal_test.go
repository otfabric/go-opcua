// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// The statuses that the security observer is told of (decision_report.go).
func TestObservedStatus(t *testing.T) {
	s, err := New(EndPoint("localhost", 0))
	require.NoError(t, err)
	ns := NewNodeNameSpace(s, "urn:status")
	node := func(name string, attrs map[ua.AttributeID]any) *ua.NodeID {
		n := ns.AddNewVariableStringNode(name, int32(1))
		for a, v := range attrs {
			require.NoError(t, n.SetAttribute(a, DataValueFromValue(v)))
		}
		return n.ID()
	}
	const all = byte(ua.AccessLevelTypeCurrentRead | ua.AccessLevelTypeCurrentWrite | ua.AccessLevelTypeHistoryRead)
	const description = uint32(ua.AttributeWriteMaskDescription)
	open := node("open", map[ua.AttributeID]any{ua.AttributeIDAccessLevel: all, ua.AttributeIDUserAccessLevel: all,
		ua.AttributeIDWriteMask: description, ua.AttributeIDUserWriteMask: description})
	user := node("user", map[ua.AttributeID]any{ua.AttributeIDAccessLevel: all, ua.AttributeIDUserAccessLevel: byte(0),
		ua.AttributeIDWriteMask: description, ua.AttributeIDUserWriteMask: uint32(0)})
	hidden := node("hidden", map[ua.AttributeID]any{ua.AttributeIDAccessLevel: byte(0)})
	none, unknown := ua.NewStringNodeID(ns.ID(), "none"), ua.NewStringNodeID(99, "none")

	ok, denied := ua.StatusOK, ua.StatusBadUserAccessDenied
	for _, tt := range []struct {
		name                         string
		node                         *ua.NodeID
		attr                         ua.AttributeID
		read, monitor, write, browse ua.StatusCode
	}{
		{"open", open, ua.AttributeIDValue, ok, ok, ok, ok},
		{"open/Description", open, ua.AttributeIDDescription, ok, ok, ok, ok},
		{"user", user, ua.AttributeIDValue, denied, denied, denied, ok},
		{"user/Description", user, ua.AttributeIDDescription, ok, ok, denied, ok},
		{"hidden", hidden, ua.AttributeIDValue, ua.StatusBadNotReadable, ua.StatusBadNotReadable, ua.StatusBadNotWritable, ok},
		{"no node", none, ua.AttributeIDValue, ua.StatusBadNodeIDUnknown, ok, ua.StatusBadNodeIDUnknown, ua.StatusBadNodeIDUnknown},
		{"no namespace", unknown, ua.AttributeIDValue, ua.StatusBadNodeIDUnknown, ok, ua.StatusBadNodeIDUnknown, ua.StatusBadNodeIDUnknown},
		{"null", nil, ua.AttributeIDValue, ok, ok, ok, ok},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rv := &ua.ReadValueID{NodeID: tt.node, AttributeID: tt.attr}
			require.Equal(t, tt.read, s.readStatus(nil, rv), "read")
			require.Equal(t, tt.monitor, s.monitorStatus(nil, nil, rv), "monitor")
			require.Equal(t, tt.write, s.writeStatus(nil, &ua.WriteValue{NodeID: tt.node, AttributeID: tt.attr}), "write")
			require.Equal(t, tt.browse, s.browseStatus(nil, tt.node), "browse")
		})
	}
	require.Equal(t, ok, s.historyStatus(nil, open, false))
	require.Equal(t, denied, s.historyStatus(nil, user, false))
	require.Equal(t, ua.StatusBadNotReadable, s.historyStatus(nil, hidden, false))
	require.Equal(t, ok, s.historyStatus(nil, none, false))
	require.Equal(t, ok, serviceCheck(context.Background()))
}

// The observer is told the status of a data item and of a read of events, too.
func TestObservedStatus_Reported(t *testing.T) {
	events := make(chan SecurityEvent, 10)
	s, err := New(EndPoint("localhost", 0), WithSecurityObserver(SecurityObserverFunc(func(e SecurityEvent) {
		if e.Kind == SecurityDecision {
			events <- e
		}
	}), SecurityObserverOptions{Decisions: true}))
	require.NoError(t, err)
	defer func() { require.NoError(t, s.Close()) }()
	ns := NewNodeNameSpace(s, "urn:status")
	n := ns.AddNewVariableStringNode("user", int32(1))
	require.NoError(t, n.SetAttribute(ua.AttributeIDUserAccessLevel, DataValueFromValue(byte(0))))

	ctx := context.WithValue(context.Background(), requestObsKey{}, &requestObs{srv: s})
	_ = s.checkMonitorRead(ctx, nil, nil, &ua.ReadValueID{NodeID: n.ID(), AttributeID: ua.AttributeIDValue})
	e := <-events
	require.Equal(t, ua.StatusBadUserAccessDenied, e.Status)
	require.Equal(t, DecisionMandated, e.Check)

	_, _ = s.eventHistoryNode(ctx, nil, nil, n.ID(), ua.PermissionTypeReadHistory, nil)
	e = <-events
	require.Equal(t, ua.StatusOK, e.Status)
	require.Equal(t, DecisionAllowed, e.Check, "the EventNotifier is no question of access")
}

// blindProvider keeps events that no client reads.
type blindProvider struct{ HistoryProvider }

// The events of a provider that no client reads are not withheld from anyone.
func TestWithoutWithheld_NotReadable(t *testing.T) {
	s := newTestServer()
	svc := &AttributeService{srv: s}
	events, index := []*HistoricalEvent{{}}, []int{3}
	got, at := svc.withoutWithheld(context.Background(), nil, nil, blindProvider{}, ua.NewNumericNodeID(0, id.Server), events, index, nil, nil)
	require.Equal(t, events, got)
	require.Equal(t, index, at)
}
