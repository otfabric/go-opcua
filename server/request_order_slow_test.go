// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// gate holds up the first call of wait after it is armed until it is opened.
type gate struct {
	armed   atomic.Bool
	entered chan struct{}
	release chan struct{}
}

func newGate() *gate { return &gate{entered: make(chan struct{}), release: make(chan struct{})} }

func (g *gate) wait() {
	if g.armed.CompareAndSwap(true, false) {
		close(g.entered)
		<-g.release
	}
}

// gateAccess and gateHistory are application code that waits at a gate. Those of
// CheckRead are for the Nodes "read" and "access": the publishing cycles of the
// Subscriptions check the Nodes of their MonitoredItems at any time.
type gateAccess struct {
	DefaultAccessController
	read, call, monitor *gate
}

func (a gateAccess) CheckRead(_ context.Context, _ *Session, nid *ua.NodeID) ua.StatusCode {
	switch nid.StringID() {
	case "read":
		a.read.wait()
	case "access":
		a.monitor.wait()
	}
	return ua.StatusOK
}

func (a gateAccess) CheckCall(context.Context, *Session, *ua.NodeID) ua.StatusCode {
	a.call.wait()
	return ua.StatusOK
}

type gateHistory struct {
	*Historian
	read, update *gate
}

func (h gateHistory) ReadRaw(nid *ua.NodeID, start, end time.Time, n uint32, bounds bool, cp []byte) (*ua.HistoryReadResult, error) {
	h.read.wait()
	return h.Historian.ReadRaw(nid, start, end, n, bounds, cp)
}

func (h gateHistory) UpdateData(nid *ua.NodeID, perform ua.PerformUpdateType, values []*ua.DataValue) *ua.HistoryUpdateResult {
	h.update.wait()
	return h.Historian.UpdateData(nid, perform, values)
}

// TestSessionMultipleSlowCallbacks: while the server waits for application
// code in a request of one Session, another Session is served: Read, Write,
// Browse, a Subscription with a MonitoredItem, and a new Session.
func TestSessionMultipleSlowCallbacks(t *testing.T) {
	t.Parallel()
	gates := map[string]*gate{}
	for _, name := range []string{"value", "dataType", "read", "call", "history", "historyUpdate", "user", "monitor", "sample", "monitorAccess"} {
		gates[name] = newGate()
	}
	srv, err := New(EndPoint("localhost", 0), InsecureNoSecurity(), AllowUsernameOnNone(),
		EnableAuthMode(ua.UserTokenTypeAnonymous), EnableAuthMode(ua.UserTokenTypeUserName),
		WithAccessController(gateAccess{read: gates["read"], call: gates["call"], monitor: gates["monitorAccess"]}),
		WithUsernameValidator(func(string, string) error {
			gates["user"].wait()
			return nil
		}))
	require.NoError(t, err)
	ns, obj := addTestNamespace(srv)
	// A Method that exists: the AccessController is asked about it.
	called := addDecisionMethod(ns, "called")
	srv.RegisterMethod(obj.ID(), called.ID(), func(context.Context, *ua.NodeID, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		return nil, ua.StatusOK
	})
	slow := ns.AddNewVariableStringNode("slow", ValueFunc(func() *ua.DataValue {
		gates["value"].wait()
		return DataValueFromValue(int32(1))
	}))
	typed := ns.AddNewVariableStringNode("typed", ValueFunc(func() *ua.DataValue {
		gates["dataType"].wait()
		return DataValueFromValue(int32(1))
	}))
	monitored := ns.AddNewVariableStringNode("monitored", ValueFunc(func() *ua.DataValue {
		gates["monitor"].wait()
		gates["sample"].wait()
		return DataValueFromValue(int32(1))
	}))
	shared := ns.AddNewVariableStringNode("shared", int32(0))
	read := ns.AddNewVariableStringNode("read", int32(0))
	access := ns.AddNewVariableStringNode("access", int32(0))
	hist := ns.AddNewVariableStringNode("hist", int32(0))
	require.NoError(t, hist.SetAttribute(ua.AttributeIDAccessLevel,
		DataValueFromValue(byte(ua.AccessLevelTypeCurrentRead|ua.AccessLevelTypeHistoryRead|ua.AccessLevelTypeHistoryWrite))))
	for _, n := range []*Node{slow, typed, monitored, shared, read, access, hist} {
		obj.AddRef(n, id.HasComponent, true)
	}
	srv.SetHistorian(gateHistory{Historian: NewHistorian(), read: gates["history"], update: gates["historyUpdate"]})
	require.NoError(t, srv.Start(context.Background()))
	cleanup.Register(t, func() {
		for _, g := range gates {
			select {
			case <-g.release:
			default:
				close(g.release)
			}
		}
		_ = srv.Close()
	})
	ss := &sessionsServer{srv: srv, url: srv.Endpoints()[0].EndpointURL}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	first, other := ss.connect(t, ctx), ss.connect(t, ctx)

	// The subscription of the first Session, and a MonitoredItem of it.
	sub, err := first.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: 10 * time.Millisecond}, make(chan *opcua.PublishNotificationData, 1024))
	require.NoError(t, err)
	monitor := func(n *Node) error {
		_, err := sub.Monitor(ctx, ua.TimestampsToReturnBoth, opcua.NewMonitoredItemCreateRequestWithDefaults(n.ID(), ua.AttributeIDValue, 1))
		return err
	}
	readAttr := func(n *Node, attr ua.AttributeID) error {
		_, err := first.Read(ctx, &ua.ReadRequest{NodesToRead: []*ua.ReadValueID{{NodeID: n.ID(), AttributeID: attr}}})
		return err
	}
	for _, tc := range []struct {
		name string
		do   func() error
	}{
		{"value", func() error { return readAttr(slow, ua.AttributeIDValue) }},
		{"dataType", func() error { return readAttr(typed, ua.AttributeIDDataType) }},
		{"read", func() error { return readAttr(read, ua.AttributeIDValue) }},
		{"call", func() error {
			_, err := first.Call(ctx, &ua.CallMethodRequest{ObjectID: obj.ID(), MethodID: called.ID()})
			return err
		}},
		{"history", func() error {
			_, err := first.HistoryReadRawModified(ctx, []*ua.HistoryReadValueID{{NodeID: hist.ID()}}, &ua.ReadRawModifiedDetails{
				StartTime: time.Now().Add(-time.Hour), EndTime: time.Now(), NumValuesPerNode: 1})
			return err
		}},
		{"historyUpdate", func() error {
			_, err := first.HistoryUpdateData(ctx, &ua.UpdateDataDetails{NodeID: hist.ID(), PerformInsertReplace: ua.PerformUpdateTypeUpdate,
				UpdateValues: []*ua.DataValue{{EncodingMask: ua.DataValueValue | ua.DataValueSourceTimestamp, Value: ua.MustVariant(int32(1)), SourceTimestamp: time.Now()}}})
			return err
		}},
		{"monitor", func() error { return monitor(monitored) }},
		{"sample", func() error {
			srv.ChangeNotification(monitored.ID())
			return nil
		}},
		{"monitorAccess", func() error { return monitor(access) }},
		{"user", func() error {
			c, err := opcua.NewClient(ss.url, opcua.InsecureNoSecurity(), opcua.AutoReconnect(false),
				opcua.AuthUsername("alice", "secret"), opcua.AuthPolicyID("username_none"))
			if err != nil {
				return err
			}
			defer func() { _ = c.Close(context.Background()) }()
			return c.Connect(ctx)
		}},
	} {
		g := gates[tc.name]
		g.armed.Store(true)
		done := make(chan error, 1)
		go func() { done <- tc.do() }()
		select {
		case <-g.entered:
		case err := <-done:
			t.Fatalf("%s: the application was not called: %v", tc.name, err)
		}

		_, err := other.ReadValue(ctx, shared.ID())
		require.NoError(t, err, tc.name)
		st, err := other.WriteValue(ctx, shared.ID(), &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(int32(2))})
		require.NoError(t, err, tc.name)
		require.Equal(t, ua.StatusOK, st, tc.name)
		_, err = other.Browse(ctx, &ua.BrowseRequest{NodesToBrowse: []*ua.BrowseDescription{{
			NodeID: obj.ID(), BrowseDirection: ua.BrowseDirectionForward, ResultMask: uint32(ua.BrowseResultMaskAll),
		}}})
		require.NoError(t, err, tc.name)
		sub, err := other.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: 10 * time.Millisecond}, make(chan *opcua.PublishNotificationData, 16))
		require.NoError(t, err, tc.name)
		_, err = sub.Monitor(ctx, ua.TimestampsToReturnBoth, opcua.NewMonitoredItemCreateRequestWithDefaults(shared.ID(), ua.AttributeIDValue, 1))
		require.NoError(t, err, tc.name)
		require.NoError(t, sub.Cancel(ctx), tc.name)
		third := ss.connect(t, ctx)
		require.NoError(t, third.Close(ctx), tc.name)

		select {
		case err := <-done:
			t.Fatalf("%s: the request did not wait: %v", tc.name, err)
		default:
		}
		close(g.release)
		require.NoError(t, <-done, tc.name)
	}
}
