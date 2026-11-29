// SPDX-License-Identifier: MIT

package fxcm_test

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/fxtest"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
	"github.com/otfabric/go-opcua/uafx/fxcm"
	"github.com/otfabric/go-opcua/uafx/fxcmid"
	"github.com/otfabric/go-opcua/uafx/fxdataid"
	"github.com/otfabric/go-opcua/uafx/fxserver"
)

// serverEvents collects the events of type typ at the Server Object of c,
// with the fields paths.
type serverEvents struct {
	mu  sync.Mutex
	evs []map[string]any
}

func watchServerEvents(t *testing.T, c *opcua.Client, typ *ua.NodeID, paths ...string) *serverEvents {
	t.Helper()
	s := &serverEvents{}
	f := ua.NewEventFilter().SelectPaths(paths...).Where(&ua.ContentFilterElement{
		FilterOperator: ua.FilterOperatorOfType,
		FilterOperands: []*ua.ExtensionObject{ua.NewExtensionObject(&ua.LiteralOperand{Value: ua.MustVariant(typ)})},
	}).Build()
	sub, ch, err := c.NewSubscription().Interval(20*time.Millisecond).MonitorEvents(f, ua.NewNumericNodeID(0, id.Server)).Start(context.Background())
	require.NoError(t, err)
	done, exited := make(chan struct{}), make(chan struct{})
	cleanup.Register(t, func() { close(done); <-exited })
	cleanup.Register(t, func() { _ = sub.Cancel(context.Background()) })
	go func() {
		defer close(exited)
		for {
			select {
			case <-done:
				return
			case msg := <-ch:
				if msg == nil {
					return
				}
				enl, ok := msg.Value.(*ua.EventNotificationList)
				if !ok {
					continue
				}
				s.mu.Lock()
				for _, e := range enl.Events {
					m := map[string]any{}
					for i, v := range e.EventFields {
						m[paths[i]] = v.Value()
					}
					s.evs = append(s.evs, m)
				}
				s.mu.Unlock()
			}
		}
	}()
	return s
}

func (s *serverEvents) all() []map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]map[string]any(nil), s.evs...)
}

func dial(t *testing.T, url string) *opcua.Client {
	t.Helper()
	c, err := opcua.NewClient(url, opcua.InsecureNoSecurity(), opcua.AutoReconnect(false))
	require.NoError(t, err)
	require.NoError(t, c.Connect(context.Background()))
	cleanup.Register(t, func() { _ = c.Close(context.Background()) })
	return c
}

// TestAuditClientCallsE2E: with auditing on, the server of a
// ConnectionManager reports an AuditClientUpdateMethodResultEventType event
// for every EstablishConnections and CloseConnections call, with the
// AuditEntryId it passed, which the audit event of the AutomationComponent
// has too (Part 81 §6.7.3.2, §6.2.4.2; OPC 10000-5 §6.4.36, §6.4.37).
func TestAuditClientCallsE2E(t *testing.T) {
	t.Parallel()
	// The UAFX namespaces of a have another index than those of the server
	// of the ConnectionManager.
	a := buildAC(t, "a", fxserver.ConnectionOptions{}, "", 0, func(srv *server.Server) {
		for _, u := range []string{"urn:go-opcua:fxcm:a", "urn:x:1", "urn:x:2"} {
			server.NewNodeNameSpace(srv, u)
		}
	}, server.WithAuditing(true))
	b := newACWith(t, "b", fxserver.ConnectionOptions{}, "", server.WithAuditing(true))
	events := &eventLog{}
	m := newManager(t, fxcm.Options{Observer: events})
	s := newCMServerWith(t, fxserver.ConnectionManagerOptions{Manager: m}, server.WithAuditing(true))
	require.NotEqual(t, a.ns.Data, s.ns.Data)
	got := watchServerEvents(t, s.c, ua.NewNumericNodeID(0, id.AuditClientUpdateMethodResultEventType),
		"ClientAuditEntryId", "EventType", "EventId", "ReceiveTime", "SourceNode", "SourceName", "ActionTimeStamp", "Status", "ServerId", "ClientUserId",
		"ServerUri", "ObjectId", "MethodId", "StatusCodeId", "InputArguments", "OutputArguments")
	acs := map[string]*serverEvents{}
	for _, x := range []*ac{a, b} {
		acs[x.uri] = watchServerEvents(t, dial(t, x.url), ua.NewNumericNodeID(x.ns.Data, fxdataid.AuditUpdateMethodResultEventType), "ClientAuditEntryId", "SourceName")
	}

	cfg, err := m.Add(e2eConf(t, "Audited", a, b))
	require.NoError(t, err)
	res := process(t, m, uafx.ActionEstablishConnectionsEnabled, cfg.Key())
	require.Equal(t, fxcm.StateReady, res.State, "%+v", res.Failures)
	s.cm.Flush()
	set, ok := s.cm.SetNode(cfg.Key())
	require.True(t, ok)
	require.Equal(t, fxcm.StateReady, process(t, m, uafx.ActionRemoveConnections, cfg.Key()).State)

	calls := events.of(fxcm.EventCall)
	require.NotEmpty(t, calls)
	require.Eventually(t, func() bool { return len(got.all()) >= len(calls) }, 10*time.Second, 10*time.Millisecond)
	byEntry := map[string]map[string]any{}
	for _, e := range got.all() {
		byEntry[e["ClientAuditEntryId"].(string)] = e
	}
	require.Len(t, byEntry, len(calls), "an AuditEntryId per call, an event per call")
	methods := map[string]int{}
	for _, c := range calls {
		e := byEntry[c.AuditEntryID]
		require.NotNil(t, e, c.AuditEntryID)
		methods[c.Method]++
		assert.True(t, strings.HasPrefix(c.AuditEntryID, "fxcm:Audited:run:"), c.AuditEntryID)
		assert.True(t, set.Equal(e["SourceNode"].(*ua.NodeID)))
		assert.Equal(t, "Client/Call", e["SourceName"])
		assert.Equal(t, true, e["Status"])
		assert.Equal(t, ua.StatusOK, e["StatusCodeId"])
		assert.Equal(t, "urn:go-opcua:fxcm:cmserver", e["ServerId"])
		assert.Equal(t, c.ServerURI, e["ServerUri"])
		assert.WithinDuration(t, c.Time, e["ActionTimeStamp"].(time.Time), time.Microsecond)
		assert.IsType(t, time.Time{}, e["ReceiveTime"])
		assert.Len(t, e["EventId"], 16)
		obj, met := e["ObjectId"].(*ua.ExpandedNodeID), e["MethodId"].(*ua.ExpandedNodeID)
		assert.Equal(t, fxtest.ConnNS, obj.NamespaceURI)
		assert.Equal(t, uint32(fxtest.ConnCtl), obj.NodeID.IntID())
		assert.NotEmpty(t, met.NamespaceURI)
		assert.Zero(t, obj.ServerIndex)

		// A client of this server decodes the arguments by its
		// NamespaceArray.
		in, out := e["InputArguments"].([]*ua.Variant), e["OutputArguments"].([]*ua.Variant)
		if c.Method == "EstablishConnections" {
			req, err := uafx.DecodeEstablishConnectionsRequest(in, s.ns.Data)
			require.NoError(t, err)
			assert.Equal(t, c.CommandMask, req.CommandMask)
			_, err = uafx.DecodeEstablishConnectionsResult(out, s.ns.Data)
			require.NoError(t, err)
		} else {
			require.Len(t, in, 2)
			assert.Equal(t, []ua.StatusCode{ua.StatusOK}, out[0].Value())
		}
		// The AutomationComponent has the same AuditEntryId.
		require.Contains(t, acs, c.ServerURI)
		require.Eventually(t, func() bool {
			for _, x := range acs[c.ServerURI].all() {
				if x["ClientAuditEntryId"] == c.AuditEntryID {
					return x["SourceName"] == "Attribute/Call"
				}
			}
			return false
		}, 10*time.Second, 10*time.Millisecond, c.AuditEntryID)
	}
	assert.Positive(t, methods["EstablishConnections"])
	assert.Equal(t, 2, methods["CloseConnections"])
	assert.Empty(t, calls[0].Failures)
}

// TestCloseConnectionErrorE2E: an error CloseConnections returns is a
// CloseConnectionErrorEventType event at the Server Object (Part 81 §8.11),
// and one record of the log.
func TestCloseConnectionErrorE2E(t *testing.T) {
	t.Parallel()
	a, b := newAC(t, "a", fxserver.ConnectionOptions{}), newAC(t, "b", fxserver.ConnectionOptions{})
	d := newHookDialer()
	refuse := ua.StatusBadUserAccessDenied
	d.result = func(addr fxcm.ServerAddress, req *ua.CallMethodRequest, out *ua.CallMethodResult) (*ua.CallMethodResult, error) {
		if addr.Address == b.url && len(req.InputArguments) == 2 {
			return &ua.CallMethodResult{StatusCode: ua.StatusOK, OutputArguments: []*ua.Variant{ua.MustVariant([]ua.StatusCode{refuse})}}, nil
		}
		return out, nil
	}
	events := &eventLog{}
	m := newManager(t, fxcm.Options{Observer: events, Dialer: d, TraceCalls: true})
	s := newCMServerWith(t, fxserver.ConnectionManagerOptions{Manager: m, Log: &fxserver.LogOptions{}})
	typ := ua.NewNumericNodeID(s.ns.CM, fxcmid.CloseConnectionErrorEventType)
	got := watchServerEvents(t, s.c, typ, "EventType", "SourceNode", "SourceName", "Message", "ErrorCode", "ErrorCodeNode", "GroupingId", "ConditionClassId", "TraceContext")
	cfg, err := m.Add(e2eConf(t, "Refused", a, b))
	require.NoError(t, err)
	require.Equal(t, fxcm.StateReady, process(t, m, uafx.ActionEstablishConnectionsEnabled, cfg.Key()).State)
	s.cm.Flush()
	set, _ := s.cm.SetNode(cfg.Key())
	res := process(t, m, uafx.ActionRemoveConnections, cfg.Key())
	require.Equal(t, fxcm.StateError, res.State)

	var failed fxcm.RunFailure
	for _, e := range events.of(fxcm.EventCall) {
		for _, f := range e.Failures {
			require.Equal(t, "CloseConnections", e.Method)
			failed = f
		}
	}
	require.Equal(t, refuse, failed.Status)
	require.Eventually(t, func() bool { return len(got.all()) > 0 }, 10*time.Second, 10*time.Millisecond)
	s.cm.Flush()
	e := got.all()[0]
	assert.Len(t, got.all(), 1)
	assert.True(t, set.Equal(e["SourceNode"].(*ua.NodeID)))
	assert.Equal(t, "Motion", e["SourceName"])
	assert.Contains(t, e["Message"].(*ua.LocalizedText).Text, uafx.FxErrorCloseConnectionError.String())
	assert.Equal(t, refuse, e["ErrorCode"])
	assert.Contains(t, e["ErrorCodeNode"].(*ua.NodeID).StringID(), ".Conn[Motion]")
	assert.Equal(t, failed.Node.String(), e["GroupingId"])
	assert.Equal(t, uint32(id.LogEntryConditionClassType), e["ConditionClassId"].(*ua.NodeID).IntID())
	assert.NotNil(t, e["TraceContext"])
	records := 0
	for _, r := range s.cm.Log().Records() {
		if r.EventType != nil && r.EventType.Equal(typ) {
			records++
			assert.Equal(t, e["Message"].(*ua.LocalizedText).Text, r.Message.Text)
		}
	}
	assert.Equal(t, 1, records, "the failure of the run is not recorded again")
}
