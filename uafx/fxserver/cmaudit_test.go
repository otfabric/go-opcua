// SPDX-License-Identifier: MIT

package fxserver_test

import (
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
	"github.com/otfabric/go-opcua/uafx/fxcm"
	"github.com/otfabric/go-opcua/uafx/fxcmid"
	"github.com/otfabric/go-opcua/uafx/fxdataid"
	"github.com/otfabric/go-opcua/uafx/fxserver"
)

// none checks that no event of type typ follows on ch in a while.
func none(t *testing.T, ch <-chan []*ua.Variant, typ *ua.NodeID) {
	t.Helper()
	deadline := time.After(100 * time.Millisecond)
	for {
		select {
		case e := <-ch:
			if n, ok := e[0].Value().(*ua.NodeID); ok && n.Equal(typ) {
				t.Fatalf("another event %v", typ)
			}
		case <-deadline:
			return
		}
	}
}

// TestProcessingEventsAtServer: the events of the set state machine (Part 81
// §8.6 to §8.9) are at the Server Object too ("All Events of the Server shall
// be accessible subscribing to the Events of the Server Object", OPC 10000-5
// §8.3.2): the event of the ConnectionManager, once per item.
func TestProcessingEventsAtServer(t *testing.T) {
	t.Parallel()
	f := newCMFX(t, fxserver.ConnectionManagerOptions{})
	fields := []string{"EventType", "EventId", "Time", "ReceiveTime", "SourceNode"}
	atServer := watchEvents(t, f.c, ua.NewNumericNodeID(0, id.Server), fields...)
	cm := ua.NewNumericNodeID(f.ns.CM, fxcmid.FxRootConnectionManager)
	rr, err := f.c.Read(t.Context(), &ua.ReadRequest{NodesToRead: []*ua.ReadValueID{{NodeID: cm, AttributeID: ua.AttributeIDEventNotifier}}})
	require.NoError(t, err)
	require.Equal(t, byte(ua.EventNotifierTypeSubscribeToEvents), rr.Results[0].Value.Value(), "a notifier (OPC 10000-3 §4.7.1)")
	atCM := watchEvents(t, f.c, cm, fields...)
	f.m.Process(uafx.ActionEstablishConnections, f.key())
	for _, typ := range []uint32{fxcmid.ConnectionConfigurationSetProcessingStartedEventType, fxcmid.ConnectionConfigurationSetProcessingFailedEventType} {
		n := ua.NewNumericNodeID(f.ns.CM, typ)
		a, b := nextEvent(t, atServer, n), nextEvent(t, atCM, n)
		for i, name := range fields {
			assert.Equal(t, a[i].Value(), b[i].Value(), name)
		}
		assert.Len(t, a[1].Value(), 16)
		assert.IsType(t, time.Time{}, a[3].Value())
		assert.True(t, cm.Equal(a[4].Value().(*ua.NodeID)))
	}
	none(t, atServer, ua.NewNumericNodeID(f.ns.CM, fxcmid.ConnectionConfigurationSetProcessingFailedEventType))
}

// TestNotifierBits: the EventNotifier bits an application set on the
// ConnectionManager stay beside SubscribeToEvents (OPC 10000-3 §8.59).
func TestNotifierBits(t *testing.T) {
	t.Parallel()
	srv := newServer(t)
	ns, err := fxserver.AddModel(srv, fxserver.ModelCM)
	require.NoError(t, err)
	node := srv.Node(ua.NewNumericNodeID(ns.CM, fxcmid.FxRootConnectionManager))
	require.NoError(t, node.SetAttribute(ua.AttributeIDEventNotifier, server.DataValueFromValue(byte(ua.EventNotifierTypeHistoryRead))))
	m, err := fxcm.New(fxcm.Options{Dialer: offlineDialer{}, ApplicationURI: "urn:test:cm", Logger: slog.New(slog.DiscardHandler)})
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = m.Close() })
	cm, err := fxserver.EnableConnectionManager(srv, ns, fxserver.ConnectionManagerOptions{Manager: m, Logger: slog.New(slog.DiscardHandler)})
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = cm.Close() })
	av, err := node.Attribute(ua.AttributeIDEventNotifier)
	require.NoError(t, err)
	assert.Equal(t, byte(ua.EventNotifierTypeHistoryRead|ua.EventNotifierTypeSubscribeToEvents), av.Value.Value.Value())
}

// TestCallEvents: the audit event of a call whose arguments or set are not
// known here (OPC 10000-5 §6.4.37), and the errors of CloseConnections (Part
// 81 §8.11) without a log, without a TraceContext and of a set that is gone.
func TestCallEvents(t *testing.T) {
	t.Parallel()
	f := newCMFX(t, fxserver.ConnectionManagerOptions{}, server.WithAuditing(true))
	call := ua.NewNumericNodeID(0, id.AuditClientUpdateMethodResultEventType)
	closing := ua.NewNumericNodeID(f.ns.CM, fxcmid.CloseConnectionErrorEventType)
	srv := ua.NewNumericNodeID(0, id.Server)
	cm := ua.NewNumericNodeID(f.ns.CM, fxcmid.FxRootConnectionManager)
	audits := watchEvents(t, f.c, srv, "EventType", "SourceNode", "Status", "StatusCodeId", "InputArguments", "OutputArguments", "ObjectId", "ServerUri")
	atCM := watchEvents(t, f.c, cm, "EventType", "SourceNode", "SourceName", "ErrorCodeNode", "GroupingId", "TraceContext", "Message")

	good := []*ua.Variant{ua.MustVariant(uint32(0)), ua.MustVariant([]*ua.ExtensionObject{}), ua.MustVariant([]*ua.ExtensionObject{}),
		ua.MustVariant([]*ua.ExtensionObject{}), ua.MustVariant([]*ua.ExtensionObject{})}
	ns := []string{"http://opcfoundation.org/UA/", fxdataid.NamespaceURI}
	for _, tc := range []struct {
		name    string
		e       fxcm.Event
		in, out int
	}{
		{"decoded", fxcm.Event{Namespaces: ns, InputArguments: good}, 5, 0},
		{"no UAFX Data namespace", fxcm.Event{Namespaces: ns[:1], InputArguments: good}, 0, 0},
		{"no arguments of the Method", fxcm.Event{Namespaces: ns, InputArguments: good, OutputArguments: good[:2]}, 5, 0},
	} {
		tc.e.Kind, tc.e.Set, tc.e.Method, tc.e.Status = fxcm.EventCall, fxcm.SetKey{Name: "Gone"}, "EstablishConnections", ua.StatusBadInvalidState
		tc.e.ObjectID, tc.e.MethodID = ua.NewExpandedNodeID(cm, "", 0), ua.NewExpandedNodeID(cm, "", 0)
		fxserver.LogEvent(f.cm, tc.e)
		e := nextEvent(t, audits, call)
		assert.True(t, cm.Equal(e[1].Value().(*ua.NodeID)), "the set is gone: the ConnectionManager")
		assert.Equal(t, false, e[2].Value())
		assert.Equal(t, ua.StatusBadInvalidState, e[3].Value())
		assert.Len(t, e[4].Value(), tc.in, tc.name)
		assert.Len(t, e[5].Value(), tc.out, tc.name)
	}

	// The errors of a close, at the call; the failure of the run is the
	// same error.
	failure := fxcm.RunFailure{Endpoint: fxcm.EndpointRef{Connection: "C1", Endpoint: 2}, Node: ua.NewNumericNodeID(3, 77),
		Failure: fxcm.Failure{FxError: uafx.FxErrorCloseConnectionError, Status: ua.StatusBadInvalidState}}
	fxserver.LogEvent(f.cm, fxcm.Event{Kind: fxcm.EventCall, Set: f.key(), Run: 7, Method: "CloseConnections", ObjectID: ua.NewExpandedNodeID(cm, "", 0), MethodID: ua.NewExpandedNodeID(cm, "", 0), Failures: []fxcm.RunFailure{failure}})
	e := nextEvent(t, atCM, closing)
	assert.True(t, f.set.Equal(e[1].Value().(*ua.NodeID)))
	assert.Equal(t, "C1", e[2].Value())
	assert.True(t, f.node(".Conn[C1]").Equal(e[3].Value().(*ua.NodeID)))
	assert.Equal(t, failure.Node.String(), e[4].Value())
	assert.Nil(t, e[5].Value())
	assert.Equal(t, "closing CloseConnections of C1, Endpoint2, failed: CloseConnectionError ("+ua.StatusBadInvalidState.Error()+")", e[6].Value().(*ua.LocalizedText).Text)
	fxserver.LogEvent(f.cm, fxcm.Event{Kind: fxcm.EventTransition, Set: f.key(), Run: 7, Transition: fxcm.ProcessingToError, Failures: []fxcm.RunFailure{failure}})
	none(t, atCM, closing)
}

// TestCloseErrorRecordedOnce: with a log an error CloseConnections returned
// is one record, at the call; the failure of the run is recorded for an
// endpoint no call returned an error for, and for a later run.
func TestCloseErrorRecordedOnce(t *testing.T) {
	t.Parallel()
	f := newCMFX(t, fxserver.ConnectionManagerOptions{Log: &fxserver.LogOptions{}})
	closing := ua.NewNumericNodeID(f.ns.CM, fxcmid.CloseConnectionErrorEventType)
	count := func() (n int) {
		for _, r := range f.cm.Log().Records() {
			if r.EventType != nil && r.EventType.Equal(closing) {
				n++
			}
		}
		return n
	}
	fail := func(c string) fxcm.RunFailure {
		return fxcm.RunFailure{Endpoint: fxcm.EndpointRef{Connection: c, Endpoint: 1}, Node: ua.NewNumericNodeID(3, 77),
			Failure: fxcm.Failure{FxError: uafx.FxErrorCloseConnectionError, Status: ua.StatusBadInvalidState}}
	}
	trace := &ua.TraceContextDataType{TraceID: ua.NewGUID("0A1B2C3D-0000-4000-8000-00000000000C"), SpanID: 3}
	end := fxcm.Event{Kind: fxcm.EventTransition, Set: f.key(), Run: 7, Transition: fxcm.ProcessingToError, Failures: []fxcm.RunFailure{fail("C1"), fail("C2")}}
	fxserver.LogEvent(f.cm, fxcm.Event{Kind: fxcm.EventCall, Set: f.key(), Run: 7, Method: "CloseConnections", Trace: trace, Failures: []fxcm.RunFailure{fail("C1")}})
	require.Equal(t, 1, count())
	recs := f.cm.Log().Records()
	r := recs[len(recs)-1]
	assert.Same(t, trace, r.TraceContext)
	assert.Equal(t, ua.NewNumericNodeID(3, 77).String(), data(r)["GroupingId"])
	assert.Equal(t, ua.StatusBadInvalidState, data(r)["ErrorCode"])
	fxserver.LogEvent(f.cm, end)
	require.Equal(t, 2, count(), "C2 only")
	fxserver.LogEvent(f.cm, end)
	require.Equal(t, 4, count(), "the run ended: nothing is remembered")
}
