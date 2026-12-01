// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// The values of an audit event in a history are those of the Attribute that was
// written, also after the fields of the event were replaced, whoever reports it.
func TestAuditHistory_ReplacedEvent(t *testing.T) {
	denied := ua.StatusBadUserAccessDenied
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	var plant, secret *server.Node
	f := newEnforcement(t, func(f *enforcement) {
		plant = f.ns.AddNode(server.NewFolderNode(ua.NewStringNodeID(f.ns.ID(), "plant"), "plant"))
		secret = f.ns.AddNode(server.NewVariableNode(ua.NewStringNodeID(f.ns.ID(), "secret"), "secret", int32(1)))
		h := server.NewHistorian()
		h.EnableEvents(plant.ID(), 0)
		f.srv.SetHistorian(h)
		require.NoError(t, f.srv.EnableEventHistory(plant.ID(), server.EventHistoryOptions{Writable: true}))
		permit(t, secret, ua.RoleSecurityAdmin, ua.PermissionTypeBrowse|ua.PermissionTypeReadRolePermissions|ua.PermissionTypeReceiveEvents)
	}, server.WithAuditing(true))
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	event := func(id1 string, typ uint32, attr *ua.Variant) *server.BaseEvent {
		ev := &server.BaseEvent{
			EventID: []byte(id1), EventType: ua.NewNumericNodeID(0, typ), SourceNode: secret.ID(), Time: at,
			Fields: map[string]*ua.Variant{"OldValue": ua.MustVariant(int32(41)), "NewValue": ua.MustVariant(int32(42))},
		}
		if attr != nil {
			ev.Fields["AttributeId"] = attr
		}
		return ev
	}
	value := ua.MustVariant(uint32(ua.AttributeIDValue))
	require.True(t, f.srv.ReportAuditEvent(ctx, event("reported", id.AuditWriteUpdateEventType, value), plant.ID()))
	require.True(t, f.srv.ReportAuditEvent(ctx, event("without", id.AuditWriteUpdateEventType, nil), plant.ID()))
	require.NoError(t, f.srv.EmitBaseEvent(plant.ID(), event("emitted", id.AuditWriteUpdateEventType, value)))

	c := f.secured(t, signAndEncrypt, "alice")
	fields := []string{"EventId", "AttributeId", "SourceNode", "EventType", "OldValue", "NewValue"}
	read := func() map[string][]any {
		t.Helper()
		resp, err := c.HistoryReadEvent(ctx, []*ua.HistoryReadValueID{{NodeID: plant.ID()}}, &ua.ReadEventDetails{
			StartTime: at.Add(-time.Hour), EndTime: at.Add(time.Hour), Filter: ua.NewEventFilter().Select(fields...).Build()})
		require.NoError(t, err)
		require.Equal(t, ua.StatusOK, resp.Results[0].StatusCode)
		out := map[string][]any{}
		for _, l := range resp.Results[0].HistoryData.Value.(*ua.HistoryEvent).Events {
			var vs []any
			for _, v := range l.EventFields[1:] {
				vs = append(vs, v.Value())
			}
			out[string(l.EventFields[0].Value().([]byte))] = vs
		}
		return out
	}
	typ, src := ua.NewNumericNodeID(0, id.AuditWriteUpdateEventType), secret.ID()
	attr := uint32(ua.AttributeIDValue)
	want := map[string][]any{
		"reported": {attr, src, typ, denied, denied},
		"without":  {nil, src, typ, denied, denied},
		"emitted":  {attr, src, typ, denied, denied},
	}
	require.Equal(t, want, read())

	replace := func(perform ua.PerformUpdateType, names []string, values ...any) {
		t.Helper()
		for name := range want {
			efl := &ua.HistoryEventFieldList{EventFields: []*ua.Variant{ua.MustVariant([]byte(name))}}
			for _, v := range values {
				efl.EventFields = append(efl.EventFields, ua.MustVariant(v))
			}
			resp, err := c.HistoryUpdateEvents(ctx, &ua.UpdateEventDetails{NodeID: plant.ID(), PerformInsertReplace: perform,
				Filter: ua.NewEventFilter().Select(append([]string{"EventId"}, names...)...).Build(), EventData: []*ua.HistoryEventFieldList{efl}})
			require.NoError(t, err)
			require.Equal(t, ua.StatusOK, resp.Results[0].StatusCode)
			require.False(t, resp.Results[0].OperationResults[0].Uint32()&0x80000000 != 0, "%v", resp.Results[0].OperationResults)
		}
	}
	sourceName, base := "other", ua.NewNumericNodeID(0, id.BaseEventType)
	replace(ua.PerformUpdateTypeReplace, []string{"SourceName"}, sourceName)
	replace(ua.PerformUpdateTypeReplace, []string{"AttributeId"}, uint32(ua.AttributeIDDisplayName))
	require.Equal(t, want, read())
	replace(ua.PerformUpdateTypeReplace, []string{"EventType", "SourceNode"}, base, plant.ID())
	require.Equal(t, want, read())

	// An Update replaces the values too.
	replace(ua.PerformUpdateTypeUpdate, []string{"EventType", "Time", "SourceNode", "SourceName", "Message", "Severity", "ReceiveTime"},
		base, at, plant.ID(), sourceName, ua.NewLocalizedText("m"), uint16(1), at)
	for name, vs := range read() {
		require.Equal(t, []any{src, typ, nil, nil}, vs[1:], name)
		require.Equal(t, want[name][0], vs[0], name)
	}
}
