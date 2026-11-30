// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/ua"
)

// TestCheckPublishedDataSet: what a client may configure as a PublishedDataSet
// (OPC 10000-14 §9.1.3.7.6).
func TestCheckPublishedDataSet(t *testing.T) {
	s := newTestServer()
	rt, err := pubsub.New(pubsub.NewConfiguration(nil))
	require.NoError(t, err)
	m := &pubsubModel{s: s, rt: rt}
	ctx := context.Background()
	gone := context.WithValue(ctx, methodCallerKey{}, &MethodCaller{SessionID: ua.NewStringNodeID(1, "gone"), SecurityMode: ua.MessageSecurityModeNone})
	s.cfg.accessController = noReads{}
	items := pubsub.PublishedDataItems("x", pubsub.Var("v", ua.NewStringNodeID(1, "x"), ua.TypeIDInt32))
	require.Equal(t, ua.StatusOK, m.checkPublishedDataSet(ctx, items), "the application decides")
	require.Equal(t, ua.StatusBadUserAccessDenied, m.checkPublishedDataSet(gone, items))
	require.Equal(t, ua.StatusOK, m.checkPublishedDataSet(gone, &ua.PublishedDataSetDataType{}))
	require.Equal(t, ua.StatusOK, m.checkGroupWriters(ctx, &ua.WriterGroupDataType{}), "the application decides")
	require.Equal(t, ua.StatusOK, m.checkGroupWriters(gone, nil, &ua.WriterGroupDataType{DataSetWriters: []*ua.DataSetWriterDataType{nil, {}}}))
	require.Equal(t, ua.StatusOK, m.checkPublishedDataSet(gone, pubsub.PublishedActions("a", nil, nil)))
	require.Equal(t, ua.StatusOK, m.checkPublishedDataSet(gone, pubsub.PublishedActionMethods("a", nil, nil, nil, []*ua.ActionMethodDataType{nil, {}})))

	// Audit events need the RolePermissions of their types, whichever the
	// AccessController; the notifier need not exist.
	events := func(where *ua.ContentFilter) *ua.PublishedDataSetDataType {
		return &ua.PublishedDataSetDataType{DataSetSource: ua.NewExtensionObject(&ua.PublishedEventsDataType{
			EventNotifier: ua.NewStringNodeID(1, "absent"), Filter: where})}
	}
	ofType := func(id uint32) *ua.ContentFilterElement {
		return &ua.ContentFilterElement{FilterOperator: ua.FilterOperatorOfType,
			FilterOperands: []*ua.ExtensionObject{ua.NewExtensionObject(&ua.LiteralOperand{Value: ua.MustVariant(ua.NewNumericNodeID(0, id))})}}
	}
	require.Equal(t, ua.StatusBadUserAccessDenied, m.checkPublishedDataSet(gone, events(nil)))
	require.Equal(t, ua.StatusBadUserAccessDenied, m.checkPublishedDataSet(gone, events(&ua.ContentFilter{Elements: []*ua.ContentFilterElement{ofType(id.AuditEventType)}})))
	require.Equal(t, ua.StatusOK, m.checkPublishedDataSet(gone, events(&ua.ContentFilter{Elements: []*ua.ContentFilterElement{ofType(id.SystemEventType)}})))
	// The session security diagnostics are for SecurityAdmin.
	s.diag = &serverDiagnostics{}
	require.Equal(t, ua.StatusBadUserAccessDenied, s.checkPublishedEvents(gone, nil, &ua.PublishedEventsDataType{
		EventNotifier: ua.NewNumericNodeID(0, id.ServerServerDiagnosticsSessionsDiagnosticsSummarySessionSecurityDiagnosticsArray)}))
}

func TestEventTypeOf(t *testing.T) {
	lit := func(v any) *ua.ExtensionObject {
		return ua.NewExtensionObject(&ua.LiteralOperand{Value: ua.MustVariant(v)})
	}
	elem := func(i uint32) *ua.ExtensionObject { return ua.NewExtensionObject(&ua.ElementOperand{Index: i}) }
	el := func(op ua.FilterOperator, operands ...*ua.ExtensionObject) *ua.ContentFilterElement {
		return &ua.ContentFilterElement{FilterOperator: op, FilterOperands: operands}
	}
	typ := ua.NewNumericNodeID(0, id.SystemEventType)
	ofType := el(ua.FilterOperatorOfType, lit(typ))
	null := el(ua.FilterOperatorIsNull, lit(int32(1)))
	for name, tc := range map[string]struct {
		els  []*ua.ContentFilterElement
		want *ua.NodeID
	}{
		"none":            {},
		"null":            {els: []*ua.ContentFilterElement{nil}},
		"OfType":          {els: []*ua.ContentFilterElement{ofType}, want: typ},
		"other operator":  {els: []*ua.ContentFilterElement{el(ua.FilterOperatorNot, elem(1)), ofType}},
		"And, first":      {els: []*ua.ContentFilterElement{el(ua.FilterOperatorAnd, elem(1), elem(2)), ofType, null}, want: typ},
		"And, second":     {els: []*ua.ContentFilterElement{el(ua.FilterOperatorAnd, elem(1), elem(2)), null, ofType}, want: typ},
		"And, nested":     {els: []*ua.ContentFilterElement{el(ua.FilterOperatorAnd, elem(1), elem(2)), null, el(ua.FilterOperatorAnd, elem(3), elem(4)), null, ofType}, want: typ},
		"And, without":    {els: []*ua.ContentFilterElement{el(ua.FilterOperatorAnd, elem(1), elem(2)), null, null}},
		"And of itself":   {els: []*ua.ContentFilterElement{el(ua.FilterOperatorAnd, elem(0), elem(0))}},
		"And, missing":    {els: []*ua.ContentFilterElement{el(ua.FilterOperatorAnd, nil, elem(9))}},
		"And, three":      {els: []*ua.ContentFilterElement{el(ua.FilterOperatorAnd, elem(1), elem(2), elem(3)), null, null, ofType}},
		"Or":              {els: []*ua.ContentFilterElement{el(ua.FilterOperatorOr, elem(1), elem(2)), ofType, null}},
		"OfType, two":     {els: []*ua.ContentFilterElement{el(ua.FilterOperatorOfType, lit(typ), lit(typ))}},
		"OfType, null":    {els: []*ua.ContentFilterElement{el(ua.FilterOperatorOfType, nil)}},
		"OfType, element": {els: []*ua.ContentFilterElement{el(ua.FilterOperatorOfType, elem(1)), ofType}},
		"OfType, no id":   {els: []*ua.ContentFilterElement{el(ua.FilterOperatorOfType, lit(int32(1)))}},
	} {
		require.True(t, tc.want.Equal(eventTypeOf(&ua.ContentFilter{Elements: tc.els}, 0)) || tc.want == nil && eventTypeOf(&ua.ContentFilter{Elements: tc.els}, 0) == nil, name)
	}
	require.Nil(t, eventTypeOf(nil, 0))
}
