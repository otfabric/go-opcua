// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
)

// Bad_MonitoringModeInvalid is the result of the item in CreateMonitoredItems
// (Part 4 §5.13.2.4) and of the service in SetMonitoringMode (§5.13.4.3).
//
// Regression: an unknown mode was taken over.
func TestMonitoringMode_Invalid(t *testing.T) {
	svc, sub, hdr, itemID := setupMonitoredItemTest(t)
	node := svc.Items[itemID].Req.ItemToMonitor.NodeID
	before := svc.Items[itemID].Mode
	for _, mode := range []ua.MonitoringMode{3, 99, math.MaxUint32} {
		resp, err := svc.CreateMonitoredItems(context.Background(), nil, &ua.CreateMonitoredItemsRequest{
			RequestHeader: hdr, SubscriptionID: sub.ID, TimestampsToReturn: ua.TimestampsToReturnBoth,
			ItemsToCreate: []*ua.MonitoredItemCreateRequest{
				{ItemToMonitor: &ua.ReadValueID{NodeID: node, AttributeID: ua.AttributeIDValue}, MonitoringMode: mode},
				{ItemToMonitor: &ua.ReadValueID{NodeID: node, AttributeID: ua.AttributeIDValue}, MonitoringMode: ua.MonitoringModeSampling},
			},
		}, 1)
		require.NoError(t, err)
		res := resp.(*ua.CreateMonitoredItemsResponse).Results
		require.Equal(t, ua.StatusBadMonitoringModeInvalid, res[0].StatusCode)
		require.Equal(t, ua.StatusOK, res[1].StatusCode)

		_, err = svc.SetMonitoringMode(context.Background(), nil, &ua.SetMonitoringModeRequest{
			RequestHeader: hdr, SubscriptionID: sub.ID, MonitoringMode: mode, MonitoredItemIDs: []uint32{itemID}}, 1)
		require.Equal(t, ua.StatusBadMonitoringModeInvalid, err)
		require.Equal(t, before, svc.Items[itemID].Mode)
	}
	for _, mode := range []ua.MonitoringMode{ua.MonitoringModeDisabled, ua.MonitoringModeSampling, ua.MonitoringModeReporting} {
		require.True(t, monitoringModeValid(mode))
	}
}

// ModifyMonitoredItems with a TimestampsToReturn of no enumeration (Part 4
// §5.13.3.3).
//
// Regression: it was ignored.
func TestModifyMonitoredItems_TimestampsToReturnInvalid(t *testing.T) {
	svc, sub, hdr, itemID := setupMonitoredItemTest(t)
	modify := func(ts ua.TimestampsToReturn) error {
		_, err := svc.ModifyMonitoredItems(context.Background(), nil, &ua.ModifyMonitoredItemsRequest{
			RequestHeader: hdr, SubscriptionID: sub.ID, TimestampsToReturn: ts,
			ItemsToModify: []*ua.MonitoredItemModifyRequest{{MonitoredItemID: itemID, RequestedParameters: &ua.MonitoringParameters{}}}}, 1)
		return err
	}
	for _, ts := range []ua.TimestampsToReturn{ua.TimestampsToReturnInvalid, 99} {
		require.Equal(t, ua.StatusBadTimestampsToReturnInvalid, modify(ts))
	}
	require.NoError(t, modify(ua.TimestampsToReturnNeither))
	require.Equal(t, ua.TimestampsToReturnNeither, svc.Items[itemID].timestampsToReturn)
}

// "Negative values are invalid for maxAge" (Part 4 §5.11.2.2).
func TestRead_MaxAgeInvalid(t *testing.T) {
	srv := newTestServer()
	ns, _ := addTestNamespace(srv)
	read := func(age float64) *ua.ReadResponse {
		resp, err := (&AttributeService{srv: srv}).Read(context.Background(), nil, &ua.ReadRequest{RequestHeader: reqHeader(), MaxAge: age,
			NodesToRead: []*ua.ReadValueID{{NodeID: ua.NewStringNodeID(ns.ID(), "rw_int32"), AttributeID: ua.AttributeIDValue}}}, 1)
		require.NoError(t, err)
		return resp.(*ua.ReadResponse)
	}
	for _, age := range []float64{-1, -math.SmallestNonzeroFloat64, math.Inf(-1), math.NaN()} {
		r := read(age)
		require.Equal(t, ua.StatusBadMaxAgeInvalid, r.ResponseHeader.ServiceResult)
		require.Empty(t, r.Results)
	}
	for _, age := range []float64{0, 1, math.MaxInt32, math.Inf(1)} {
		require.Equal(t, ua.StatusOK, read(age).ResponseHeader.ServiceResult)
	}
}

// HistoryRead refuses NEITHER and what is not in the enumeration (Part 4
// §5.11.3.2), but for events (Part 11 §6.5.2.2).
func TestHistoryRead_TimestampsToReturnInvalid(t *testing.T) {
	_, svc, _, v := dataHistoryServer(t)
	read := func(ts ua.TimestampsToReturn) *ua.HistoryReadResponse {
		resp, err := svc.HistoryRead(context.Background(), nil, &ua.HistoryReadRequest{RequestHeader: reqHeader(), TimestampsToReturn: ts,
			HistoryReadDetails: ua.NewExtensionObject(&ua.ReadRawModifiedDetails{StartTime: time.Now().Add(-2 * time.Hour), EndTime: time.Now()}),
			NodesToRead:        []*ua.HistoryReadValueID{{NodeID: v.ID()}}}, 1)
		require.NoError(t, err)
		return resp.(*ua.HistoryReadResponse)
	}
	for _, ts := range []ua.TimestampsToReturn{ua.TimestampsToReturnNeither, ua.TimestampsToReturnInvalid, 99} {
		r := read(ts)
		require.Equal(t, ua.StatusBadTimestampsToReturnInvalid, r.ResponseHeader.ServiceResult, "%v", ts)
		require.Empty(t, r.Results)
	}
	for _, ts := range []ua.TimestampsToReturn{ua.TimestampsToReturnSource, ua.TimestampsToReturnServer, ua.TimestampsToReturnBoth} {
		require.Equal(t, ua.StatusOK, read(ts).ResponseHeader.ServiceResult)
	}
}

// "The Delete enumerated value is not allowed and will result in a
// Bad_InvalidArgument error" (Part 11 §6.9.2.1), as one of no enumeration.
func TestHistoryUpdate_PerformUpdateInvalid(t *testing.T) {
	_, svc, _, v := dataHistoryServer(t)
	for _, perform := range []ua.PerformUpdateType{0, ua.PerformUpdateTypeRemove, 99} {
		res := historyUpdate(t, svc, &ua.UpdateDataDetails{NodeID: v.ID(), PerformInsertReplace: perform,
			UpdateValues: []*ua.DataValue{{EncodingMask: ua.DataValueValue | ua.DataValueSourceTimestamp, Value: ua.MustVariant(int32(-1)), SourceTimestamp: time.Now()}}})
		require.Equal(t, ua.StatusBadInvalidArgument, res[0].StatusCode, "%v", perform)
		require.Empty(t, res[0].OperationResults)
	}
}

// EmitEvent delivers to the event items of the Node, not to the items of its
// other Attributes (Part 4 §7.25).
func TestEmitEvent_DataItems(t *testing.T) {
	f := newSamplerFixture(t)
	node := f.node("rw_int32")
	data := f.add(1, node, nil)
	event := f.add(2, node, func(mi *MonitoredItem) {
		mi.isEvent = true
		mi.evQueueSize = 10
		mi.Req.ItemToMonitor.AttributeID = ua.AttributeIDEventNotifier
	})
	require.NoError(t, f.srv.EmitEvent(node, &ua.EventFieldList{EventFields: []*ua.Variant{ua.MustVariant("e")}}))
	require.Empty(t, data.events)
	require.Empty(t, f.queued(data))
	require.Len(t, event.events, 1)
}
