// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"testing"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// setupMonitoredItemTest creates a server with a subscription and a monitored item for testing.
func setupMonitoredItemTest(t *testing.T) (*MonitoredItemService, *Subscription, *ua.RequestHeader, uint32) {
	t.Helper()
	srv := newTestServer()
	ns, _ := addTestNamespace(srv)

	sess := srv.sb.NewSession()
	sub := NewSubscription()
	sub.srv = srv.SubscriptionService
	sub.Session = sess
	sub.ID = 1
	sub.running = true
	sub.RevisedPublishingInterval = 100

	srv.SubscriptionService.Mu.Lock()
	srv.SubscriptionService.Subs[sub.ID] = sub
	srv.SubscriptionService.Mu.Unlock()

	hdr := &ua.RequestHeader{
		RequestHandle:       1,
		AuthenticationToken: sess.AuthTokenID,
	}

	svc := srv.MonitoredItemService

	// Create a monitored item.
	itemID := svc.NextID()
	mi := &MonitoredItem{
		ID:  itemID,
		Sub: sub,
		Req: &ua.MonitoredItemCreateRequest{
			ItemToMonitor: &ua.ReadValueID{
				NodeID:      ua.NewStringNodeID(ns.ID(), "rw_int32"),
				AttributeID: ua.AttributeIDValue,
			},
			MonitoringMode: ua.MonitoringModeReporting,
			RequestedParameters: &ua.MonitoringParameters{
				ClientHandle:     1,
				SamplingInterval: 100,
				QueueSize:        1,
			},
		},
		Mode: ua.MonitoringModeReporting,
	}

	svc.Mu.Lock()
	svc.Items[itemID] = mi
	svc.Mu.Unlock()

	return svc, sub, hdr, itemID
}

func TestMonitoredItemService_ModifyMonitoredItems(t *testing.T) {
	svc, sub, hdr, itemID := setupMonitoredItemTest(t)

	t.Run("modify existing item", func(t *testing.T) {
		req := &ua.ModifyMonitoredItemsRequest{
			RequestHeader:  hdr,
			SubscriptionID: sub.ID,
			ItemsToModify: []*ua.MonitoredItemModifyRequest{
				{
					MonitoredItemID: itemID,
					RequestedParameters: &ua.MonitoringParameters{
						ClientHandle:     1,
						SamplingInterval: 500,
						QueueSize:        10,
					},
				},
			},
		}
		resp, err := svc.ModifyMonitoredItems(context.Background(), nil, req, 1)
		require.NoError(t, err)

		modResp := resp.(*ua.ModifyMonitoredItemsResponse)
		assert.Equal(t, ua.StatusOK, modResp.ResponseHeader.ServiceResult)
		require.Len(t, modResp.Results, 1)
		assert.Equal(t, ua.StatusOK, modResp.Results[0].StatusCode)
		assert.Equal(t, float64(500), modResp.Results[0].RevisedSamplingInterval)
		assert.Equal(t, uint32(10), modResp.Results[0].RevisedQueueSize)
	})

	t.Run("modify nonexistent item", func(t *testing.T) {
		req := &ua.ModifyMonitoredItemsRequest{
			RequestHeader:  hdr,
			SubscriptionID: sub.ID,
			ItemsToModify: []*ua.MonitoredItemModifyRequest{
				{
					MonitoredItemID: 99999,
					RequestedParameters: &ua.MonitoringParameters{
						SamplingInterval: 200,
					},
				},
			},
		}
		resp, err := svc.ModifyMonitoredItems(context.Background(), nil, req, 2)
		require.NoError(t, err)

		modResp := resp.(*ua.ModifyMonitoredItemsResponse)
		require.Len(t, modResp.Results, 1)
		assert.Equal(t, ua.StatusBadMonitoredItemIDInvalid, modResp.Results[0].StatusCode)
	})

	t.Run("wrong request type", func(t *testing.T) {
		_, err := svc.ModifyMonitoredItems(context.Background(), nil, &ua.ReadRequest{RequestHeader: reqHeader()}, 1)
		assert.Error(t, err)
	})
}

func TestMonitoredItemService_SetTriggering(t *testing.T) {
	svc, sub, hdr, itemID := setupMonitoredItemTest(t)

	// Create a second monitored item to use as a link target.
	linkedID := svc.NextID()
	svc.Mu.Lock()
	svc.Items[linkedID] = &MonitoredItem{
		ID:  linkedID,
		Sub: sub,
		Req: &ua.MonitoredItemCreateRequest{
			ItemToMonitor: &ua.ReadValueID{
				NodeID:      ua.NewStringNodeID(2, "rw_float64"),
				AttributeID: ua.AttributeIDValue,
			},
			RequestedParameters: &ua.MonitoringParameters{ClientHandle: 2},
		},
		Mode: ua.MonitoringModeSampling,
	}
	svc.Mu.Unlock()

	t.Run("set triggering with valid items", func(t *testing.T) {
		req := &ua.SetTriggeringRequest{
			RequestHeader:    hdr,
			SubscriptionID:   sub.ID,
			TriggeringItemID: itemID,
			LinksToAdd:       []uint32{linkedID},
			LinksToRemove:    []uint32{},
		}
		resp, err := svc.SetTriggering(context.Background(), nil, req, 1)
		require.NoError(t, err)

		trigResp := resp.(*ua.SetTriggeringResponse)
		assert.Equal(t, ua.StatusOK, trigResp.ResponseHeader.ServiceResult)
		require.Len(t, trigResp.AddResults, 1)
		assert.Equal(t, ua.StatusOK, trigResp.AddResults[0])
	})

	t.Run("set triggering with invalid trigger item", func(t *testing.T) {
		req := &ua.SetTriggeringRequest{
			RequestHeader:    hdr,
			SubscriptionID:   sub.ID,
			TriggeringItemID: 99999,
			LinksToAdd:       []uint32{linkedID},
		}
		resp, err := svc.SetTriggering(context.Background(), nil, req, 2)
		require.NoError(t, err)

		trigResp := resp.(*ua.SetTriggeringResponse)
		assert.Equal(t, ua.StatusBadMonitoredItemIDInvalid, trigResp.ResponseHeader.ServiceResult)
	})

	t.Run("set triggering with invalid linked item", func(t *testing.T) {
		req := &ua.SetTriggeringRequest{
			RequestHeader:    hdr,
			SubscriptionID:   sub.ID,
			TriggeringItemID: itemID,
			LinksToAdd:       []uint32{99999},
			LinksToRemove:    []uint32{},
		}
		resp, err := svc.SetTriggering(context.Background(), nil, req, 3)
		require.NoError(t, err)

		trigResp := resp.(*ua.SetTriggeringResponse)
		assert.Equal(t, ua.StatusOK, trigResp.ResponseHeader.ServiceResult)
		require.Len(t, trigResp.AddResults, 1)
		assert.Equal(t, ua.StatusBadMonitoredItemIDInvalid, trigResp.AddResults[0])
	})

	t.Run("wrong request type", func(t *testing.T) {
		_, err := svc.SetTriggering(context.Background(), nil, &ua.ReadRequest{RequestHeader: reqHeader()}, 1)
		assert.Error(t, err)
	})
}

// TestSetMonitoringMode_NilSession verifies that SetMonitoringMode does not
// panic when the request has no valid session (srv.Session returns nil).
func TestSetMonitoringMode_NilSession(t *testing.T) {
	mis, sub, _, itemID := setupMonitoredItemTest(t)

	badHdr := &ua.RequestHeader{
		RequestHandle:       99,
		AuthenticationToken: ua.NewByteStringNodeID(0, []byte("bad-session")),
	}
	req := &ua.SetMonitoringModeRequest{
		RequestHeader:    badHdr,
		SubscriptionID:   sub.ID,
		MonitoringMode:   ua.MonitoringModeDisabled,
		MonitoredItemIDs: []uint32{itemID},
	}
	require.NotPanics(t, func() {
		_, err := mis.SetMonitoringMode(context.Background(), nil, req, 1)
		require.ErrorIs(t, err, ua.StatusBadSubscriptionIDInvalid)
	})
}

// TestSetMonitoringMode_UnknownItemID verifies that SetMonitoringMode returns
// BadMonitoredItemIDInvalid (not panic) when the item ID is unknown.
func TestSetMonitoringMode_UnknownItemID(t *testing.T) {
	mis, sub, hdr, _ := setupMonitoredItemTest(t)

	req := &ua.SetMonitoringModeRequest{
		RequestHeader:    hdr,
		SubscriptionID:   sub.ID,
		MonitoringMode:   ua.MonitoringModeDisabled,
		MonitoredItemIDs: []uint32{99999},
	}
	require.NotPanics(t, func() {
		resp, err := mis.SetMonitoringMode(context.Background(), nil, req, 1)
		require.NoError(t, err)
		r := resp.(*ua.SetMonitoringModeResponse)
		require.Equal(t, ua.StatusBadMonitoredItemIDInvalid, r.Results[0])
	})
}

// TestDeleteMonitoredItems_NilSession verifies that DeleteMonitoredItems does
// not panic when Session() returns nil for the request.
func TestDeleteMonitoredItems_NilSession(t *testing.T) {
	mis, sub, _, itemID := setupMonitoredItemTest(t)

	badHdr := &ua.RequestHeader{
		RequestHandle:       99,
		AuthenticationToken: ua.NewByteStringNodeID(0, []byte("bad-session")),
	}
	req := &ua.DeleteMonitoredItemsRequest{
		RequestHeader:    badHdr,
		SubscriptionID:   sub.ID,
		MonitoredItemIDs: []uint32{itemID},
	}
	require.NotPanics(t, func() {
		_, err := mis.DeleteMonitoredItems(context.Background(), nil, req, 1)
		require.ErrorIs(t, err, ua.StatusBadSubscriptionIDInvalid)
	})
}

// TestDeleteMonitoredItems_UnknownItemID verifies that DeleteMonitoredItems
// returns BadMonitoredItemIDInvalid (not panic) for an unknown item ID.
func TestDeleteMonitoredItems_UnknownItemID(t *testing.T) {
	mis, sub, hdr, _ := setupMonitoredItemTest(t)

	req := &ua.DeleteMonitoredItemsRequest{
		RequestHeader:    hdr,
		SubscriptionID:   sub.ID,
		MonitoredItemIDs: []uint32{99999},
	}
	require.NotPanics(t, func() {
		resp, err := mis.DeleteMonitoredItems(context.Background(), nil, req, 1)
		require.NoError(t, err)
		r := resp.(*ua.DeleteMonitoredItemsResponse)
		require.Equal(t, ua.StatusBadMonitoredItemIDInvalid, r.Results[0])
	})
}

// SetTriggering wakes Publish when the triggering item already holds a
// notification, and does not block when the wake-up channel is full.
func TestMonitoredItemService_SetTriggering_WakesPublish(t *testing.T) {
	svc, sub, hdr, itemID := setupMonitoredItemTest(t)
	linkedID := svc.NextID()
	svc.Mu.Lock()
	svc.Items[linkedID] = &MonitoredItem{ID: linkedID, Sub: sub, Mode: ua.MonitoringModeSampling}
	trigger := svc.Items[itemID]
	trigger.Mode = ua.MonitoringModeReporting
	trigger.queue = []*ua.MonitoredItemNotification{{ClientHandle: 1}}
	svc.Mu.Unlock()
	for len(sub.NotifyChannel) > 0 {
		<-sub.NotifyChannel
	}

	setTriggering := func(handle uint32, add, remove []uint32) {
		t.Helper()
		resp, err := svc.SetTriggering(context.Background(), nil, &ua.SetTriggeringRequest{
			RequestHeader: hdr, SubscriptionID: sub.ID, TriggeringItemID: itemID,
			LinksToAdd: add, LinksToRemove: remove,
		}, handle)
		require.NoError(t, err)
		require.Equal(t, ua.StatusOK, resp.(*ua.SetTriggeringResponse).ResponseHeader.ServiceResult)
	}
	setTriggering(1, []uint32{linkedID}, nil)
	require.Len(t, sub.NotifyChannel, 1, "Publish is woken")

	for len(sub.NotifyChannel) < cap(sub.NotifyChannel) {
		sub.NotifyChannel <- &ua.MonitoredItemNotification{}
	}
	setTriggering(2, nil, []uint32{linkedID})
	require.Len(t, sub.NotifyChannel, cap(sub.NotifyChannel), "a full channel does not block")
}

// TestMonitoredItemServices_OfTheSubscription: the subscriptionId qualifies the
// monitoredItemId (Part 4 §5.13.3.2, §5.13.4.2, §5.13.5.2, §5.13.6.2). An
// unknown Subscription, or one of another Session, is
// Bad_SubscriptionIdInvalid, an item of another Subscription
// Bad_MonitoredItemIdInvalid, and nothing changes.
func TestMonitoredItemServices_OfTheSubscription(t *testing.T) {
	svc, sub, hdr, itemID := setupMonitoredItemTest(t)
	ctx := context.Background()
	mine := svc.Items[itemID]

	// Another Subscription of the Session, and one of another Session.
	_, otherHdr := activatedSession(t, svc.SubService.srv)
	second := NewSubscription()
	second.srv, second.Session, second.ID = svc.SubService, sub.Session, 2
	svc.SubService.Mu.Lock()
	svc.SubService.Subs[second.ID] = second
	svc.SubService.Mu.Unlock()
	linkedID := svc.NextID()
	svc.Mu.Lock()
	svc.Items[linkedID] = &MonitoredItem{ID: linkedID, Sub: sub, Req: mine.Req, Mode: ua.MonitoringModeSampling}
	svc.Mu.Unlock()

	params := &ua.MonitoringParameters{ClientHandle: 99, QueueSize: 5, Filter: ua.NewExtensionObject(&ua.AggregateFilter{
		AggregateType: ua.NewNumericNodeID(0, 2342), ProcessingInterval: 1000})}
	services := map[string]func(h *ua.RequestHeader, subID, item uint32) (ua.StatusCode, error){
		"ModifyMonitoredItems": func(h *ua.RequestHeader, subID, item uint32) (ua.StatusCode, error) {
			resp, err := svc.ModifyMonitoredItems(ctx, nil, &ua.ModifyMonitoredItemsRequest{RequestHeader: h, SubscriptionID: subID,
				ItemsToModify: []*ua.MonitoredItemModifyRequest{{MonitoredItemID: item, RequestedParameters: params}, nil}}, 1)
			if err != nil {
				return 0, err
			}
			res := resp.(*ua.ModifyMonitoredItemsResponse).Results
			require.Equal(t, ua.StatusBadMonitoredItemIDInvalid, res[1].StatusCode)
			return res[0].StatusCode, nil
		},
		"SetMonitoringMode": func(h *ua.RequestHeader, subID, item uint32) (ua.StatusCode, error) {
			resp, err := svc.SetMonitoringMode(ctx, nil, &ua.SetMonitoringModeRequest{RequestHeader: h, SubscriptionID: subID,
				MonitoringMode: ua.MonitoringModeDisabled, MonitoredItemIDs: []uint32{item}}, 1)
			if err != nil {
				return 0, err
			}
			return resp.(*ua.SetMonitoringModeResponse).Results[0], nil
		},
		"SetTriggering": func(h *ua.RequestHeader, subID, item uint32) (ua.StatusCode, error) {
			resp, err := svc.SetTriggering(ctx, nil, &ua.SetTriggeringRequest{RequestHeader: h, SubscriptionID: subID,
				TriggeringItemID: item, LinksToAdd: []uint32{linkedID}}, 1)
			if err != nil {
				return 0, err
			}
			return resp.Header().ServiceResult, nil
		},
		"DeleteMonitoredItems": func(h *ua.RequestHeader, subID, item uint32) (ua.StatusCode, error) {
			resp, err := svc.DeleteMonitoredItems(ctx, nil, &ua.DeleteMonitoredItemsRequest{RequestHeader: h, SubscriptionID: subID,
				MonitoredItemIDs: []uint32{item}}, 1)
			if err != nil {
				return 0, err
			}
			return resp.(*ua.DeleteMonitoredItemsResponse).Results[0], nil
		},
	}
	for name, call := range services {
		t.Run(name, func(t *testing.T) {
			_, err := call(hdr, 77, itemID)
			require.ErrorIs(t, err, ua.StatusBadSubscriptionIDInvalid, "unknown Subscription")
			_, err = call(otherHdr, sub.ID, itemID)
			require.ErrorIs(t, err, ua.StatusBadSubscriptionIDInvalid, "Subscription of another Session")
			st, err := call(hdr, second.ID, itemID)
			require.NoError(t, err)
			require.Equal(t, ua.StatusBadMonitoredItemIDInvalid, st, "item of another Subscription")

			svc.Mu.Lock()
			defer svc.Mu.Unlock()
			require.Same(t, mine, svc.Items[itemID])
			require.Equal(t, ua.MonitoringModeReporting, mine.Mode)
			require.Equal(t, uint32(1), mine.Req.RequestedParameters.ClientHandle)
			require.Nil(t, mine.agg)
			require.Empty(t, mine.triggers)
		})
	}

	// A Subscription that goes to another Session, or is deleted, while the
	// request is prepared is not changed either.
	sub.Mu.Lock()
	sub.Session = nil
	sub.Mu.Unlock()
	_, _, err := svc.modifyItems(&ua.ModifyMonitoredItemsRequest{RequestHeader: hdr, SubscriptionID: sub.ID}, nil, nil)
	require.ErrorIs(t, err, ua.StatusBadSubscriptionIDInvalid)
}

// TestSetTriggering_NothingToDo: no links to add or remove (Part 4 §5.13.5.3).
func TestSetTriggering_NothingToDo(t *testing.T) {
	svc, sub, hdr, itemID := setupMonitoredItemTest(t)
	resp, err := svc.SetTriggering(context.Background(), nil, &ua.SetTriggeringRequest{
		RequestHeader: hdr, SubscriptionID: sub.ID, TriggeringItemID: itemID}, 1)
	require.NoError(t, err)
	require.Equal(t, ua.StatusBadNothingToDo, resp.Header().ServiceResult)
}

// TestParseEventFilter: the filter as a value, as CreateMonitoredItems takes the
// others, and the StatusCodes of Part 4 Table 178.
func TestParseEventFilter(t *testing.T) {
	svc, _, _, _ := setupMonitoredItemTest(t)
	sel := []*ua.SimpleAttributeOperand{{
		TypeDefinitionID: ua.NewNumericNodeID(0, id.BaseEventType), BrowsePath: []*ua.QualifiedName{{Name: "Message"}}, AttributeID: ua.AttributeIDValue,
	}}
	for _, v := range []any{ua.EventFilter{SelectClauses: sel}, &ua.EventFilter{SelectClauses: sel}} {
		emi, _, st := svc.parseEventFilter(&ua.ExtensionObject{Value: v})
		require.Equal(t, ua.StatusOK, st, "%T", v)
		require.NotNil(t, emi)
	}
	for _, v := range []any{ua.DataChangeFilter{}, &ua.DataChangeFilter{}, ua.AggregateFilter{}, &ua.AggregateFilter{}} {
		_, _, st := svc.parseEventFilter(&ua.ExtensionObject{Value: v})
		require.Equal(t, ua.StatusBadFilterNotAllowed, st, "%T", v)
	}
	_, _, st := svc.parseEventFilter(&ua.ExtensionObject{Value: &ua.Argument{}})
	require.Equal(t, ua.StatusBadMonitoredItemFilterInvalid, st)
	for _, eo := range []*ua.ExtensionObject{nil, {}, {Value: &ua.EventFilter{}}} {
		_, _, st := svc.parseEventFilter(eo)
		require.Equal(t, ua.StatusBadEventFilterInvalid, st)
	}
}
