//go:build interop

// SPDX-License-Identifier: MIT

// o6-python peer for the capability tests that are shared by
// all peers (the *_peer_test.go helpers), both directions:
// go-client-to-o6-python-server and o6-python-client-to-go-server.
// Generated from the O6Python peer tests, then adjusted where o6-python differs
// (the opcua-interop adapters/o6-python/README.md).

package interop

import (
	"context"
	"errors"
	"testing"
	"time"

	opcua "github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

func TestO6PythonServer_FindServers(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/discovery.find-servers/go-client-to-o6-python-server", func(t *testing.T) {
		h := startO6PythonServer(t)
		ctx := shortTestCtx(t)
		servers, err := opcua.FindServers(ctx, h.endpoint)
		if err != nil {
			t.Fatalf("FindServers: %v", err)
		}
		assertFindServersResult(t, servers)
	})
}

func TestGoServer_O6PythonClient_FindServers(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/discovery.find-servers/o6-python-client-to-go-server", func(t *testing.T) {
		requireAdapterOp(t, o6PythonEnv, defaultO6PythonImage, "find-servers")
		endpoint := startGoServer(t)
		result := runO6PythonClient(t, endpoint, "find-servers")
		assertAdapterFindServers(t, result)
	})
}

func TestGoServer_O6PythonClient_EventSubscribe(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/event.subscription/o6-python-client-to-go-server", func(t *testing.T) {
		requireAdapterOp(t, o6PythonEnv, defaultO6PythonImage, "event-subscribe")
		endpoint, srv := startGoServerWithEvents(t)
		result := runPeerEventSubscribe(t, endpoint, srv, runO6PythonClientResult)
		assertPeerEventPayload(t, parseEventSubscribeItem(t, result))
	})
}

func TestGoServer_O6PythonClient_EventEmissionBase(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/event.emission.base/o6-python-client-to-go-server", func(t *testing.T) {
		requireAdapterOp(t, o6PythonEnv, defaultO6PythonImage, "event-subscribe")
		endpoint, srv := startGoServerWithEvents(t)
		result := runPeerEventSubscribe(t, endpoint, srv, runO6PythonClientResult)
		item := parseEventSubscribeItem(t, result)
		if len(item.Events) < 1 {
			t.Fatal("EventEmissionBase: no events received")
		}
		assertPeerEventPayload(t, item)
	})
}

func TestGoServer_O6PythonClient_EventFilterSelectClauses(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/event.filter.select-clauses/o6-python-client-to-go-server", func(t *testing.T) {
		requireAdapterOp(t, o6PythonEnv, defaultO6PythonImage, "event-subscribe")
		endpoint, srv := startGoServerWithEvents(t)
		result := runPeerEventSubscribe(t, endpoint, srv, runO6PythonClientResult)
		item := parseEventSubscribeItem(t, result)
		assertSelectClauses(t, item.SelectClauses)
		for _, want := range baseEventSelectClauses {
			found := false
			for _, g := range item.SelectClauses {
				if g == want {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("selectClauses missing contract field %q; got %v", want, item.SelectClauses)
			}
		}
	})
}

func TestGoServer_O6PythonClient_EventFilterOfType(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/event.filter.of-type/o6-python-client-to-go-server", func(t *testing.T) {
		requireAdapterOp(t, o6PythonEnv, defaultO6PythonImage, "event-subscribe")
		endpoint, srv := startGoServerWithEvents(t)
		result := runPeerEventSubscribeFiltered(t, endpoint, srv, runO6PythonClientResult,
			"--of-type", "i=2041")
		assertPeerEventPayload(t, parseEventSubscribeItem(t, result))
	})
}

func TestGoServer_O6PythonClient_EventFilterSeverityThreshold(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/event.filter.severity-threshold/o6-python-client-to-go-server", func(t *testing.T) {
		requireAdapterOp(t, o6PythonEnv, defaultO6PythonImage, "event-subscribe")
		endpoint, srv := startGoServerWithEvents(t)
		result := runPeerEventSubscribeFiltered(t, endpoint, srv, runO6PythonClientResult,
			"--min-severity", "100")
		assertPeerEventPayload(t, parseEventSubscribeItem(t, result))
	})
}

func TestO6PythonServer_SecureChannelRenewal(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/security.channel.renewal/go-client-to-o6-python-server", func(t *testing.T) {
		h := startO6PythonSecureServer(t)
		assertClientChannelRenewal(t, h.endpoint)
	})
}

func TestGoServer_O6PythonClient_SecureChannelRenewal(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/security.channel.renewal/o6-python-client-to-go-server", func(t *testing.T) {
		assertPeerChannelRenewal(t, o6PythonEnv, defaultO6PythonImage, o6PythonClientPKI)
	})
}

func TestO6PythonServer_HistoryReadContinuation(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/history.read.continuation/go-client-to-o6-python-server", func(t *testing.T) {
		h := startO6PythonServer(t)
		requirePeerNode(t, h.endpoint, "History.Temperature")
		assertPeerHistoryContinuation(t, h.endpoint, false)
	})
}

func TestO6PythonServer_RegisterNodes(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/view.register-nodes/go-client-to-o6-python-server", func(t *testing.T) {
		h := startO6PythonServer(t)
		assertClientRegisterNodes(t, h.endpoint)
	})
}

func TestGoServer_O6PythonClient_RegisterNodes(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/view.register-nodes/o6-python-client-to-go-server", func(t *testing.T) {
		assertPeerRegisterNodes(t, o6PythonEnv, defaultO6PythonImage, runO6PythonClientResult)
	})
}

func TestGoServer_O6PythonClient_AddNodes(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/nodemgmt.add-nodes/o6-python-client-to-go-server", func(t *testing.T) {
		assertPeerAddNodes(t, o6PythonEnv, defaultO6PythonImage, runO6PythonClientResult)
	})
}

func TestGoServer_O6PythonClient_DeleteNodes(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/nodemgmt.delete-nodes/o6-python-client-to-go-server", func(t *testing.T) {
		assertPeerDeleteNodes(t, o6PythonEnv, defaultO6PythonImage, runO6PythonClientResult)
	})
}

func TestO6PythonServer_ModifySubscription(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/subscription.modify/go-client-to-o6-python-server", func(t *testing.T) {
		h := startO6PythonServer(t)
		assertClientModifySubscription(t, h.endpoint)
	})
}

func TestO6PythonServer_ModifyMonitoredItems(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/monitoreditem.modify/go-client-to-o6-python-server", func(t *testing.T) {
		h := startO6PythonServer(t)
		assertClientModifyMonitoredItems(t, h.endpoint)
	})
}

func TestO6PythonServer_SetMonitoringMode(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/monitoreditem.monitoring-mode/go-client-to-o6-python-server", func(t *testing.T) {
		h := startO6PythonServer(t)
		assertClientSetMonitoringMode(t, h.endpoint)
	})
}

func TestO6PythonServer_EventFilterWhereClause(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/event.filter.where-clause/go-client-to-o6-python-server", func(t *testing.T) {
		h := startO6PythonServer(t)
		requirePeerNode(t, h.endpoint, "Events.Source")
		assertPeerEventWhereClause(t, h.endpoint)
	})
}

func TestGoServer_O6PythonClient_SubscriptionLifecycle_PublishingMode(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/subscription.publishing-mode/o6-python-client-to-go-server", func(t *testing.T) {
		assertPeerPublishingMode(t, runO6PythonClientResult)
	})
}

func TestGoServer_O6PythonClient_SubscriptionLifecycle_MonitoringMode(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/monitoreditem.monitoring-mode/o6-python-client-to-go-server", func(t *testing.T) {
		assertPeerMonitoringMode(t, runO6PythonClientResult)
	})
}

func TestGoServer_O6PythonClient_EventFilterSeverityRejects(t *testing.T) {
	requireO6PythonImage(t)
	requireAdapterOp(t, o6PythonEnv, defaultO6PythonImage, "event-subscribe")
	assertPeerEventSeverityRejects(t, runO6PythonClientResult)
}

func TestO6PythonServer_EventQueueOverflow(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/event.queue-overflow/go-client-to-o6-python-server", func(t *testing.T) {
		h := startO6PythonServer(t)
		requirePeerNode(t, h.endpoint, "Events.Source")
		assertPeerEventQueueOverflow(t, h.endpoint)
	})
}

func TestGoServer_O6PythonClient_HistoryReadContinuation(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/history.read.continuation/o6-python-client-to-go-server", func(t *testing.T) {
		requireAdapterOp(t, o6PythonEnv, defaultO6PythonImage, "history-read")
		requireHistoryContinueScenario(t, o6PythonEnv, defaultO6PythonImage)
		endpoint, _, _ := startGoServerWithHistory(t)
		assertHistoryContinuation(t, endpoint, runO6PythonClientResult)
	})
}

func TestGoServer_O6PythonClient_HistoryReadRaw(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/history.read.raw/o6-python-client-to-go-server", func(t *testing.T) {
		requireAdapterOp(t, o6PythonEnv, defaultO6PythonImage, "history-read")
		endpoint, _, _ := startGoServerWithHistory(t)
		node := "nsu=" + interopNamespaceURI + ";s=History.Temperature"
		result := runO6PythonClientResult(t, endpoint, "history-read",
			"--node", node,
			"--start", "2026-07-24T10:00:00Z",
			"--end", "2026-07-24T10:00:20Z",
			"--num-values", "5",
		)
		if !result.Success {
			t.Fatalf("history-read failed: %+v", result)
		}
	})
}

func TestO6PythonServer_MethodValidation(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/method.validation/go-client-to-o6-python-server", func(t *testing.T) {
		h := startO6PythonServer(t)
		c := dialClient(t, h.endpoint)
		ctx, nsIdx := findNS(t, c)
		assertMethodTooFewArgs(t, c, ctx, nsIdx)
	})
}

func TestGoServer_O6PythonClient_SubscribeRevisedFields(t *testing.T) {
	requireO6PythonImage(t)
	endpoint := startGoServer(t)
	result := runO6PythonClientResult(t, endpoint, "subscribe",
		"--node", "nsu="+interopNamespaceURI+";s=Dynamic.Counter",
		"--notifications", "1",
		"--publishing-interval-ms", "200",
		"--timeout-ms", "15000",
	)
	assertSubscribeRevisedFields(t, result)
}

func TestGoServer_O6PythonClient_SubscriptionLifecycle_Revise(t *testing.T) {
	requireO6PythonImage(t)
	endpoint := startGoServer(t)
	result := runO6PythonClientResult(t, endpoint, "subscription-lifecycle",
		"--node", "nsu="+interopNamespaceURI+";s=Access.ReadWrite",
		"--scenario", "revise",
		"--timeout-ms", "15000",
	)
	assertReviseLifecycle(t, result)
}

func TestGoServer_O6PythonClient_SubscriptionLifecycle_Delete(t *testing.T) {
	requireO6PythonImage(t)
	endpoint := startGoServer(t)
	result := runO6PythonClientResult(t, endpoint, "subscription-lifecycle",
		"--node", "nsu="+interopNamespaceURI+";s=Access.ReadWrite",
		"--scenario", "delete",
		"--timeout-ms", "15000",
	)
	if !result.Success {
		t.Fatalf("lifecycle delete failed: serviceResult=%s error=%s raw=%s",
			result.ServiceResult, result.Error, result.Results)
	}
}

func TestO6PythonServer_SubscriptionRecoveryReconnect(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/subscription.recovery.reconnect/go-client-to-o6-python-server", func(t *testing.T) {
		h := startO6PythonServer(t)
		outcome := runReconnectRecovery(t, h.endpoint)
		t.Logf("o6-python recovery outcome=%s", outcome)
		if outcome == "" {
			t.Fatal("empty recovery outcome")
		}
	})
}

func TestO6PythonServer_TranslateBrowsePath(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/translate.browse-path/go-client-to-o6-python-server", func(t *testing.T) {
		h := startO6PythonServer(t)
		c := dialClient(t, h.endpoint)
		ctx := shortTestCtx(t)
		node, err := c.NodeFromPath(ctx, "Server")
		if err != nil {
			t.Fatalf("NodeFromPath(Server): %v", err)
		}
		if node == nil || node.ID == nil {
			t.Fatal("NodeFromPath(Server): nil NodeID")
		}
		t.Logf("TranslateBrowsePath Server → %s", node.ID)
	})
}

func TestGoServer_O6PythonClient_TranslateBrowsePath(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/translate.browse-path/o6-python-client-to-go-server", func(t *testing.T) {
		requireAdapterOp(t, o6PythonEnv, defaultO6PythonImage, "translate")
		endpoint := startGoServer(t)
		result := runO6PythonClient(t, endpoint, "translate",
			"--starting-node", "i=85",
			"--path", "Server",
		)
		assertAdapterTranslateServer(t, result)
	})
}

func TestO6PythonServer_EventSubscription(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/event.subscription/go-client-to-o6-python-server", func(t *testing.T) {
		h := startO6PythonServer(t)
		requirePeerNode(t, h.endpoint, "Events.Source")
		ef := subscribePeerBaseEvent(t, h.endpoint, false, false)
		assertPeerBaseEventFields(t, ef)
	})
}

func TestO6PythonServer_EventNotificationDecode(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/event.notification.decode/go-client-to-o6-python-server", func(t *testing.T) {
		h := startO6PythonServer(t)
		requirePeerNode(t, h.endpoint, "Events.Source")
		ef := subscribePeerBaseEvent(t, h.endpoint, false, false)
		assertPeerBaseEventFields(t, ef)
	})
}

func TestO6PythonServer_EventFilterSelectClauses(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/event.filter.select-clauses/go-client-to-o6-python-server", func(t *testing.T) {
		h := startO6PythonServer(t)
		requirePeerNode(t, h.endpoint, "Events.Source")
		ef := subscribePeerBaseEvent(t, h.endpoint, false, false)
		if len(ef.EventFields) < 6 {
			t.Fatalf("selectClauses fields=%d, want >=6", len(ef.EventFields))
		}
	})
}

func TestO6PythonServer_EventFilterOfType(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/event.filter.of-type/go-client-to-o6-python-server", func(t *testing.T) {
		h := startO6PythonServer(t)
		requirePeerNode(t, h.endpoint, "Events.Source")
		ef := subscribePeerBaseEvent(t, h.endpoint, true, false)
		assertPeerBaseEventFields(t, ef)
	})
}

func TestO6PythonServer_EventFilterSeverityThreshold(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/event.filter.severity-threshold/go-client-to-o6-python-server", func(t *testing.T) {
		h := startO6PythonServer(t)
		requirePeerNode(t, h.endpoint, "Events.Source")
		ef := subscribePeerBaseEvent(t, h.endpoint, false, true)
		assertPeerBaseEventFields(t, ef)
	})
}

func TestO6PythonServer_TrustedCert_Accepted(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/security.cert.trusted/go-client-to-o6-python-server", func(t *testing.T) {
		h := startO6PythonSecureServer(t)
		c := dialSecureClient(t, h.endpoint, "Basic256Sha256", "SignAndEncrypt")
		ctx, nsIdx := findNS(t, c)
		v, err := c.Node(ua.NewStringNodeID(nsIdx, "Scalar.Int32")).Value(ctx)
		if err != nil {
			t.Fatalf("Value(Scalar.Int32): %v", err)
		}
		got, ok := v.Value().(int32)
		if !ok {
			t.Fatalf("Scalar.Int32 type %T, want int32", v.Value())
		}
		const want int32 = -123456789
		if got != want {
			t.Errorf("Scalar.Int32: got %d, want %d", got, want)
		}
	})
}

func TestO6PythonServer_HistoryReadRaw(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/history.read.raw/go-client-to-o6-python-server", func(t *testing.T) {
		h := startO6PythonServer(t)
		requirePeerNode(t, h.endpoint, "History.Temperature")
		assertPeerHistoryRaw(t, h.endpoint)
	})
}

func TestO6PythonServer_SubscribeTimestampsToReturn(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/subscription.timestamps/go-client-to-o6-python-server", func(t *testing.T) {
		h := startO6PythonServer(t)
		assertPeerSubscribeTimestamps(t, h.endpoint)
	})
}

func TestGoServer_O6PythonClient_SubscribeTimestamps(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/subscription.timestamps/o6-python-client-to-go-server", func(t *testing.T) {
		requireAdapterOp(t, o6PythonEnv, defaultO6PythonImage, "subscribe")
		endpoint := startGoServer(t)
		assertAdapterSubscribeTimestamps(t, endpoint, runO6PythonClientResult)
	})
}

func TestGoLDS_O6PythonServerRegisters(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/discovery.lds-registration/o6-python-server-to-go-lds", func(t *testing.T) {
		assertPeerServerRegistersWithGoLDS(t, o6PythonEnv, defaultO6PythonImage)
	})
}

func TestGoLDS_O6PythonClient_RegisterServer(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/discovery.register-server/o6-python-client-to-go-lds", func(t *testing.T) {
		assertClientRegistersWithGoLDS(t, o6PythonEnv, defaultO6PythonImage)
	})
}

// ---------------------------------------------------------------------------
// Hand-written: capabilities where o6-python needs its own gate or check
// ---------------------------------------------------------------------------

// TestO6PythonServer_DataChangeFilter: the absolute deadband, the trigger and
// the sampling interval of the o6-python server (serverFeatures "deadband").
// It does not declare "percent-deadband": o6 builds open62541 without
// UA_ENABLE_DA, which answers a percent deadband with
// Bad_MonitoredItemFilterUnsupported (opcua-interop
// adapters/o6-python/README.md, finding 5).
func TestO6PythonServer_DataChangeFilter(t *testing.T) {
	requireO6PythonImage(t)
	h := startO6PythonServer(t)
	assertPeerDataChangeFilter(t, h.endpoint, dirGoClientToO6PythonServer)
}

func TestGoServer_O6PythonClient_SamplingInterval(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/monitoreditem.sampling-interval/o6-python-client-to-go-server", func(t *testing.T) {
		assertPeerClientSamplingInterval(t, runO6PythonClient)
	})
}

func TestGoServer_O6PythonClient_Deadband(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/monitoreditem.deadband/o6-python-client-to-go-server", func(t *testing.T) {
		requireAdapterClientFeature(t, o6PythonEnv, defaultO6PythonImage, "deadband")
		assertPeerClientDeadband(t, runO6PythonClient, runO6PythonClientResult)
	})
}

func TestGoServer_O6PythonClient_PercentDeadband(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/monitoreditem.percent-deadband/o6-python-client-to-go-server", func(t *testing.T) {
		requireAdapterClientFeature(t, o6PythonEnv, defaultO6PythonImage, "deadband")
		assertPeerClientPercentDeadband(t, runO6PythonClient, runO6PythonClientResult)
	})
}

func TestGoServer_O6PythonClient_Trigger(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/monitoreditem.trigger/o6-python-client-to-go-server", func(t *testing.T) {
		requireAdapterClientFeature(t, o6PythonEnv, defaultO6PythonImage, "deadband")
		assertPeerClientTrigger(t, runO6PythonClient, runO6PythonClientResult)
	})
}

// TestO6PythonServer_AddNodes / _DeleteNodes: o6 starts open62541 with
// allPermissionsForAnonymous (opcua-interop adapters/o6-python/README.md,
// finding 10), so every session may add and delete nodes.
func TestO6PythonServer_AddNodes(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/nodemgmt.add-nodes/go-client-to-o6-python-server", func(t *testing.T) {
		requireServerFeature(t, o6PythonEnv, defaultO6PythonImage, "node-management")
		h := startO6PythonServer(t)
		assertClientNodeManagement(t, h.endpoint, false)
	})
}

func TestO6PythonServer_DeleteNodes(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/nodemgmt.delete-nodes/go-client-to-o6-python-server", func(t *testing.T) {
		requireServerFeature(t, o6PythonEnv, defaultO6PythonImage, "node-management")
		h := startO6PythonServer(t)
		assertClientNodeManagement(t, h.endpoint, true)
	})
}

// TestO6PythonServer_ClientRepublish: Republish of a sequence number the
// server does not hold must fail with BadMessageNotAvailable (Part 4 §5.14.6.3).
func TestO6PythonServer_ClientRepublish(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/subscription.client.republish/go-client-to-o6-python-server", func(t *testing.T) {
		h := startO6PythonServer(t)
		c := dialClient(t, h.endpoint)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		notifyCh := make(chan *opcua.PublishNotificationData, 4)
		sub, err := c.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: 200 * time.Millisecond}, notifyCh)
		if err != nil {
			t.Fatalf("Subscribe: %v", err)
		}
		cleanup.Register(t, func() { _ = sub.Cancel(ctx) })
		_, err = c.Republish(ctx, sub.SubscriptionID, 4242)
		if !errors.Is(err, ua.StatusBadMessageNotAvailable) {
			t.Fatalf("Republish: %v, want BadMessageNotAvailable", err)
		}
	})
}

// TestO6PythonServer_ClientTransferSubscriptions: TransferSubscriptions of a
// live subscription of the session itself.
func TestO6PythonServer_ClientTransferSubscriptions(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/subscription.client.transfer/go-client-to-o6-python-server", func(t *testing.T) {
		h := startO6PythonServer(t)
		c := dialClient(t, h.endpoint)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		notifyCh := make(chan *opcua.PublishNotificationData, 4)
		sub, err := c.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: 200 * time.Millisecond}, notifyCh)
		if err != nil {
			t.Fatalf("Subscribe: %v", err)
		}
		// The subscription belongs to this session, as in
		// TestOpen62541Server_ClientTransferSubscriptions: two anonymous
		// sessions on a None channel carry no identity to compare and are
		// refused (Bad_UserAccessDenied, as UA-.NETStandard does); the other
		// identities are TestO6PythonServer_TransferSubscriptionsIdentity.
		resp, err := c.TransferSubscriptions(ctx, []uint32{sub.SubscriptionID}, false)
		if err != nil {
			t.Fatalf("TransferSubscriptions: %v", err)
		}
		if len(resp.Results) != 1 || resp.Results[0].StatusCode != ua.StatusOK {
			sc := ua.StatusBad
			if len(resp.Results) == 1 {
				sc = resp.Results[0].StatusCode
			}
			t.Fatalf("TransferSubscriptions result %v, want Good", sc)
		}
	})
}

// TestO6PythonServer_DiscoveryServer pins why the discovery rows of the
// o6-python server are unsupported: the adapter does not run o6 as a Local
// Discovery Server (no --lds; opcua-interop adapters/o6-python/README.md
// "Not provided"), so the server has no FindServersOnNetwork and refuses the
// registration of the go-opcua server with Bad_ServiceUnsupported.
func TestO6PythonServer_DiscoveryServer(t *testing.T) {
	requireO6PythonImage(t)
	h := startO6PythonServer(t)
	ctx := shortTestCtx(t)
	if _, err := opcua.FindServersOnNetwork(ctx, h.endpoint); err == nil {
		t.Error("FindServersOnNetwork on the o6-python server succeeded; the adapter runs no LDS-ME")
	} else {
		t.Logf("FindServersOnNetwork: %v", err)
	}

	events := make(chan server.RegistrationEvent, 16)
	srv, err := server.New(
		server.ListenOn("127.0.0.1:0"),
		server.EndPoint("localhost", 0),
		server.InsecureNoSecurity(),
		server.EnableAuthMode(ua.UserTokenTypeAnonymous),
		server.ApplicationURI("urn:otfabric:go-opcua:interop:registrant"),
		server.WithDiscoveryRegistration(h.endpoint,
			server.RegisterInsecure(),
			server.RegisterEventHandler(func(e server.RegistrationEvent) {
				select {
				case events <- e:
				default:
				}
			}),
		),
	)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	if err := srv.Start(context.Background()); err != nil {
		t.Fatalf("server.Start: %v", err)
	}
	defer func() { _ = srv.Close() }()
	t.Run("coverage/discovery.lds-registration/go-client-to-o6-python-server", func(t *testing.T) {
		select {
		case e := <-events:
			if !errors.Is(e.Err, ua.StatusBadServiceUnsupported) {
				t.Fatalf("registration with the o6-python server: service=%s err=%v online=%v, want Bad_ServiceUnsupported "+
					"(promote discovery.lds-registration go-client-to-o6-python-server if the adapter runs an LDS)", e.Service, e.Err, e.Online)
			}
			t.Logf("registration via %s refused: %v", e.Service, e.Err)
		case <-time.After(discoveryWait):
			t.Fatal("no registration attempt was reported")
		}
	})
}

func TestO6PythonServer_ChunkedSecureMessages(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/transport.chunking.secure/go-client-to-o6-python-server", func(t *testing.T) {
		assertPeerChunkedSecure(t, startO6PythonSecureServer(t).endpoint)
	})
}

func TestO6PythonServer_SetTriggering(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/monitoreditem.set-triggering/go-client-to-o6-python-server", func(t *testing.T) {
		h := startO6PythonServer(t)
		requireSetTriggering(t, h.endpoint)
	})
}

func TestO6PythonServer_TransferSubscriptionsIdentity(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/subscription.client.transfer.anonymous/go-client-to-o6-python-server", func(t *testing.T) {
		assertPeerTransferAnonymous(t, startO6PythonSecureServer(t).endpoint, ua.StatusOK)
	})
	t.Run("coverage/subscription.client.transfer.other-identity/go-client-to-o6-python-server", func(t *testing.T) {
		// Part 4 §5.14.7: a Subscription of test-user does not move to an
		// anonymous session.
		endpoint := startO6PythonSecureServer(t).endpoint
		if got := transferBetween(t, dialSecureUser(t, endpoint, "test-user", "test-password"), dialSecureAnonymous(t, endpoint)); got != ua.StatusBadUserAccessDenied {
			t.Fatalf("test-user → anonymous: %v, want BadUserAccessDenied", got)
		}
	})
}

// TestO6PythonServer_AddDeleteReferences: AddReferences and DeleteReferences
// of the open62541 core, open to every session as AddNodes is.
func TestO6PythonServer_AddDeleteReferences(t *testing.T) {
	requireO6PythonImage(t)
	h := startO6PythonServer(t)
	t.Run("coverage/nodemgmt.add-references/go-client-to-o6-python-server", func(t *testing.T) {
		assertPeerAddDeleteReferences(t, h.endpoint)
	})
	t.Run("coverage/nodemgmt.delete-references/go-client-to-o6-python-server", func(t *testing.T) {
		assertPeerAddDeleteReferences(t, h.endpoint)
	})
}

func TestO6PythonServer_Diagnostics(t *testing.T) {
	requireO6PythonImage(t)
	h := startO6PythonServer(t)
	t.Run("coverage/diagnostics.server-summary/go-client-to-o6-python-server", func(t *testing.T) {
		assertPeerServerDiagnostics(t, h.endpoint)
	})
	t.Run("coverage/diagnostics.return-diagnostics/go-client-to-o6-python-server", func(t *testing.T) {
		assertPeerReturnDiagnostics(t, h.endpoint)
	})
}

// Server diagnostics of go-opcua read by the peer client
// (assertGoServerDiagnosticsFromPeer, diagnostics_peer_test.go).
func TestGoServer_O6PythonClient_Diagnostics(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/diagnostics.server-summary/o6-python-client-to-go-server", func(t *testing.T) {
		assertGoServerDiagnosticsFromPeer(t, o6PythonEnv, defaultO6PythonImage, runO6PythonClientResult)
	})
}

// TestGoServer_O6PythonClient_Units: ConformanceUnits of the go-opcua server with
// the o6-python client (units_peer_test.go).
func TestGoServer_O6PythonClient_Units(t *testing.T) {
	requireO6PythonImage(t)
	p := unitPeer{env: o6PythonEnv, image: defaultO6PythonImage, run: runO6PythonClientResult, noFields: true}
	t.Run("coverage/info.server-capabilities/o6-python-client-to-go-server", p.assertServerCapabilities)
	t.Run("coverage/session.parallel/o6-python-client-to-go-server", p.assertParallelSessions)
	t.Run("coverage/subscription.semantics-changed/o6-python-client-to-go-server", p.assertSemanticsChanged)
	t.Run("coverage/write.full-array-only/o6-python-client-to-go-server", p.assertFullArrayOnly)
	t.Run("coverage/subscription.server.publish-queue/o6-python-client-to-go-server", p.assertPublishQueue)
	t.Run("coverage/security.role-permissions/o6-python-client-to-go-server", p.assertRolePermissions)
	t.Run("coverage/info.views-folder/o6-python-client-to-go-server", p.assertViewsFolder)
	t.Run("coverage/info.locations/o6-python-client-to-go-server", p.assertLocations)
	t.Run("coverage/info.namespace-metadata/o6-python-client-to-go-server", p.assertNamespaceMetadata)
	t.Run("coverage/info.custom-types/o6-python-client-to-go-server", p.assertCustomTypes)
	t.Run("coverage/info.engineering-units/o6-python-client-to-go-server", p.assertEngineeringUnits)
	t.Run("coverage/info.estimated-return-time/o6-python-client-to-go-server", p.assertEstimatedReturnTime)
	t.Run("coverage/diagnostics.sampling-intervals/o6-python-client-to-go-server", p.assertSamplingIntervals)
}

// TestO6PythonServer_Units: ConformanceUnits of the go-opcua client with the
// o6-python server (units_c2peer_test.go).
func TestO6PythonServer_Units(t *testing.T) {
	h := startO6PythonServer(t)
	t.Run("coverage/discovery.find-servers-uri/go-client-to-o6-python-server", func(t *testing.T) { assertFindServersURI(t, h.endpoint) })
	t.Run("coverage/session.client.keep-alive/go-client-to-o6-python-server", func(t *testing.T) { assertSessionKeepAlive(t, h.endpoint) })
	t.Run("coverage/read.structure/go-client-to-o6-python-server", func(t *testing.T) { assertReadStructure(t, h.endpoint) })
	t.Run("coverage/subscription.client.structure/go-client-to-o6-python-server", func(t *testing.T) { assertMonitorStructure(t, h.endpoint) })
	t.Run("coverage/subscription.client.index-range/go-client-to-o6-python-server", func(t *testing.T) { assertMonitorIndexRange(t, h.endpoint) })
	t.Run("coverage/subscription.client.multiple/go-client-to-o6-python-server", func(t *testing.T) { assertMultipleSubscriptions(t, h.endpoint) })
	t.Run("coverage/subscription.client.get-monitored-items/go-client-to-o6-python-server", func(t *testing.T) { assertGetMonitoredItems(t, h.endpoint) })
	t.Run("coverage/subscription.client.resend-data/go-client-to-o6-python-server", func(t *testing.T) { assertResendData(t, h.endpoint) })
	t.Run("coverage/nodemgmt.nodeid-types/go-client-to-o6-python-server", func(t *testing.T) { assertNodeIDTypes(t, h.endpoint) })
}

// TestO6PythonServer_GetEndpoints: GetEndpoints of the secured o6-python server.
func TestO6PythonServer_GetEndpoints(t *testing.T) {
	t.Run("coverage/discovery.get-endpoints/go-client-to-o6-python-server", func(t *testing.T) {
		assertGetEndpoints(t, startO6PythonSecureServer(t).endpoint, o6PythonServerPKI)
	})
}

// TestO6PythonServer_ClientDefaultCertificate: the default certificate of the
// go-opcua client with the secured o6-python server.
func TestO6PythonServer_ClientDefaultCertificate(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/security.client.default-certificate/go-client-to-o6-python-server", func(t *testing.T) {
		assertClientDefaultCertificate(t, o6PythonEnv, defaultO6PythonImage, o6PythonServerPKI)
	})
}

// TestGoServer_O6PythonClient_DefaultCertificate: the default certificate of the
// go-opcua server with the o6-python client (default_certificate_peer_test.go).
func TestGoServer_O6PythonClient_DefaultCertificate(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/security.default-certificate/o6-python-client-to-go-server", func(t *testing.T) {
		assertDefaultCertificate(t, o6PythonEnv, defaultO6PythonImage, o6PythonClientPKI)
	})
}
