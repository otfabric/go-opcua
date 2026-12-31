//go:build interop

// SPDX-License-Identifier: MIT

// The awcullen peer in the capability tests shared by all peers (the helpers of
// the *_peer_test.go files), both directions. Where awcullen/opcua deviates, the
// deviation is pinned by a test that the unsupported row of
// testdata/ledger-awcullen.json names.

package interop

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"testing"
	"time"

	opcua "github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
)

// ---------------------------------------------------------------------------
// Discovery
// ---------------------------------------------------------------------------

func TestAwcullenServer_Discovery(t *testing.T) {
	h := startAwcullenSecureServer(t)
	t.Run("coverage/discovery.endpoints/go-client-to-awcullen-server", func(t *testing.T) {
		eps, err := opcua.GetEndpoints(shortTestCtx(t), h.endpoint)
		if err != nil {
			t.Fatalf("GetEndpoints: %v", err)
		}
		got := map[string]bool{}
		for _, ep := range eps {
			got[ep.SecurityPolicyURI+" "+ep.SecurityMode.String()] = true
		}
		// The profiles the adapter declares.
		for _, want := range []struct {
			policy string
			mode   ua.MessageSecurityMode
		}{
			{ua.SecurityPolicyURINone, ua.MessageSecurityModeNone},
			{ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSign},
			{ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSignAndEncrypt},
			{ua.SecurityPolicyURIAes128Sha256RsaOaep, ua.MessageSecurityModeSignAndEncrypt},
			{ua.SecurityPolicyURIAes256Sha256RsaPss, ua.MessageSecurityModeSignAndEncrypt},
		} {
			if !got[want.policy+" "+want.mode.String()] {
				t.Errorf("no endpoint with %s %v: %v", want.policy, want.mode, setKeys(got))
			}
		}
	})
	t.Run("coverage/discovery.get-endpoints/go-client-to-awcullen-server", func(t *testing.T) {
		assertGetEndpoints(t, h.endpoint, awcullenServerPKI)
	})
	t.Run("coverage/discovery.find-servers/go-client-to-awcullen-server", func(t *testing.T) {
		servers, err := opcua.FindServers(shortTestCtx(t), h.endpoint)
		if err != nil {
			t.Fatalf("FindServers: %v", err)
		}
		assertFindServersResult(t, servers)
	})
	t.Run("coverage/discovery.find-servers-uri/go-client-to-awcullen-server", func(t *testing.T) { assertFindServersURI(t, h.endpoint) })
}

// TestAwcullenServer_DiscoveryServerUnsupported pins why the discovery rows of a
// Local Discovery Server are unsupported for the awcullen server: it answers
// FindServersOnNetwork and RegisterServer with BadServiceUnsupported.
func TestAwcullenServer_DiscoveryServerUnsupported(t *testing.T) {
	h := startAwcullenServer(t)
	ctx := shortTestCtx(t)
	if _, err := opcua.FindServersOnNetwork(ctx, h.endpoint); !errors.Is(err, ua.StatusBadServiceUnsupported) {
		t.Errorf("FindServersOnNetwork: %v, want BadServiceUnsupported", err)
	}
	_, err := dialClient(t, h.endpoint).RegisterServer(ctx, &ua.RegisteredServer{
		ServerURI:     "urn:otfabric:go-opcua:interop:registrant",
		ProductURI:    "urn:otfabric:go-opcua:interop",
		ServerNames:   []*ua.LocalizedText{ua.NewLocalizedText("registrant")},
		ServerType:    ua.ApplicationTypeServer,
		DiscoveryURLs: []string{"opc.tcp://localhost:4840"},
		IsOnline:      true,
	})
	if !errors.Is(err, ua.StatusBadServiceUnsupported) {
		t.Errorf("RegisterServer: %v, want BadServiceUnsupported", err)
	}
}

func TestGoServer_AwcullenClient_Discovery(t *testing.T) {
	requireAwcullenImage(t)
	endpoint := startSecureGoServer(t)
	t.Run("coverage/discovery.endpoints/awcullen-client-to-go-server", func(t *testing.T) {
		r := runAwcullenClient(t, endpoint, "endpoints")
		var eps []struct {
			SecurityPolicy string `json:"securityPolicy"`
			SecurityMode   string `json:"securityMode"`
		}
		if err := json.Unmarshal(r.Results, &eps); err != nil {
			t.Fatalf("results: %v: %s", err, r.Results)
		}
		got := map[string]bool{}
		for _, ep := range eps {
			got[ep.SecurityPolicy+" "+ep.SecurityMode] = true
		}
		// The list the go-opcua client reads from the same server.
		want, err := opcua.GetEndpoints(shortTestCtx(t), endpoint)
		if err != nil {
			t.Fatalf("GetEndpoints: %v", err)
		}
		if len(eps) != len(want) {
			t.Errorf("%d endpoints, want %d", len(eps), len(want))
		}
		for _, ep := range want {
			if mode := ep.SecurityMode; !got[ep.SecurityPolicyURI+" "+awcullenModeNames[mode]] {
				t.Errorf("no endpoint with %s %v: %v", ep.SecurityPolicyURI, mode, setKeys(got))
			}
		}
	})
	t.Run("coverage/discovery.find-servers/awcullen-client-to-go-server", func(t *testing.T) {
		assertAdapterFindServers(t, runAwcullenClient(t, endpoint, "find-servers"))
	})
}

// awcullenModeNames are the MessageSecurityModes as the adapter prints them.
var awcullenModeNames = map[ua.MessageSecurityMode]string{
	ua.MessageSecurityModeNone:           "None",
	ua.MessageSecurityModeSign:           "Sign",
	ua.MessageSecurityModeSignAndEncrypt: "SignAndEncrypt",
}

// ---------------------------------------------------------------------------
// View and node management
// ---------------------------------------------------------------------------

func TestAwcullenServer_View(t *testing.T) {
	h := startAwcullenServer(t)
	t.Run("coverage/translate.browse-path/go-client-to-awcullen-server", func(t *testing.T) {
		node, err := dialClient(t, h.endpoint).NodeFromPath(shortTestCtx(t), "Server.ServerStatus")
		if err != nil {
			t.Fatalf("NodeFromPath(Server.ServerStatus): %v", err)
		}
		if want := ua.NewNumericNodeID(0, id.ServerServerStatus); node == nil || node.ID.String() != want.String() {
			t.Errorf("Server.ServerStatus is %v, want %v", node, want)
		}
	})
	t.Run("coverage/view.register-nodes/go-client-to-awcullen-server", func(t *testing.T) { assertClientRegisterNodes(t, h.endpoint) })
}

func TestGoServer_AwcullenClient_View(t *testing.T) {
	requireAwcullenImage(t)
	t.Run("coverage/translate.browse-path/awcullen-client-to-go-server", func(t *testing.T) {
		endpoint := startGoServer(t)
		assertAdapterTranslateServer(t, runAwcullenClient(t, endpoint, "translate", "--starting-node", "i=85", "--path", "Server"))
		r := runAwcullenClientResult(t, endpoint, "translate", "--starting-node", "i=85", "--path", "NoSuchNode")
		requireAwcullenRefused(t, r, ua.StatusBadNoMatch) // Part 4 §5.9.4.4
	})
	t.Run("coverage/view.register-nodes/awcullen-client-to-go-server", func(t *testing.T) {
		assertPeerRegisterNodes(t, awcullenEnv, defaultAwcullenImage, runAwcullenClientResult)
	})
	t.Run("coverage/nodemgmt.add-nodes/awcullen-client-to-go-server", func(t *testing.T) {
		assertPeerAddNodes(t, awcullenEnv, defaultAwcullenImage, runAwcullenClientResult)
	})
	t.Run("coverage/nodemgmt.delete-nodes/awcullen-client-to-go-server", func(t *testing.T) {
		assertPeerDeleteNodes(t, awcullenEnv, defaultAwcullenImage, runAwcullenClientResult)
	})
}

// TestAwcullenServer_NodeManagementUnsupported pins why the nodemgmt rows of the
// awcullen server are unsupported: it answers AddNodes, DeleteNodes,
// AddReferences and DeleteReferences with BadServiceUnsupported.
func TestAwcullenServer_NodeManagementUnsupported(t *testing.T) {
	h := startAwcullenServer(t)
	c := dialClient(t, h.endpoint)
	ctx, nsIdx := findNS(t, c)
	if _, err := c.AddNodes(ctx, &ua.AddNodesRequest{NodesToAdd: []*ua.AddNodesItem{{
		ParentNodeID:       ua.NewExpandedNodeID(ua.NewNumericNodeID(0, id.ObjectsFolder), "", 0),
		ReferenceTypeID:    ua.NewNumericNodeID(0, id.Organizes),
		RequestedNewNodeID: ua.NewExpandedNodeID(ua.NewStringNodeID(nsIdx, "Added"), "", 0),
		BrowseName:         &ua.QualifiedName{NamespaceIndex: nsIdx, Name: "Added"},
		NodeClass:          ua.NodeClassObject,
		NodeAttributes:     ua.NewExtensionObject(&ua.ObjectAttributes{DisplayName: ua.NewLocalizedText("Added")}),
		TypeDefinition:     ua.NewExpandedNodeID(ua.NewNumericNodeID(0, id.BaseObjectType), "", 0),
	}}}); !errors.Is(err, ua.StatusBadServiceUnsupported) {
		t.Errorf("AddNodes: %v, want BadServiceUnsupported", err)
	}
	if _, err := c.DeleteNodes(ctx, &ua.DeleteNodesRequest{NodesToDelete: []*ua.DeleteNodesItem{{NodeID: ua.NewStringNodeID(nsIdx, "Scalar.Int32")}}}); !errors.Is(err, ua.StatusBadServiceUnsupported) {
		t.Errorf("DeleteNodes: %v, want BadServiceUnsupported", err)
	}
	assertPeerReferencesRefused(t, h.endpoint)
}

// ---------------------------------------------------------------------------
// Subscriptions
// ---------------------------------------------------------------------------

func TestAwcullenServer_SubscriptionServices(t *testing.T) {
	h := startAwcullenServer(t)
	t.Run("coverage/subscription.modify/go-client-to-awcullen-server", func(t *testing.T) { assertClientModifySubscription(t, h.endpoint) })
	t.Run("coverage/subscription.publishing-mode/go-client-to-awcullen-server", func(t *testing.T) { assertAwcullenSetPublishingMode(t, h.endpoint) })
	t.Run("coverage/subscription.timestamps/go-client-to-awcullen-server", func(t *testing.T) { assertPeerSubscribeTimestamps(t, h.endpoint) })
	t.Run("coverage/monitoreditem.modify/go-client-to-awcullen-server", func(t *testing.T) { assertClientModifyMonitoredItems(t, h.endpoint) })
	t.Run("coverage/monitoreditem.monitoring-mode/go-client-to-awcullen-server", func(t *testing.T) { assertClientSetMonitoringMode(t, h.endpoint) })
	t.Run("coverage/monitoreditem.set-triggering/go-client-to-awcullen-server", func(t *testing.T) { requireSetTriggering(t, h.endpoint) })
}

// TestAwcullenServer_Values reads and monitors fixture values that the test
// above writes: it has a server of its own.
func TestAwcullenServer_Values(t *testing.T) {
	h := startAwcullenServer(t)
	t.Run("coverage/subscription.client.structure/go-client-to-awcullen-server", func(t *testing.T) { assertMonitorStructure(t, h.endpoint) })
	t.Run("coverage/subscription.client.index-range/go-client-to-awcullen-server", func(t *testing.T) { assertMonitorIndexRange(t, h.endpoint) })
	t.Run("coverage/subscription.client.multiple/go-client-to-awcullen-server", func(t *testing.T) { assertMultipleSubscriptions(t, h.endpoint) })
	t.Run("coverage/subscription.client.get-monitored-items/go-client-to-awcullen-server", func(t *testing.T) { assertGetMonitoredItems(t, h.endpoint) })
	t.Run("coverage/subscription.client.resend-data/go-client-to-awcullen-server", func(t *testing.T) { assertResendData(t, h.endpoint) })
	t.Run("coverage/read.structure/go-client-to-awcullen-server", func(t *testing.T) { assertReadStructure(t, h.endpoint) })
}

// assertAwcullenSetPublishingMode: with publishing disabled the subscription
// delivers no value, with publishing enabled again it does (Part 4 §5.14.4).
func assertAwcullenSetPublishingMode(t *testing.T, endpoint string) {
	c := dialClient(t, endpoint)
	ctx, nsIdx := findNS(t, c)
	sub, notifyCh, err := c.NewSubscription().Interval(200 * time.Millisecond).Monitor(ua.NewStringNodeID(nsIdx, "Dynamic.Counter")).Start(ctx)
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	defer func() { _ = sub.Cancel(ctx) }()
	last := awaitCounterAdvance(t, notifyCh, -1, 15*time.Second, "first value")
	set := func(enabled bool) {
		t.Helper()
		resp, err := c.SetPublishingMode(ctx, enabled, sub.SubscriptionID)
		if err != nil || len(resp.Results) != 1 || resp.Results[0] != ua.StatusOK {
			t.Fatalf("SetPublishingMode(%v): %+v, %v", enabled, resp, err)
		}
	}
	set(false)
	// What was on its way arrives; then two seconds, eight changes of the
	// counter, pass without a value.
	quiet := time.NewTimer(2 * time.Second)
	defer quiet.Stop()
	settled := time.Now().Add(time.Second)
	for waiting := true; waiting; {
		select {
		case msg := <-notifyCh:
			dcn, ok := msg.Value.(*ua.DataChangeNotification)
			if !ok {
				continue
			}
			if time.Now().After(settled) {
				t.Fatalf("a value arrived with publishing disabled: %+v", dcn.MonitoredItems)
			}
			for _, mi := range dcn.MonitoredItems {
				last = counterValue(t, mi.Value.Value)
			}
		case <-quiet.C:
			waiting = false
		}
	}
	set(true)
	awaitCounterAdvance(t, notifyCh, last, 15*time.Second, "after publishing is enabled again")
}

func TestAwcullenServer_ClientRepublish(t *testing.T) {
	h := startAwcullenServer(t)
	t.Run("coverage/subscription.client.republish/go-client-to-awcullen-server", func(t *testing.T) {
		// Part 4 §5.14.6.3.
		c := dialClient(t, h.endpoint)
		ctx := shortTestCtx(t)
		sub, err := c.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: 200 * time.Millisecond}, make(chan *opcua.PublishNotificationData, 4))
		if err != nil {
			t.Fatalf("Subscribe: %v", err)
		}
		cleanup.Register(t, func() { _ = sub.Cancel(context.Background()) })
		if _, err := c.Republish(ctx, sub.SubscriptionID, 4242); !errors.Is(err, ua.StatusBadMessageNotAvailable) {
			t.Errorf("Republish of a sequence number the server does not hold: %v, want BadMessageNotAvailable", err)
		}
		if _, err := c.Republish(ctx, sub.SubscriptionID+1000, 1); !errors.Is(err, ua.StatusBadSubscriptionIDInvalid) {
			t.Errorf("Republish of an unknown subscription: %v, want BadSubscriptionIdInvalid", err)
		}
	})
	t.Run("coverage/subscription.recovery.reconnect/go-client-to-awcullen-server", func(t *testing.T) {
		// The client activates its session on a new SecureChannel (Part 4
		// §5.7.3), which keeps the subscription: the server has no
		// TransferSubscriptions, and a new subscription would be "recreated".
		if got := runReconnectRecovery(t, h.endpoint); got != opcua.SubscriptionRecoveryTransferred && got != opcua.SubscriptionRecoveryRepublished {
			t.Errorf("recovery after a lost connection: %s, want the subscription kept", got)
		}
	})
}

// TestAwcullenServer_TransferUnsupported pins why subscription.client.transfer*
// are unsupported: the server answers TransferSubscriptions with
// BadServiceUnsupported.
func TestAwcullenServer_TransferUnsupported(t *testing.T) {
	c := dialClient(t, startAwcullenServer(t).endpoint)
	if _, err := c.TransferSubscriptions(shortTestCtx(t), []uint32{1}, false); !errors.Is(err, ua.StatusBadServiceUnsupported) {
		t.Errorf("TransferSubscriptions: %v, want BadServiceUnsupported", err)
	}
}

func TestGoServer_AwcullenClient_SubscriptionServices(t *testing.T) {
	requireAwcullenImage(t)
	endpoint := startGoServer(t)
	lifecycle := func(t *testing.T, scenario string) adapterResult {
		return runAwcullenClientResult(t, endpoint, "subscription-lifecycle", "--node", awcullenNode("Access.ReadWrite"), "--scenario", scenario)
	}
	t.Run("coverage/subscription.lifecycle.revise/awcullen-client-to-go-server", func(t *testing.T) {
		assertReviseLifecycle(t, lifecycle(t, "revise"))
		assertSubscribeRevisedFields(t, runAwcullenClientResult(t, endpoint, "subscribe",
			"--node", awcullenNode("Dynamic.Counter"), "--notifications", "1", "--publishing-interval-ms", "200", "--timeout-ms", "15000"))
	})
	t.Run("coverage/subscription.lifecycle.delete/awcullen-client-to-go-server", func(t *testing.T) {
		r := lifecycle(t, "delete")
		if !r.Success {
			t.Fatalf("delete: %s %s: %s", r.ServiceResult, r.Error, r.Results)
		}
		type twice struct {
			First  statusCodeObj `json:"first"`
			Second statusCodeObj `json:"second"`
		}
		got := awcullenItems[struct {
			Item twice `json:"deleteMonitoredItem"`
			Sub  twice `json:"deleteSubscription"`
		}](t, r, 1)[0]
		// Part 4 §5.13.6.3, §5.14.8.3: what is deleted is unknown afterwards.
		if !statusCodeIs(got.Item.First, ua.StatusOK) || !statusCodeIs(got.Item.Second, ua.StatusBadMonitoredItemIDInvalid) {
			t.Errorf("DeleteMonitoredItems twice: %s, %s, want Good and BadMonitoredItemIdInvalid", got.Item.First, got.Item.Second)
		}
		if !statusCodeIs(got.Sub.First, ua.StatusOK) || !statusCodeIs(got.Sub.Second, ua.StatusBadSubscriptionIDInvalid) {
			t.Errorf("DeleteSubscriptions twice: %s, %s, want Good and BadSubscriptionIdInvalid", got.Sub.First, got.Sub.Second)
		}
	})
	t.Run("coverage/subscription.publishing-mode/awcullen-client-to-go-server", func(t *testing.T) { assertPeerPublishingMode(t, runAwcullenClientResult) })
	t.Run("coverage/monitoreditem.monitoring-mode/awcullen-client-to-go-server", func(t *testing.T) { assertPeerMonitoringMode(t, runAwcullenClientResult) })
	t.Run("coverage/subscription.timestamps/awcullen-client-to-go-server", func(t *testing.T) {
		assertAdapterSubscribeTimestamps(t, endpoint, runAwcullenClientResult)
	})
	t.Run("coverage/subscription.server.republish/awcullen-client-to-go-server", func(t *testing.T) {
		// The command runs in a session of its own, which has no subscription
		// (Part 4 §5.14.6.3): neither the one of another session nor an
		// unknown one.
		sub, err := dialClient(t, endpoint).Subscribe(shortTestCtx(t), &opcua.SubscriptionParameters{Interval: 200 * time.Millisecond}, make(chan *opcua.PublishNotificationData, 4))
		if err != nil {
			t.Fatalf("Subscribe: %v", err)
		}
		for _, subID := range []uint32{sub.SubscriptionID, sub.SubscriptionID + 1000} {
			r := runAwcullenClientResult(t, endpoint, "republish", "--subscription-id", strconv.FormatUint(uint64(subID), 10), "--sequence-number", "1")
			if r.Success || !statusCodeIs(r.ServiceResult, ua.StatusBadSubscriptionIDInvalid) {
				t.Errorf("Republish of subscription %d: success %v, %s %s, want BadSubscriptionIdInvalid", subID, r.Success, r.ServiceResult, r.Error)
			}
		}
	})
}

// TestGoServer_AwcullenClient_TransferSubscriptions: TransferSubscriptions of
// the awcullen client takes over a subscription that a go-opcua client created
// for the same user; one of another user and an unknown one it does not (Part 4
// §5.14.7).
func TestGoServer_AwcullenClient_TransferSubscriptions(t *testing.T) {
	requireAwcullenImage(t)
	t.Run("coverage/subscription.server.transfer/awcullen-client-to-go-server", func(t *testing.T) {
		endpoint := startSecureGoServer(t)
		owner := dialSecureUser(t, endpoint, "test-user", "test-password")
		sub, err := owner.Subscribe(shortTestCtx(t), &opcua.SubscriptionParameters{Interval: 200 * time.Millisecond}, make(chan *opcua.PublishNotificationData, 16))
		if err != nil {
			t.Fatalf("Subscribe: %v", err)
		}
		transfer := func(subID uint32, args ...string) statusCodeObj {
			t.Helper()
			r := runSecureAdapterClientResult(t, awcullenEnv, defaultAwcullenImage, awcullenClientPKI, endpoint, "transfer-subscriptions", "Basic256Sha256", "SignAndEncrypt",
				append(args, "--subscription-id", strconv.FormatUint(uint64(subID), 10))...)
			return awcullenItems[awcullenItemStatus](t, r, 1)[0].StatusCode
		}
		user := []string{"--username", "test-user", "--password", "test-password"}
		if got := transfer(sub.SubscriptionID); !statusCodeIs(got, ua.StatusBadUserAccessDenied) {
			t.Errorf("an anonymous session takes the subscription of test-user: %s, want BadUserAccessDenied", got)
		}
		if got := transfer(sub.SubscriptionID+1000, user...); !statusCodeIs(got, ua.StatusBadSubscriptionIDInvalid) {
			t.Errorf("an unknown subscription: %s, want BadSubscriptionIdInvalid", got)
		}
		if got := transfer(sub.SubscriptionID, user...); !statusCodeIs(got, ua.StatusOK) {
			t.Errorf("test-user takes its subscription: %s, want Good", got)
		}
	})
}

// ---------------------------------------------------------------------------
// Data change filter
// ---------------------------------------------------------------------------

func TestAwcullenServer_DataChangeFilter(t *testing.T) {
	requireServerFeature(t, awcullenEnv, defaultAwcullenImage, "deadband")
	assertPeerDataChangeFilter(t, startAwcullenServer(t).endpoint, dirGoClientToAwcullenServer)
}

// TestAwcullenServer_PercentDeadbandNotApplied pins why
// monitoreditem.percent-deadband is unsupported for the awcullen server: it
// accepts a percent deadband on a Variable without EURange, to which it does not
// apply (OPC 10000-8 §7.2), and reports every change
// (server/datachange_monitored_item.go, isDataChange).
func TestAwcullenServer_PercentDeadbandNotApplied(t *testing.T) {
	c := dialClient(t, startAwcullenServer(t).endpoint)
	ctx, nsIdx := findNS(t, c)
	req := opcua.NewMonitoredItemCreateRequestWithDefaults(ua.NewStringNodeID(nsIdx, "Dynamic.Ramp"), ua.AttributeIDValue, 0)
	req.RequestedParameters.QueueSize = 100
	req.RequestedParameters.SamplingInterval = 50
	req.RequestedParameters.Filter = opcua.NewDataChangeFilter(ua.DataChangeTriggerStatusValue, ua.DeadbandTypePercent, 50)
	notifyCh := make(chan *opcua.PublishNotificationData, 256)
	sub, err := c.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: 100 * time.Millisecond}, notifyCh)
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	defer func() { _ = sub.Cancel(ctx) }()
	res, err := sub.Monitor(ctx, ua.TimestampsToReturnBoth, req)
	if err != nil || len(res.Results) != 1 {
		t.Fatalf("Monitor: %+v, %v", res, err)
	}
	if got := res.Results[0].StatusCode; got != ua.StatusOK {
		t.Fatalf("a percent deadband without EURange: %v; awcullen/opcua answered Good: review the ledger row", got)
	}
	var vals []float64
	for deadline := time.After(20 * time.Second); len(vals) < 10; {
		select {
		case msg := <-notifyCh:
			if dcn, ok := msg.Value.(*ua.DataChangeNotification); ok {
				for _, mi := range dcn.MonitoredItems {
					vals = append(vals, mi.Value.Value.Float())
				}
			}
		case <-deadline:
			t.Fatalf("%v: no 10 values; awcullen/opcua reported every change: review the ledger row", vals)
		}
	}
	t.Logf("percent deadband 50 without EURange: %v", vals)
}

func TestGoServer_AwcullenClient_DataChangeFilter(t *testing.T) {
	requireAdapterClientFeature(t, awcullenEnv, defaultAwcullenImage, "deadband")
	t.Run("coverage/monitoreditem.sampling-interval/awcullen-client-to-go-server", func(t *testing.T) { assertPeerClientSamplingInterval(t, runAwcullenClient) })
	t.Run("coverage/monitoreditem.deadband/awcullen-client-to-go-server", func(t *testing.T) {
		assertPeerClientDeadband(t, runAwcullenClient, runAwcullenClientResult)
	})
	t.Run("coverage/monitoreditem.percent-deadband/awcullen-client-to-go-server", func(t *testing.T) {
		assertPeerClientPercentDeadband(t, runAwcullenClient, runAwcullenClientResult)
	})
	t.Run("coverage/monitoreditem.trigger/awcullen-client-to-go-server", func(t *testing.T) {
		assertPeerClientTrigger(t, runAwcullenClient, runAwcullenClientResult)
	})
}

// ---------------------------------------------------------------------------
// Events and alarms
// ---------------------------------------------------------------------------

func TestAwcullenServer_Events(t *testing.T) {
	h := startAwcullenServer(t)
	requirePeerNode(t, h.endpoint, "Events.Source")
	t.Run("coverage/event.subscription/go-client-to-awcullen-server", func(t *testing.T) {
		assertPeerBaseEventFields(t, subscribePeerBaseEvent(t, h.endpoint, false, false))
	})
	t.Run("coverage/event.notification.decode/go-client-to-awcullen-server", func(t *testing.T) {
		assertPeerBaseEventFields(t, subscribePeerBaseEvent(t, h.endpoint, false, false))
	})
	t.Run("coverage/event.filter.select-clauses/go-client-to-awcullen-server", func(t *testing.T) {
		if ef := subscribePeerBaseEvent(t, h.endpoint, false, false); len(ef.EventFields) < 6 {
			t.Fatalf("%d fields, want the 6 selected ones", len(ef.EventFields))
		}
	})
	t.Run("coverage/event.filter.of-type/go-client-to-awcullen-server", func(t *testing.T) {
		assertPeerBaseEventFields(t, subscribePeerBaseEvent(t, h.endpoint, true, false))
	})
}

// TestAwcullenServer_EventDeviations pins why event.filter.where-clause,
// event.filter.severity-threshold and event.queue-overflow are unsupported for
// the awcullen server (server/event_monitored_item.go): of the operators of the
// ContentFilter (Part 4 §7.7.3) it evaluates Equals and OfType, any other one
// selects no event, and a requested event queue size is not used.
func TestAwcullenServer_EventDeviations(t *testing.T) {
	c := dialClient(t, startAwcullenServer(t).endpoint)
	ctx, nsIdx := findNS(t, c)
	notifyCh := make(chan *opcua.PublishNotificationData, 256)
	sub, err := c.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: 200 * time.Millisecond}, notifyCh)
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	defer func() { _ = sub.Cancel(ctx) }()
	// The events of the fixture have the Severity 500.
	const noWhere, equals, atLeast = 0, 1, 2
	filters := []*ua.EventFilter{
		noWhere: ua.NewEventFilter().Select("Severity").Build(),
		equals:  ua.NewEventFilter().Select("Severity").Where(ua.Field("Severity").Equals(uint16(500))).Build(),
		atLeast: ua.NewEventFilter().Select("Severity").Where(ua.Field("Severity").GreaterThanOrEqual(uint16(100))).Build(),
	}
	reqs := make([]*ua.MonitoredItemCreateRequest, len(filters))
	for i, f := range filters {
		reqs[i] = &ua.MonitoredItemCreateRequest{
			ItemToMonitor:       &ua.ReadValueID{NodeID: ua.NewStringNodeID(nsIdx, "Events.Source"), AttributeID: ua.AttributeIDEventNotifier},
			MonitoringMode:      ua.MonitoringModeReporting,
			RequestedParameters: &ua.MonitoringParameters{ClientHandle: uint32(i), Filter: ua.NewExtensionObject(f), QueueSize: 2, DiscardOldest: true},
		}
	}
	res, err := sub.Monitor(ctx, ua.TimestampsToReturnBoth, reqs...)
	if err != nil || len(res.Results) != len(reqs) {
		t.Fatalf("Monitor: %+v, %v", res, err)
	}
	for i, r := range res.Results {
		if r.StatusCode != ua.StatusOK {
			t.Fatalf("item %d: %v", i, r.StatusCode)
		}
		if r.RevisedQueueSize == 2 {
			t.Errorf("item %d has the requested event queue size: review the ledger row event.queue-overflow", i)
		}
	}
	got := make([]int, len(filters))
	for deadline := time.After(30 * time.Second); got[noWhere] < 3 || got[equals] < 3; {
		select {
		case msg := <-notifyCh:
			if enl, ok := msg.Value.(*ua.EventNotificationList); ok {
				for _, e := range enl.Events {
					got[e.ClientHandle]++
				}
			}
		case <-deadline:
			t.Fatalf("events per filter (none, Equals, GreaterThanOrEqual): %v", got)
		}
	}
	if got[atLeast] != 0 {
		t.Errorf("GreaterThanOrEqual selected %d events: review the ledger rows event.filter.where-clause and event.filter.severity-threshold", got[atLeast])
	}
}

func TestGoServer_AwcullenClient_Events(t *testing.T) {
	requireAwcullenImage(t)
	subscribe := func(t *testing.T, args ...string) eventSubscribeItem {
		endpoint, srv := startGoServerWithEvents(t)
		return parseEventSubscribeItem(t, runPeerEventSubscribeFiltered(t, endpoint, srv, runAwcullenClientResult, args...))
	}
	t.Run("coverage/event.subscription/awcullen-client-to-go-server", func(t *testing.T) { assertPeerEventPayload(t, subscribe(t)) })
	t.Run("coverage/event.emission.base/awcullen-client-to-go-server", func(t *testing.T) {
		item := subscribe(t)
		if len(item.Events) == 0 {
			t.Fatal("no event")
		}
		assertPeerEventPayload(t, item)
	})
	t.Run("coverage/event.filter.select-clauses/awcullen-client-to-go-server", func(t *testing.T) {
		item := subscribe(t)
		assertSelectClauses(t, item.SelectClauses)
		for _, want := range baseEventSelectClauses {
			if !slices.Contains(item.SelectClauses, want) {
				t.Errorf("no select clause %q: %v", want, item.SelectClauses)
			}
		}
	})
	t.Run("coverage/event.filter.of-type/awcullen-client-to-go-server", func(t *testing.T) { assertPeerEventPayload(t, subscribe(t, "--of-type", "i=2041")) })
	t.Run("coverage/event.filter.severity-threshold/awcullen-client-to-go-server", func(t *testing.T) {
		assertPeerEventPayload(t, subscribe(t, "--min-severity", "100"))
		assertPeerEventSeverityRejects(t, runAwcullenClientResult)
	})
}

func TestGoServer_AwcullenClient_Alarms(t *testing.T) {
	requireAdapterOp(t, awcullenEnv, defaultAwcullenImage, "alarms")
	r := runPeerAlarms(t, runAwcullenClientResult)
	t.Run("coverage/alarms.condition-refresh/awcullen-client-to-go-server", r.assertRefresh)
	t.Run("coverage/alarms.acknowledgeable/awcullen-client-to-go-server", r.assertActions)
}

func TestGoServer_AwcullenClient_Alarms105(t *testing.T) {
	requireAwcullenImage(t)
	p := startAlarms105(t, runAwcullenClientResult)
	t.Run("coverage/alarms.alarm-state-methods/awcullen-client-to-go-server", p.assertStateMethods)
	t.Run("coverage/alarms.dialog/awcullen-client-to-go-server", p.assertDialog)
	t.Run("coverage/alarms.branches/awcullen-client-to-go-server", p.assertBranches)
	t.Run("coverage/alarms.alarm-groups/awcullen-client-to-go-server", p.assertGroups)
	t.Run("coverage/alarms.audit-events/awcullen-client-to-go-server", p.assertAudit)
}

func TestGoServer_AwcullenClient_Alarms105Timing(t *testing.T) {
	requireAwcullenImage(t)
	p := startAlarmTiming(t, runAwcullenClientResult)
	t.Run("coverage/alarms.alarm-timing/awcullen-client-to-go-server", p.assertTiming)
	t.Run("coverage/alarms.audible-sound/awcullen-client-to-go-server", p.assertAudible)
	t.Run("coverage/alarms.first-in-group/awcullen-client-to-go-server", p.assertFirstInGroup)
	t.Run("coverage/alarms.alarm-metrics/awcullen-client-to-go-server", p.assertMetrics)
}

// ---------------------------------------------------------------------------
// History
// ---------------------------------------------------------------------------

func TestAwcullenServer_HistoryReadRaw(t *testing.T) {
	h := startAwcullenServer(t)
	requirePeerNode(t, h.endpoint, "History.Temperature")
	t.Run("coverage/history.read.raw/go-client-to-awcullen-server", func(t *testing.T) { assertPeerHistoryRaw(t, h.endpoint) })
	t.Run("coverage/history.read.continuation/go-client-to-awcullen-server", func(t *testing.T) { assertPeerHistoryContinuation(t, h.endpoint, true) })
}

func TestGoServer_AwcullenClient_HistoryReadRaw(t *testing.T) {
	requireAwcullenImage(t)
	endpoint, _, _ := startGoServerWithHistory(t)
	t.Run("coverage/history.read.raw/awcullen-client-to-go-server", func(t *testing.T) {
		r := runAwcullenClient(t, endpoint, "history-read", "--node", awcullenNode("History.Temperature"),
			"--start", "2026-07-24T10:00:00Z", "--end", "2026-07-24T10:00:20Z", "--num-values", "5")
		values := awcullenItems[struct {
			Values []awcullenRead `json:"values"`
		}](t, r, 1)[0].Values
		if len(values) != 5 {
			t.Fatalf("%d values, want 5: %s", len(values), r.Results)
		}
		for i, v := range values {
			requireAwcullenValue(t, "value "+strconv.Itoa(i), v.Value, strconv.FormatFloat(20+0.5*float64(i), 'f', -1, 64))
			if want := fmt.Sprintf("2026-07-24T10:00:%02d.000Z", i); v.SourceTimestamp != want {
				t.Errorf("value %d at %s, want %s", i, v.SourceTimestamp, want)
			}
		}
	})
	t.Run("coverage/history.read.continuation/awcullen-client-to-go-server", func(t *testing.T) {
		assertHistoryContinuation(t, endpoint, runAwcullenClientResult)
	})
}

// TestAwcullenServer_HistoryReadEvents: the event store behind the HistoryRead
// service of awcullen/opcua, with its continuation points and the evaluation of
// the WhereClause, is that of the adapter (history.go).
func TestAwcullenServer_HistoryReadEvents(t *testing.T) {
	requireServerFeature(t, awcullenEnv, defaultAwcullenImage, "history-events")
	h := startAwcullenServer(t)
	t.Run("coverage/history.read.events/go-client-to-awcullen-server", func(t *testing.T) { assertGoReadsPeerEvents(t, h.endpoint, ua.StatusGoodNoData) })
	t.Run("coverage/history.read.events.continuation/go-client-to-awcullen-server", func(t *testing.T) { assertGoContinuesPeerEvents(t, h.endpoint, true) })
	t.Run("coverage/history.read.events.filter/go-client-to-awcullen-server", func(t *testing.T) { assertGoFiltersPeerEvents(t, h.endpoint, true) })
}

// TestAwcullenServer_HistoryUpdateEvents pins why history.update.events and
// history.delete.events are unsupported for the awcullen server.
func TestAwcullenServer_HistoryUpdateEvents(t *testing.T) {
	h := startAwcullenServer(t)
	assertGoHistoryUpdateRefused(t, h.endpoint, false, ua.StatusBadServiceUnsupported)
	assertGoHistoryUpdateRefused(t, h.endpoint, true, ua.StatusBadServiceUnsupported)
}

func TestGoServer_AwcullenClient_HistoryEvents(t *testing.T) {
	requireAwcullenImage(t)
	t.Run("coverage/history.read.events/awcullen-client-to-go-server", func(t *testing.T) { assertPeerReadsGoEvents(t, awcullenEventClient) })
	t.Run("coverage/history.read.events.continuation/awcullen-client-to-go-server", func(t *testing.T) { assertPeerContinuesGoEvents(t, awcullenEventClient) })
	t.Run("coverage/history.read.events.filter/awcullen-client-to-go-server", func(t *testing.T) { assertPeerFiltersGoEvents(t, awcullenEventClient) })
	t.Run("coverage/history.update.events/awcullen-client-to-go-server", func(t *testing.T) { assertPeerUpdatesGoEvents(t, awcullenEventClient) })
	t.Run("coverage/history.delete.events/awcullen-client-to-go-server", func(t *testing.T) { assertPeerDeletesGoEvents(t, awcullenEventClient) })
}

// ---------------------------------------------------------------------------
// Security
// ---------------------------------------------------------------------------

func TestAwcullenServer_SecureChannel(t *testing.T) {
	h := startAwcullenSecureServer(t)
	t.Run("coverage/security.channel.renewal/go-client-to-awcullen-server", func(t *testing.T) { assertClientChannelRenewal(t, h.endpoint) })
	t.Run("coverage/transport.chunking.secure/go-client-to-awcullen-server", func(t *testing.T) { assertPeerChunkedSecure(t, h.endpoint) })
}

func TestGoServer_AwcullenClient_SecureChannelRenewal(t *testing.T) {
	requireAdapterClientFeature(t, awcullenEnv, defaultAwcullenImage, "channel-lifetime")
	t.Run("coverage/security.channel.renewal/awcullen-client-to-go-server", func(t *testing.T) {
		assertPeerChannelRenewal(t, awcullenEnv, defaultAwcullenImage, awcullenClientPKI)
	})
}

func TestAwcullenServer_ClientDefaultCertificate(t *testing.T) {
	requireAwcullenImage(t)
	t.Run("coverage/security.client.default-certificate/go-client-to-awcullen-server", func(t *testing.T) {
		assertClientDefaultCertificate(t, awcullenEnv, defaultAwcullenImage, awcullenServerPKI)
	})
}

func TestGoServer_AwcullenClient_DefaultCertificate(t *testing.T) {
	requireAwcullenImage(t)
	t.Run("coverage/security.default-certificate/awcullen-client-to-go-server", func(t *testing.T) {
		assertDefaultCertificate(t, awcullenEnv, defaultAwcullenImage, awcullenClientPKI)
	})
}

// TestCertMgmtPush_AwcullenClientCall_GoServer: the awcullen client calls the
// Methods of ServerConfiguration (certmgmt_call_peer_test.go).
func TestCertMgmtPush_AwcullenClientCall_GoServer(t *testing.T) {
	runCertMgmtCallPeer(t, callPeer{name: "awcullen", env: awcullenEnv, image: defaultAwcullenImage,
		pki: awcullenClientPKI, direction: dirAwcullenClientToGoServer, caps: allCallCaps})
}

// ---------------------------------------------------------------------------
// Diagnostics and ConformanceUnits
// ---------------------------------------------------------------------------

func TestAwcullenServer_Diagnostics(t *testing.T) {
	h := startAwcullenServer(t)
	// diagnostics.server-summary is unsupported: a Read of the structure
	// ServerDiagnosticsSummary (Part 5 §12.9) returns no value, only the
	// Variables below it can be read.
	t.Run("summary", func(t *testing.T) {
		c := dialClient(t, h.endpoint)
		dv, err := c.ReadValue(shortTestCtx(t), ua.NewNumericNodeID(0, id.ServerServerDiagnosticsServerDiagnosticsSummaryCurrentSessionCount))
		if err != nil {
			t.Fatalf("ReadValue(CurrentSessionCount): %v", err)
		}
		if n, ok := dv.Value.Value().(uint32); !ok || n < 1 {
			t.Errorf("CurrentSessionCount = %v, want this session counted", dv.Value.Value())
		}
		if dv, err := c.ReadValue(shortTestCtx(t), ua.NewNumericNodeID(0, id.ServerServerDiagnosticsServerDiagnosticsSummary)); err == nil && dv.Status == ua.StatusOK {
			t.Error("ServerDiagnosticsSummary has a value: review the ledger row diagnostics.server-summary")
		}
	})
	t.Run("coverage/diagnostics.return-diagnostics/go-client-to-awcullen-server", func(t *testing.T) { assertPeerReturnDiagnostics(t, h.endpoint) })
}

func TestGoServer_AwcullenClient_Units(t *testing.T) {
	requireAwcullenImage(t)
	t.Run("coverage/diagnostics.server-summary/awcullen-client-to-go-server", func(t *testing.T) {
		assertGoServerDiagnosticsFromPeer(t, awcullenEnv, defaultAwcullenImage, runAwcullenClientResult)
	})
	p := unitPeer{env: awcullenEnv, image: defaultAwcullenImage, run: runAwcullenClientResult}
	t.Run("coverage/info.server-capabilities/awcullen-client-to-go-server", p.assertServerCapabilities)
	t.Run("coverage/session.parallel/awcullen-client-to-go-server", p.assertParallelSessions)
	t.Run("coverage/subscription.semantics-changed/awcullen-client-to-go-server", p.assertSemanticsChanged)
	t.Run("coverage/write.full-array-only/awcullen-client-to-go-server", p.assertFullArrayOnly)
	t.Run("coverage/security.role-permissions/awcullen-client-to-go-server", p.assertRolePermissions)
	t.Run("coverage/info.views-folder/awcullen-client-to-go-server", p.assertViewsFolder)
	t.Run("coverage/info.locations/awcullen-client-to-go-server", p.assertLocations)
	t.Run("coverage/info.namespace-metadata/awcullen-client-to-go-server", p.assertNamespaceMetadata)
	t.Run("coverage/info.custom-types/awcullen-client-to-go-server", p.assertCustomTypes)
	t.Run("coverage/info.engineering-units/awcullen-client-to-go-server", p.assertEngineeringUnits)
	t.Run("coverage/info.estimated-return-time/awcullen-client-to-go-server", p.assertEstimatedReturnTime)
	t.Run("coverage/diagnostics.sampling-intervals/awcullen-client-to-go-server", p.assertSamplingIntervals)
}
