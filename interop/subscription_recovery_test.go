//go:build interop

// SPDX-License-Identifier: MIT

// Go↔Go Republish / TransferSubscriptions companions.
// COVERAGE.md: subscriptions / subscription.*.republish, subscription.*.transfer
// (companion only — peer evidence lives in subscription_handover_test.go)

package interop

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	opcua "github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
)

// TestGoServer_RepublishAvailableSequence: the server returns the message that
// was not acknowledged, and no longer once it was.
func TestGoServer_RepublishAvailableSequence(t *testing.T) {
	assertPeerRepublish(t, startGoServer(t), ua.StatusOK)
}

// TestGoServer_RepublishMissingSequence verifies that Republish returns
// BadMessageNotAvailable for an unknown sequence number.
func TestGoServer_RepublishMissingSequence(t *testing.T) {
	endpoint := startGoServer(t)
	c := dialClient(t, endpoint)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	notifyCh := make(chan *opcua.PublishNotificationData, 8)
	sub, _, err := c.NewSubscription().
		Interval(200 * time.Millisecond).
		NotifyChannel(notifyCh).
		Start(ctx)
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	cleanup.Register(t, func() { _ = sub.Cancel(ctx) })

	repubResp, err := c.Republish(ctx, sub.SubscriptionID, 0xDEADBEEF)
	// The client may surface the non-OK service result as an error.
	if err != nil {
		if errors.Is(err, ua.StatusBadMessageNotAvailable) {
			return // pass
		}
		t.Fatalf("Republish: %v", err)
	}
	if repubResp.ResponseHeader.ServiceResult != ua.StatusBadMessageNotAvailable {
		t.Fatalf("Republish status=%v, want BadMessageNotAvailable", repubResp.ResponseHeader.ServiceResult)
	}
}

// TestGoServer_RepublishInvalidSubscription verifies that Republish returns
// BadSubscriptionIDInvalid for an unknown subscription.
func TestGoServer_RepublishInvalidSubscription(t *testing.T) {
	endpoint := startGoServer(t)
	c := dialClient(t, endpoint)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	repubResp, err := c.Republish(ctx, 0xFFFFFFFF, 1)
	if err != nil {
		if errors.Is(err, ua.StatusBadSubscriptionIDInvalid) {
			return // pass
		}
		t.Fatalf("Republish: %v", err)
	}
	if repubResp.ResponseHeader.ServiceResult != ua.StatusBadSubscriptionIDInvalid {
		t.Fatalf("Republish status=%v, want BadSubscriptionIDInvalid", repubResp.ResponseHeader.ServiceResult)
	}
}

// TestGoServer_TransferSubscription verifies TransferSubscriptions ownership
// reassignment and AvailableSequenceNumbers.
func TestGoServer_TransferSubscription(t *testing.T) {
	// An anonymous client takes no subscription over without message
	// security (OPC 10000-4 §5.14.7.1).
	endpoint, _ := startGoServerWithOptions(t, testutil.UserServer()...)
	c, c2 := dialUserClient(t, endpoint), dialUserClient(t, endpoint)
	_, nsIdx := findNS(t, c)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	nodeID := ua.NewStringNodeID(nsIdx, "Access.ReadWrite")
	req := opcua.NewMonitoredItemCreateRequestWithDefaults(nodeID, ua.AttributeIDValue, 60)
	req.RequestedParameters.SamplingInterval = 0

	notifyCh := make(chan *opcua.PublishNotificationData, 32)
	sub, _, err := c.NewSubscription().
		Interval(200 * time.Millisecond).
		NotifyChannel(notifyCh).
		Timestamps(ua.TimestampsToReturnNeither).
		MonitorItems(req).
		Start(ctx)
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	cleanup.Register(t, func() { _ = sub.Cancel(ctx) })

	drainInitial(t, notifyCh)
	writeInt32(t, c, ctx, nodeID, 777)
	_ = collectDataChange(t, notifyCh, 1, 5*time.Second)

	transferResp, err := c2.TransferSubscriptions(ctx, []uint32{sub.SubscriptionID}, false)
	if err != nil {
		t.Fatalf("TransferSubscriptions: %v", err)
	}
	if len(transferResp.Results) != 1 {
		t.Fatalf("transfer results len=%d", len(transferResp.Results))
	}
	if transferResp.Results[0].StatusCode != ua.StatusOK {
		t.Fatalf("transfer status=%v", transferResp.Results[0].StatusCode)
	}
	t.Logf("Transfer AvailableSequenceNumbers: %v", transferResp.Results[0].AvailableSequenceNumbers)
}

// TestGoServer_TransferSubscriptionInvalid verifies TransferSubscriptions with
// an unknown subscription ID returns BadSubscriptionIDInvalid.
func TestGoServer_TransferSubscriptionInvalid(t *testing.T) {
	endpoint := startGoServer(t)
	c := dialClient(t, endpoint)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	transferResp, err := c.TransferSubscriptions(ctx, []uint32{0xBEEF}, false)
	if err != nil {
		t.Fatalf("TransferSubscriptions: %v", err)
	}
	if len(transferResp.Results) != 1 {
		t.Fatalf("results len=%d", len(transferResp.Results))
	}
	if transferResp.Results[0].StatusCode != ua.StatusBadSubscriptionIDInvalid {
		t.Fatalf("transfer status=%v, want BadSubscriptionIDInvalid", transferResp.Results[0].StatusCode)
	}
}

// TestGoServer_ACKRemovesFromAvailable: AvailableSequenceNumbers has the messages
// that were not acknowledged, and only those.
func TestGoServer_ACKRemovesFromAvailable(t *testing.T) {
	endpoint, _ := startGoServerWithOptions(t, testutil.UserServer()...)
	c, c2 := dialUserClient(t, endpoint), dialUserClient(t, endpoint)
	ctx := handoverCtx(t)
	_, nsIdx := findNS(t, c)
	nodeID := ua.NewStringNodeID(nsIdx, "Access.ReadWrite")
	s := newManualSubscription(ctx, t, c, nodeID)

	writeInt32(t, c, ctx, nodeID, 801)
	first := s.awaitValue(ctx, t, c, 801)
	writeInt32(t, c, ctx, nodeID, 802)
	second := s.awaitValue(ctx, t, c, 802)
	acks := make([]*ua.SubscriptionAcknowledgement, 0, len(first))
	for _, nm := range first {
		acks = append(acks, &ua.SubscriptionAcknowledgement{SubscriptionID: s.id, SequenceNumber: nm.SequenceNumber})
	}
	resp, err := publish(ctx, c, acks...)
	if err != nil {
		t.Fatalf("Publish: %v", err)
	}
	for i, st := range resp.Results {
		if st != ua.StatusOK {
			t.Errorf("acknowledgement of message %d: %v", acks[i].SequenceNumber, st)
		}
	}

	transfer, err := c2.TransferSubscriptions(ctx, []uint32{s.id}, false)
	if err != nil {
		t.Fatalf("TransferSubscriptions: %v", err)
	}
	if len(transfer.Results) != 1 || transfer.Results[0].StatusCode != ua.StatusOK {
		t.Fatalf("transfer: %+v, want Good", transfer.Results)
	}
	var want []uint32
	for _, nm := range second {
		want = append(want, nm.SequenceNumber)
	}
	if got := transfer.Results[0].AvailableSequenceNumbers; !slices.Equal(got, want) {
		t.Errorf("available %v, want %v: the messages %v were acknowledged", got, want, describeMessages(first))
	}
}

// dialUserClient connects a client as a user of testutil.UserServer.
func dialUserClient(t *testing.T, endpoint string) *opcua.Client {
	t.Helper()
	c, err := opcua.NewClient(endpoint, opcua.InsecureNoSecurity(),
		opcua.SecurityModeString("None"),
		opcua.AuthUsername("alice", "secret"),
	)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
	defer cancel()
	if err := c.Connect(ctx); err != nil {
		t.Fatalf("Connect(%q): %v", endpoint, err)
	}
	cleanup.Register(t, func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = c.Close(ctx)
	})
	return c
}
