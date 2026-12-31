//go:build interop

// SPDX-License-Identifier: MIT

package interop

import (
	"context"
	"testing"
	"time"

	opcua "github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
)

// recordedDeviation compares the answer of a peer with a deviation that the
// ledger or docs/interop-gaps.md records. While the peer still answers
// recorded, the test skips: a deviation is no pass. It fails when the deviation
// is gone, so that the row is promoted and what works around it removed, and
// when the peer has a third answer.
func recordedDeviation[T comparable](t *testing.T, what string, got, want, recorded T) {
	t.Helper()
	switch got {
	case recorded:
		t.Skipf("recorded deviation: %s: %v, want %v", what, got, want)
	case want:
		t.Errorf("the recorded deviation is gone: %s: %v (recorded: %v); promote the row and remove the deviation", what, got, recorded)
	default:
		t.Errorf("%s: %v, neither what is right (%v) nor the recorded deviation (%v)", what, got, want, recorded)
	}
}

// peerTimestampWrite writes to Access.ReadWrite of a peer: the value alone, which
// has to work, and then a value with a SourceTimestamp, of which it returns the
// status. A server that does not write timestamps answers Bad_WriteNotSupported
// (Part 4 §5.11.4.2).
func peerTimestampWrite(t *testing.T, endpoint string) ua.StatusCode {
	t.Helper()
	c := dialClient(t, endpoint)
	ctx, nsIdx := findNS(t, c)
	nodeID := ua.NewStringNodeID(nsIdx, "Access.ReadWrite")
	writeInt32(t, c, ctx, nodeID, 3)
	resp, err := c.Write(ctx, &ua.WriteRequest{
		NodesToWrite: []*ua.WriteValue{{
			NodeID: nodeID, AttributeID: ua.AttributeIDValue,
			Value: &ua.DataValue{
				EncodingMask:    ua.DataValueValue | ua.DataValueSourceTimestamp,
				Value:           ua.MustVariant(int32(4)),
				SourceTimestamp: time.Now(),
			},
		}},
	})
	if err != nil {
		t.Fatalf("Write with a SourceTimestamp: %v", err)
	}
	if len(resp.Results) != 1 {
		t.Fatalf("Write with a SourceTimestamp: %d results, want 1", len(resp.Results))
	}
	return resp.Results[0]
}

func assertPeerWriteEncodingMask(t *testing.T, endpoint string) {
	t.Helper()
	if got := peerTimestampWrite(t, endpoint); got != ua.StatusBadWriteNotSupported {
		t.Errorf("Write with a SourceTimestamp: %v, want BadWriteNotSupported", got)
	}
}

// peerPercentDeadbandWithoutRange returns the status of a monitored item with a
// percent deadband on a variable that has no EURange. Part 8 §7.2: PercentDeadband
// "applies only to AnalogItems with an EURange Property".
func peerPercentDeadbandWithoutRange(t *testing.T, endpoint string) ua.StatusCode {
	t.Helper()
	c := dialClient(t, endpoint)
	ctx, nsIdx := findNS(t, c)
	sub, err := c.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: 200 * time.Millisecond}, make(chan *opcua.PublishNotificationData, 16))
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	cleanup.Register(t, func() { _ = sub.Cancel(context.Background()) })
	req := opcua.NewMonitoredItemCreateRequestWithDefaults(ua.NewStringNodeID(nsIdx, "Dynamic.Ramp"), ua.AttributeIDValue, 1)
	req.RequestedParameters.Filter = opcua.NewDataChangeFilter(ua.DataChangeTriggerStatusValue, ua.DeadbandTypePercent, 10)
	res, err := sub.Monitor(ctx, ua.TimestampsToReturnBoth, req)
	if err != nil {
		t.Fatalf("Monitor with a percent deadband: %v", err)
	}
	return res.Results[0].StatusCode
}
