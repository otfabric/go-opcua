// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// subscribeMessages monitors the events of a notifier and returns a func that waits for
// the event with the Message end and returns the Messages up to it.
func subscribeMessages(t *testing.T, c *opcua.Client, notifier *ua.NodeID) func(end string) []string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	cleanup.Register(t, cancel)
	notify := make(chan *opcua.PublishNotificationData, 64)
	sub, _, err := c.NewSubscription().Interval(20 * time.Millisecond).NotifyChannel(notify).Start(ctx)
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = sub.Cancel(context.Background()) })
	res, err := sub.Monitor(ctx, ua.TimestampsToReturnBoth, &ua.MonitoredItemCreateRequest{
		ItemToMonitor:  &ua.ReadValueID{NodeID: notifier, AttributeID: ua.AttributeIDEventNotifier},
		MonitoringMode: ua.MonitoringModeReporting,
		RequestedParameters: &ua.MonitoringParameters{ClientHandle: 1, QueueSize: 100, DiscardOldest: true,
			Filter: ua.NewExtensionObject(ua.NewEventFilter().Select("Message").Build())},
	})
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, res.Results[0].StatusCode)
	return func(end string) []string {
		t.Helper()
		var got []string
		for {
			select {
			case msg := <-notify:
				require.NoError(t, msg.Error)
				enl, ok := msg.Value.(*ua.EventNotificationList)
				if !ok {
					continue
				}
				for _, e := range enl.Events {
					lt, ok := e.EventFields[0].Value().(*ua.LocalizedText)
					require.True(t, ok)
					if lt.Text == end {
						return got
					}
					got = append(got, lt.Text)
				}
			case <-ctx.Done():
				t.Fatal("timeout waiting for an event")
			}
		}
	}
}

// TestEventRestrictionsE2E: the AccessRestrictions of the SourceNode and of the
// EventType of an event hold over the wire, whichever notifier it is monitored at
// (OPC 10000-3 §8.55, §8.56; OPC 10000-2 §3.1.1).
func TestEventRestrictionsE2E(t *testing.T) {
	var notifier, source, typ *server.Node
	f := newEnforcement(t, func(f *enforcement) {
		notifier, source, typ = f.node("notifier", ua.NodeClassObject), f.node("source", ua.NodeClassObject), f.node("type", ua.NodeClassObjectType)
		require.NoError(t, notifier.SetAttribute(ua.AttributeIDEventNotifier, server.DataValueFromValue(byte(1))))
		restrict(t, source, ua.AccessRestrictionTypeEncryptionRequired)
		restrict(t, typ, ua.AccessRestrictionTypeSigningRequired)
	})
	plain := subscribeMessages(t, f.client(t, ""), notifier.ID())
	signed := subscribeMessages(t, f.secured(t, ua.MessageSecurityModeSign, ""), notifier.ID())
	encrypted := subscribeMessages(t, f.secured(t, signAndEncrypt, ""), notifier.ID())

	base := ua.NewNumericNodeID(0, id.BaseEventType)
	emit := func(message string, eventType, sourceNode *ua.NodeID) {
		require.NoError(t, f.srv.EmitBaseEvent(notifier.ID(), &server.BaseEvent{EventID: []byte(message), EventType: eventType, SourceNode: sourceNode,
			Time: time.Now(), Message: ua.NewLocalizedText(message), Severity: 1}))
	}
	emit("source", base, source.ID())
	emit("type", typ.ID(), notifier.ID())
	emit("neither", base, notifier.ID())
	emit("null", base, nil)
	emit("end", base, notifier.ID())
	require.Equal(t, []string{"neither", "null"}, plain("end"))
	require.Equal(t, []string{"type", "neither", "null"}, signed("end"))
	require.Equal(t, []string{"source", "type", "neither", "null"}, encrypted("end"))
}
