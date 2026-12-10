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

// The ModelChangeEvents that a user receives have the changes of the nodes that the
// user may browse, those of deleted nodes among them.
func TestModelChangeEvents_Browse(t *testing.T) {
	t.Parallel()
	var plant, secret *server.Node
	f := newEnforcement(t, func(f *enforcement) {
		folder := func(name string) *server.Node {
			n := f.ns.AddNode(server.NewFolderNode(ua.NewStringNodeID(f.ns.ID(), name), name))
			f.ns.AddNodeVersion(n)
			return n
		}
		plant, secret = folder("plant"), folder("secret")
		permit(t, secret, ua.RoleSecurityAdmin, ua.PermissionTypeBrowse)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	cleanup.Register(t, cancel)

	monitor := func(user string) func() map[string]ua.ModelChangeStructureVerbMask {
		c := f.secured(t, signAndEncrypt, user)
		notify := make(chan *opcua.PublishNotificationData, 64)
		sub, _, err := c.NewSubscription().Interval(20 * time.Millisecond).NotifyChannel(notify).Start(ctx)
		require.NoError(t, err)
		cleanup.Register(t, func() { _ = sub.Cancel(context.Background()) })
		filter := ua.NewEventFilter().Select("Changes").Where(ua.Field("EventType").Equals(ua.NewNumericNodeID(0, id.GeneralModelChangeEventType))).Build()
		res, err := sub.Monitor(ctx, ua.TimestampsToReturnBoth, &ua.MonitoredItemCreateRequest{
			ItemToMonitor:       &ua.ReadValueID{NodeID: ua.NewNumericNodeID(0, id.Server), AttributeID: ua.AttributeIDEventNotifier},
			MonitoringMode:      ua.MonitoringModeReporting,
			RequestedParameters: &ua.MonitoringParameters{ClientHandle: 1, Filter: ua.NewExtensionObject(filter), QueueSize: 100, DiscardOldest: true},
		})
		require.NoError(t, err)
		require.Equal(t, ua.StatusOK, res.Results[0].StatusCode)
		var queued []*ua.EventFieldList
		// The Changes of the next event.
		return func() map[string]ua.ModelChangeStructureVerbMask {
			t.Helper()
			for len(queued) == 0 {
				select {
				case msg := <-notify:
					require.NoError(t, msg.Error)
					if l, ok := msg.Value.(*ua.EventNotificationList); ok {
						queued = l.Events
					}
				case <-ctx.Done():
					t.Fatal("timeout waiting for an event")
				}
			}
			out := map[string]ua.ModelChangeStructureVerbMask{}
			for _, eo := range queued[0].EventFields[0].Value().([]*ua.ExtensionObject) {
				c := eo.Value.(*ua.ModelChangeStructureDataType)
				out[c.Affected.StringID()] = ua.ModelChangeStructureVerbMask(c.Verb)
			}
			queued = queued[1:]
			return out
		}
	}
	alice, bob := monitor("alice"), monitor("bob")
	type changes = map[string]ua.ModelChangeStructureVerbMask
	const added, removed = ua.ModelChangeStructureVerbMaskReferenceAdded, ua.ModelChangeStructureVerbMaskReferenceDeleted

	// A change of both nodes, one of the node that bob does not see, and one of the
	// other.
	secret.AddRef(plant, id.Organizes, true)
	require.Equal(t, changes{"plant": added, "secret": added}, alice())
	require.Equal(t, changes{"plant": added}, bob())
	secret.AddRef(f.ns.AddNode(server.NewFolderNode(ua.NewStringNodeID(f.ns.ID(), "inner"), "inner")), id.Organizes, true)
	require.Equal(t, changes{"secret": added}, alice())
	require.Equal(t, ua.StatusOK, f.ns.DeleteNode(secret.ID()))
	got := alice()
	require.NotZero(t, got["secret"]&ua.ModelChangeStructureVerbMaskNodeDeleted)
	require.Equal(t, removed, got["plant"])
	require.Equal(t, changes{"plant": removed}, bob())
}
