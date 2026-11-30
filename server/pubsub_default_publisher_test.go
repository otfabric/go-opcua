// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/pubsub/remote"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// The PublisherId of a connection that a WriterGroup is added to is the default
// one if it had none: in the result of the update, in the configuration and in the
// information model, where the change is notified (Part 14 §6.2.7.1, §9.1.5.2).
func TestSubscriberConnectionPublishes(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	conn := func() *ua.PubSubConnectionDataType {
		return pubsub.UDPConnection("c", psURL("SubscriberPublishes"), nil)
	}
	b := newBridgeServer(t, server.WithPubSub(pubsub.NewConfiguration(nil, pubsub.AttachReaderGroups(conn(), pubsub.ReaderGroup("rg"))),
		pubsub.WithDefaultPublisherID(77)))
	rt := b.srv.PubSub()
	cid, ok := rt.Lookup(pubsub.KindConnection, pubsub.Root, "c")
	require.True(t, ok)
	c := testutil.NewTestClient(t, b.url)
	property := func() *ua.NodeID {
		t.Helper()
		obj, ok := b.srv.PubSubNodeID(cid)
		require.True(t, ok)
		n, err := c.Node(obj).TranslateBrowsePathInNamespaceToNodeID(ctx, 0, "PublisherId")
		require.NoError(t, err)
		return n
	}
	read := func(n *ua.NodeID) any {
		t.Helper()
		v, err := c.Node(n).Value(ctx)
		require.NoError(t, err)
		return v.Value()
	}
	require.Nil(t, read(property()))

	ch := make(chan *opcua.PublishNotificationData, 64)
	sub, err := c.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: 20 * time.Millisecond}, ch)
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = sub.Cancel(ctx) })
	_, err = sub.Monitor(ctx, ua.TimestampsToReturnBoth, opcua.NewMonitoredItemCreateRequestWithDefaults(property(), ua.AttributeIDValue, 1))
	require.NoError(t, err)

	update := func(refs ...ua.PubSubConfigurationRefMask) (u *server.PubSubConfigurationUpdate) {
		t.Helper()
		file := conn()
		file.WriterGroups = []*ua.WriterGroupDataType{pubsub.WriterGroup("wg", 1, time.Hour)}
		file.ReaderGroups = []*ua.ReaderGroupDataType{pubsub.ReaderGroup("rg2")}
		var rs []*ua.PubSubConfigurationRefDataType
		for _, m := range refs {
			rs = append(rs, &ua.PubSubConfigurationRefDataType{ConfigurationMask: m})
		}
		require.Equal(t, ua.StatusOK, b.call(t, func(ctx context.Context) (sc ua.StatusCode) {
			u, sc = b.srv.UpdatePubSubConfiguration(ctx, &ua.PubSubConfiguration2DataType{Connections: []*ua.PubSubConnectionDataType{file}}, true, rs)
			return sc
		}))
		return u
	}
	// Only subscribing it has none.
	u := update(refMatch|refAdd|refConn, refAdd|refRG)
	require.True(t, u.ChangesApplied)
	require.Nil(t, u.ConfigurationValues[0].Identifier.Value())

	before := rt.Configuration()
	u = update(refMatch|refAdd|refConn, refAdd|refWG)
	require.True(t, u.ChangesApplied)
	require.Len(t, u.ConfigurationValues, 2)
	require.Equal(t, uint64(77), u.ConfigurationValues[0].Identifier.Value())
	require.Equal(t, uint16(1), u.ConfigurationValues[1].Identifier.Value())
	require.Equal(t, uint64(77), rt.Configuration().Connections[0].PublisherID.Value())
	id, _ := rt.Lookup(pubsub.KindConnection, pubsub.Root, "c")
	require.Equal(t, cid, id, "the connection kept running")
	require.Equal(t, uint64(77), read(property()))
	deadline := time.After(20 * time.Second)
	for seen := false; !seen; {
		select {
		case m := <-ch:
			dc, ok := m.Value.(*ua.DataChangeNotification)
			for i := 0; ok && i < len(dc.MonitoredItems); i++ {
				seen = seen || dc.MonitoredItems[i].Value.Value.Value() == uint64(77)
			}
		case <-deadline:
			t.Fatal("no notification")
		}
	}

	// Modified by an element without one it keeps it.
	modified := update(refModify | refConn)
	require.Equal(t, ua.StatusOK, modified.ReferenceResults[0])
	require.Equal(t, uint64(77), rt.Configuration().Connections[0].PublisherID.Value())
	require.True(t, modified.ChangesApplied)
	require.NoError(t, modified.Revert())

	// Back to the configuration before, without a PublisherId.
	require.NoError(t, u.Revert())
	require.Equal(t, before, rt.Configuration())
	cid, _ = rt.Lookup(pubsub.KindConnection, pubsub.Root, "c")
	require.Nil(t, read(property()))
}

// AddConnection and AddWriterGroup take connections without a PublisherId
// (Part 14 §9.1.3.4, §9.1.5.3), which the stored configuration has.
func TestAddPublisherWithoutID(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st := &gvStore{keeps: true}
	srv, url := testutil.NewTestServer(t, testutil.AdminRoles(), server.WithPubSub(nil, pubsub.WithDefaultPublisherID(77)), server.WithPubSubStore(st))
	r := remote.New(testutil.NewTestClient(t, url))
	with := pubsub.UDPConnection("with", psURL("AddPublisherWithout"), nil)
	with.WriterGroups = []*ua.WriterGroupDataType{pubsub.WriterGroup("wg", 1, time.Hour)}
	_, err := r.AddConnection(ctx, with)
	require.NoError(t, err)
	later, err := r.AddConnection(ctx, pubsub.UDPConnection("later", psURL("AddPublisherLater"), nil))
	require.NoError(t, err)
	stored, _ := st.stored()
	require.Nil(t, stored.Connections[1].PublisherID.Value())
	_, err = r.AddWriterGroup(ctx, later, pubsub.WriterGroup("wg", 2, time.Hour))
	require.NoError(t, err)
	stored, _ = st.stored()
	requireConfig(t, srv.PubSub().Configuration(), stored)
	for _, c := range stored.Connections {
		require.Equal(t, uint64(77), c.PublisherID.Value(), c.Name)
	}
}
