// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/pubsub/remote"
	"github.com/otfabric/go-opcua/pubsub/transport"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

func idsGroup(name string, id, writer uint16) *ua.WriterGroupDataType {
	return pubsub.WriterGroup(name, id, time.Second, pubsub.DataSetWriter("w", writer, ""))
}

// TestPubSubConfigurationUniqueIDs: WriterGroupIds and DataSetWriterIds are unique
// for a PublisherId (Part 14 §6.2.6.1, §6.2.4.1) in what CloseAndUpdate and the
// deprecated Methods configure, also if one connection has the default PublisherId
// in its configuration and the other one gets it.
func TestPubSubConfigurationUniqueIDs(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	conn := func(name string, pub any, gs ...*ua.WriterGroupDataType) *ua.PubSubConnectionDataType {
		return pubsub.AttachWriterGroups(pubsub.UDPConnection(name, psURL("ids-"+t.Name()+name), pub), gs...)
	}
	srv, url := testutil.NewTestServer(t, testutil.AdminRoles(), testutil.Encrypted(), server.WithPubSub(pubsub.NewConfiguration(nil,
		conn("A", uint64(77), idsGroup("g", 1, 1)), conn("B", nil), conn("C", uint16(5), idsGroup("g", 1, 1), idsGroup("h", 2, 2))),
		pubsub.WithDefaultPublisherID(77)))
	r := remote.New(testutil.NewEncryptedClient(t, url))
	addGroup := func(ws ...uint16) []*ua.PubSubConfigurationRefDataType {
		refs := []*ua.PubSubConfigurationRefDataType{remote.Ref(refAdd, refWG, 0, 0, 0)}
		for i := range ws {
			refs = append(refs, remote.Ref(refAdd, refWriter, 0, 0, uint16(i)))
		}
		return refs
	}
	before := srv.PubSub().Configuration()
	for _, c := range []*ua.PubSubConnectionDataType{
		conn("B", nil, idsGroup("g", 1, 2)), conn("B", nil, idsGroup("g", 2, 1)),
		conn("C", nil, idsGroup("x", 1, 3)), conn("C", nil, idsGroup("x", 3, 1)),
	} {
		res := updateResult(t, r, &ua.PubSubConfiguration2DataType{Connections: []*ua.PubSubConnectionDataType{c}}, true, addGroup(1)...)
		require.False(t, res.ChangesApplied)
		require.Contains(t, res.Results, ua.StatusBadConfigurationError)
		cid, ok := srv.PubSub().Lookup(pubsub.KindConnection, pubsub.Root, c.Name)
		require.True(t, ok)
		n, ok := srv.PubSubNodeID(cid)
		require.True(t, ok)
		_, err := r.AddWriterGroup(ctx, n, c.WriterGroups[0])
		require.ErrorIs(t, err, ua.StatusBadConfigurationError)
		if c.Name == "C" {
			_, err = r.AddConnection(ctx, conn("D", uint16(5), c.WriterGroups[0]))
			require.ErrorIs(t, err, ua.StatusBadConfigurationError)
		}
	}
	gid, ok := srv.PubSub().Lookup(pubsub.KindWriterGroup, func() pubsub.ComponentID {
		c, _ := srv.PubSub().Lookup(pubsub.KindConnection, pubsub.Root, "C")
		return c
	}(), "h")
	require.True(t, ok)
	gn, ok := srv.PubSubNodeID(gid)
	require.True(t, ok)
	_, err := r.AddDataSetWriter(ctx, gn, pubsub.DataSetWriter("x", 1, ""))
	require.ErrorIs(t, err, ua.StatusBadConfigurationError)
	requireConfig(t, before, srv.PubSub().Configuration())

	// Only the result counts: two groups and their writers change their ids.
	swap := conn("C", uint16(5), idsGroup("g", 2, 2), idsGroup("h", 1, 1))
	res := updateResult(t, r, &ua.PubSubConfiguration2DataType{Connections: []*ua.PubSubConnectionDataType{swap}}, true,
		remote.Ref(refModify, refWG, 0, 0, 0), remote.Ref(refModify, refWG, 0, 1, 0),
		remote.Ref(refModify, refWriter, 0, 0, 0), remote.Ref(refModify, refWriter, 0, 1, 0))
	require.Equal(t, []ua.StatusCode{ua.StatusOK, ua.StatusOK, ua.StatusOK, ua.StatusOK}, res.Results)
	require.True(t, res.ChangesApplied)
	// And what is free with the removal of another one.
	res = updateResult(t, r, &ua.PubSubConfiguration2DataType{Connections: []*ua.PubSubConnectionDataType{conn("B", nil, idsGroup("g", 1, 1)), conn("A", nil)}}, true,
		append(addGroup(1), remote.Ref(refRemove, refConn, 1, 0, 0))...)
	require.Equal(t, []ua.StatusCode{ua.StatusOK, ua.StatusOK, ua.StatusOK}, res.Results)
}

// TestPubSubConfigurationReservedIDs: "The reserved IDs can only be used for
// configuration modifications through the same Session", until one is used (Part 14
// §9.1.3.7.5).
func TestPubSubConfigurationReservedIDs(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	udp := psURL("reserved-" + t.Name())
	conn := func(gs ...*ua.WriterGroupDataType) *ua.PubSubConnectionDataType {
		return pubsub.AttachWriterGroups(pubsub.UDPConnection("C", udp, uint16(5)), gs...)
	}
	srv, url := testutil.NewTestServer(t, testutil.AdminRoles(), testutil.Encrypted(), server.WithPubSub(pubsub.NewConfiguration(nil, conn(idsGroup("g", 1, 1)))))
	rt := srv.PubSub()
	cl := testutil.NewEncryptedClient(t, url)
	mine, other := remote.New(cl), remote.New(testutil.NewEncryptedClient(t, url))
	ids, err := mine.ReserveIDs(ctx, transport.ProfileUDPUADP, 3, 2)
	require.NoError(t, err)
	gs, ws := ids.WriterGroupIDs, ids.DataSetWriterIDs
	node := func(kind pubsub.ComponentKind, parent pubsub.ComponentID, name string) (pubsub.ComponentID, *ua.NodeID) {
		c, ok := rt.Lookup(kind, parent, name)
		require.True(t, ok)
		n, ok := srv.PubSubNodeID(c)
		require.True(t, ok)
		return c, n
	}
	cid, cn := node(pubsub.KindConnection, pubsub.Root, "C")
	_, gn := node(pubsub.KindWriterGroup, cid, "g")
	update := func(r *remote.Client, c *ua.PubSubConnectionDataType, refs ...*ua.PubSubConfigurationRefDataType) []ua.StatusCode {
		return updateResult(t, r, &ua.PubSubConfiguration2DataType{Connections: []*ua.PubSubConnectionDataType{c}}, true, refs...).Results
	}
	refused := []ua.StatusCode{ua.StatusBadConfigurationError}
	done := []ua.StatusCode{ua.StatusOK}

	before := rt.Configuration()
	require.Equal(t, refused, update(other, conn(idsGroup("x", gs[0], 9)), remote.Ref(refAdd, refWG, 0, 0, 0)))
	require.Equal(t, refused, update(other, conn(idsGroup("g", gs[0], 9)), remote.Ref(refModify, refWG, 0, 0, 0)))
	writer := conn(idsGroup("g", 1, ws[0]))
	require.Equal(t, refused, update(other, writer, remote.Ref(refModify, refWriter, 0, 0, 0)))
	added := conn(pubsub.WriterGroup("g", 1, time.Second, pubsub.DataSetWriter("x", ws[0], "")))
	require.Equal(t, refused, update(other, added, remote.Ref(refAdd, refWriter, 0, 0, 0)))
	for _, g := range []*ua.WriterGroupDataType{idsGroup("x", gs[0], 9), idsGroup("x", 9, ws[0])} {
		_, err = other.AddWriterGroup(ctx, cn, g)
		require.ErrorIs(t, err, ua.StatusBadConfigurationError)
		d := pubsub.AttachWriterGroups(pubsub.UDPConnection("D", udp, uint16(6)), g)
		_, err = other.AddConnection(ctx, d)
		require.ErrorIs(t, err, ua.StatusBadConfigurationError)
	}
	_, err = other.AddDataSetWriter(ctx, gn, pubsub.DataSetWriter("x", ws[0], ""))
	require.ErrorIs(t, err, ua.StatusBadConfigurationError)
	requireConfig(t, before, rt.Configuration())

	// The Session that has them uses them, with CloseAndUpdate and the Methods.
	require.Equal(t, done, update(mine, conn(idsGroup("x", gs[0], 9)), remote.Ref(refAdd, refWG, 0, 0, 0)))
	require.Equal(t, done, update(mine, added, remote.Ref(refAdd, refWriter, 0, 0, 0)))
	_, err = mine.AddWriterGroup(ctx, cn, idsGroup("y", gs[1], ws[1]))
	require.NoError(t, err)

	// The reservations are over: the other Session changes the groups, and uses the
	// ids when they are free.
	require.Equal(t, done, update(other, conn(idsGroup("x", gs[0], 9)), remote.Ref(refModify, refWG, 0, 0, 0)))
	for i, name := range []string{"x", "y"} {
		_, n := node(pubsub.KindWriterGroup, cid, name)
		require.NoError(t, other.RemoveGroup(ctx, cn, n))
		_, err = other.AddWriterGroup(ctx, cn, pubsub.WriterGroup("other-"+name, gs[i], time.Second))
		require.NoError(t, err)
	}

	// One that the application uses is not reserved any more either, and the others
	// not after the Session.
	_, err = rt.AddWriterGroup(cid, pubsub.WriterGroup("app", gs[2], time.Second))
	require.NoError(t, err)
	require.Equal(t, done, update(other, conn(pubsub.WriterGroup("app", gs[2], 2*time.Second)), remote.Ref(refModify, refWG, 0, 0, 0)))
	ids, err = mine.ReserveIDs(ctx, transport.ProfileUDPUADP, 1, 0)
	require.NoError(t, err)
	last := conn(pubsub.WriterGroup("last", ids.WriterGroupIDs[0], time.Second))
	require.Equal(t, refused, update(other, last, remote.Ref(refAdd, refWG, 0, 0, 0)))
	require.NoError(t, cl.Close(ctx))
	require.Equal(t, done, update(other, last, remote.Ref(refAdd, refWG, 0, 0, 0)))
}
