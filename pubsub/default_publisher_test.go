// SPDX-License-Identifier: MIT

package pubsub

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/pubsub/jsonmsg"
	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/pubsub/transport"
	"github.com/otfabric/go-opcua/pubsub/uadp"
	"github.com/otfabric/go-opcua/ua"
)

var defaultPub77 = message.NewPublisherID(message.PublisherIDUInt64, 77)

// "The default PublisherId is used if it is not assigned by a configuration tool"
// (Part 14 §6.2.7.1): in the configuration, the DataSetMessages and the discovery
// announcements, of which those of the connection and of the application have one
// SequenceNumber.
func TestDefaultPublisherPublishes(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	ds, pds := e2eData(t)
	cfg := NewConfiguration([]*ua.PublishedDataSetDataType{pds},
		AttachWriterGroups(memConnection("c", url, nil), WriterGroup("wg", 1, 10*time.Millisecond, DataSetWriter("w", 1, "pds"))))
	require.NoError(t, Validate(cfg))
	p := newRuntime(t, cfg, WithDataSource(ds), WithDefaultPublisherID(77))
	require.Nil(t, cfg.Connections[0].PublisherID, "that of the application is as it was")
	require.Equal(t, uint64(77), p.Configuration().Connections[0].PublisherID.Value())
	cid := mustID(t, p, KindConnection, Root, "c")
	waitState(t, p, mustID(t, p, KindWriterGroup, cid, "wg"), ua.PubSubStateOperational)

	require.Eventually(t, func() bool { return len(bus.sentTo(url)) > 0 }, 5*time.Second, time.Millisecond)
	nm, err := uadp.Decode(bus.sentTo(url)[0].Payload, nil)
	require.NoError(t, err)
	require.Equal(t, defaultPub77, nm.PublisherID)

	probe := func(r *message.DiscoveryRequest, pub message.PublisherID) {
		t.Helper()
		b, err := uadp.Encode(&message.NetworkMessage{Type: message.NetworkMessageDiscoveryRequest, UADPMask: ua.UADPNetworkMessageContentMaskPublisherID,
			PublisherID: pub, Request: r}, nil)
		require.NoError(t, err)
		bus.inject(url, "", b)
	}
	probe(probeOf(message.InformationDataSetMetaData), message.NewPublisherID(message.PublisherIDUInt16, 77)) // another one
	probe(probeOf(message.InformationDataSetMetaData), defaultPub77)
	probe(probeOf(message.InformationPubSubConnections), defaultPub77)
	require.Eventually(t, func() bool { return len(sentAnnouncements(t, url, nil)) >= 2 }, 5*time.Second, time.Millisecond)
	got := sentAnnouncements(t, url, nil)
	require.Len(t, got, 2)
	for i, nm := range got {
		require.Equal(t, defaultPub77, nm.PublisherID)
		require.Equal(t, uint16(i), nm.Discovery.SequenceNumber)
	}
	require.Equal(t, message.DiscoveryDataSetMetaData, got[0].Discovery.Type)
	require.Equal(t, uint64(77), got[1].Discovery.Connections[0].PublisherID.Value())
}

// A String for the JSON message mapping of a broker.
func TestDefaultPublisherJSON(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	ds, pds := e2eData(t)
	p := newRuntime(t, NewConfiguration([]*ua.PublishedDataSetDataType{pds},
		AttachWriterGroups(brokerConnection("c", url, nil, MappingJSON), JSONWriterGroup("wg", 1, 10*time.Millisecond, "q", DataSetWriter("w", 1, "pds")))),
		WithDataSource(ds), WithDefaultPublisherID(77))
	require.Equal(t, "77", p.Configuration().Connections[0].PublisherID.Value())
	require.Eventually(t, func() bool { return len(bus.sentTo(url)) > 0 }, 5*time.Second, time.Millisecond)
	nm, err := jsonmsg.Decode(bus.sentTo(url)[0].Payload, nil)
	require.NoError(t, err)
	require.Equal(t, "77", nm.PublisherID.String())
}

// A connection that only subscribes has no PublisherId, "only relevant for the
// Publisher functionality" (§6.2.7.1), until it has a WriterGroup.
func TestDefaultPublisherOfSubscriber(t *testing.T) {
	t.Parallel()
	_, pds := e2eData(t)
	p, err := New(NewConfiguration([]*ua.PublishedDataSetDataType{pds}, AttachReaderGroups(memConnection("c", memURL(t), nil), ReaderGroup("rg")),
		memConnection("set", memURL(t), uint64(77))), WithDefaultPublisherID(77))
	require.NoError(t, err)
	cid, set := mustID(t, p, KindConnection, Root, "c"), mustID(t, p, KindConnection, Root, "set")
	check := func(want any) {
		t.Helper()
		v, err := p.PublisherID(cid)
		require.NoError(t, err)
		require.Equal(t, want, v.Value())
		c, err := p.ConnectionConfig(cid)
		require.NoError(t, err)
		require.Equal(t, want, c.PublisherID.Value())
	}
	check(nil)
	_, err = p.AddWriterGroup(cid, WriterGroup("wg", 1, time.Second, DataSetWriter("w", 1, "nosuch")))
	require.ErrorIs(t, err, ua.StatusBadConfigurationError)
	check(nil)
	wg := WriterGroup("wg", 1, time.Second, DataSetWriter("w", 1, "pds"))
	gid, err := p.AddWriterGroup(cid, wg)
	require.NoError(t, err)
	check(uint64(77))

	// It shares the numbers of the announcements with the application and the
	// other connections that have the default PublisherId (Table 168).
	p.lock()
	c, other := p.comps[cid].(*connection), p.comps[set].(*connection)
	require.Equal(t, uint16(0), c.nextAnnouncement())
	require.Equal(t, uint16(1), other.nextAnnouncement())
	require.Equal(t, uint32(2), p.appSeq.Load())
	// Its sequence numbers go on.
	w := p.comps[gid].(*writerGroup).writers[0]
	w.seq = 9
	p.unlock()
	require.NoError(t, p.RemoveWriterGroup(gid))
	check(uint64(77))
	gid, err = p.AddWriterGroup(cid, wg)
	require.NoError(t, err)
	p.lock()
	require.Equal(t, uint32(9), p.comps[gid].(*writerGroup).writers[0].seq)
	p.unlock()

	_, err = p.PublisherID(gid)
	require.ErrorIs(t, err, ua.StatusBadNotFound)
}

// The GroupVersions of a stored configuration are those of the WriterGroups with
// the default PublisherId.
func TestRestoreDefaultPublisher(t *testing.T) {
	t.Parallel()
	_, pds := e2eData(t)
	cfg := NewConfiguration([]*ua.PublishedDataSetDataType{pds}, AttachWriterGroups(memConnection("pub", memURL(t), nil), vGroup(0, 1)))
	p, err := New(cfg, WithDefaultPublisherID(77))
	require.NoError(t, err)
	stored := p.Configuration()
	stored.Connections[0].PublisherID = nil
	p, err = New(NewConfiguration([]*ua.PublishedDataSetDataType{pds}), WithDefaultPublisherID(77))
	require.NoError(t, err)
	p.RestoreGroupVersions(stored)
	p.lock()
	defer p.unlock()
	require.NotEmpty(t, p.versions.records)
	c := &connection{base: base{name: "other"}, url: stored.Connections[0].Address.Value.(*ua.NetworkAddressURLDataType).URL, pubID: defaultPub77}
	g := &writerGroup{base: base{name: "other"}, conn: c, cfg: stored.Connections[0].WriterGroups[0]}
	require.NotZero(t, p.versions.take(g.versionKeys()).highest)
}

// The RequestorId is "the PublisherId of the Requestor" (§7.2.4.4.2), the default
// one of a connection without: so is that of the Responder.
func TestDefaultPublisherActions(t *testing.T) {
	t.Parallel()
	for m, profile := range map[MessageMapping]string{MappingUADP: transport.ProfileMQTTUADP, MappingJSON: transport.ProfileMQTTJSON} {
		url := memURL(t) + strconv.Itoa(int(m))
		rcfg, qcfg, queue := brokerActionConfigs(url, m)
		rcfg.Connections[0].PublisherID, qcfg.Connections[0].PublisherID = nil, nil
		got := make(chan ActionInvocation, 1)
		resp := startReal(t, rcfg, WithDefaultPublisherID(71), WithActionHandler("Calc", 1, func(ctx context.Context, in []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
			inv, _ := ActionInvocationFrom(ctx)
			got <- inv
			return addHandler(ctx, in)
		}))
		req := startReal(t, qcfg, WithDefaultPublisherID(77))
		waitRunning(t, resp, "Responder")
		waitRunning(t, req, "Requestor")
		waitResponder(t, resp)
		tg := calcTarget()
		tg.PublisherID, tg.RequestAddress = resp.DefaultPublisherID(profile), queue
		tg.RequestMetaData = MetaData("CalcRequest", Field{Name: "A", Type: ua.TypeIDInt32}, Field{Name: "B", Type: ua.TypeIDInt32})
		res, err := req.CallAction(context.Background(), tg, int32s(1, 10))
		require.NoError(t, err)
		require.Equal(t, ua.StatusGood, res.Status)
		require.Equal(t, int32(11), res.Outputs[0].Value())
		inv := <-got
		require.Equal(t, "77", inv.RequestorID.String())
		require.Nil(t, req.Configuration().Connections[0].PublisherID.Value(), "it does not publish")
	}
}
