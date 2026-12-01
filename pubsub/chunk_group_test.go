// SPDX-License-Identifier: MIT

package pubsub

import (
	"context"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/pubsub/uadp"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// signedAnnouncement returns the chunks of an announcement of publisher 8,
// signed with the keys of src.
func signedAnnouncement(t *testing.T, src security.KeySource, d *message.Discovery) [][]byte {
	t.Helper()
	nonce := uint32(0)
	parts, err := uadp.EncodeChunks(&message.NetworkMessage{
		Type: message.NetworkMessageDiscoveryResponse, UADPMask: ua.UADPNetworkMessageContentMaskPublisherID,
		PublisherID: message.NewPublisherID(message.PublisherIDUInt16, 8), Discovery: d,
	}, &uadp.EncodeOptions{SecurityMode: ua.MessageSecurityModeSign, Keys: src, NextNonceSequence: func() uint32 { nonce++; return nonce }}, 120)
	require.NoError(t, err)
	require.Greater(t, len(parts), 2)
	return parts
}

// mixedChunks returns the chunks of a but the last, and the last one of b.
func mixedChunks(t *testing.T, a, b [][]byte) [][]byte {
	t.Helper()
	require.Len(t, b, len(a))
	for i := range a {
		require.Len(t, b[i], len(a[i]))
	}
	n := len(a) - 1
	return append(append([][]byte(nil), a[:n]...), b[n])
}

// TestChunksOfSecurityGroupsAreKeptApart: a chunked announcement is
// reassembled of chunks verified with the keys of one SecurityGroup.
func TestChunksOfSecurityGroupsAreKeptApart(t *testing.T) {
	t.Parallel()
	metaData := func(name string) *message.Discovery {
		md := MetaData("pds", Field{Name: name, Type: ua.TypeIDInt32}, Field{Name: "second", Type: ua.TypeIDInt32})
		md.ConfigurationVersion = &ua.ConfigurationVersionDataType{MajorVersion: 77, MinorVersion: 77}
		return &message.Discovery{Type: message.DiscoveryDataSetMetaData, SequenceNumber: 5, DataSetWriterID: 20, MetaData: md}
	}
	url := memURL(t)
	ks := regressKeys(t, "A", "B")
	a, b := regressSource(t, ks, "A"), regressSource(t, ks, "B")
	sub := newRuntime(t, NewConfiguration(nil, AttachReaderGroups(memConnection("sub", url, nil),
		Secure(ReaderGroup("rgA", DataSetReader("ra", uint16(8), 1, 10, nil)), ua.MessageSecurityModeSign, "A"),
		Secure(ReaderGroup("rgB", DataSetReader("rb", uint16(8), 2, 20, nil)), ua.MessageSecurityModeSign, "B"))),
		WithKeySource("A", a), WithKeySource("B", b))
	require.Eventually(t, func() bool { return bus.subscribers(url) > 0 }, 5*time.Second, time.Millisecond)
	rid := mustID(t, sub, KindDataSetReader, mustID(t, sub, KindReaderGroup, mustID(t, sub, KindConnection, Root, "sub"), "rgB"), "rb")
	fields := func() []*ua.FieldMetaData {
		cfg, err := sub.DataSetReaderConfig(rid)
		require.NoError(t, err)
		return cfg.DataSetMetaData.Fields
	}

	own, other := signedAnnouncement(t, b, metaData("name1")), signedAnnouncement(t, a, metaData("name2"))
	for _, x := range mixedChunks(t, other, own) {
		bus.inject(url, "", x)
	}
	require.Eventually(t, func() bool { return counters(t, sub).ChunksReceived == uint64(len(own)) }, 5*time.Second, time.Millisecond)
	require.Empty(t, fields(), "chunks signed with the keys of A are part of a message of B")
	require.Zero(t, counters(t, sub).ChunkedMessagesReceived)

	// The other chunks of B complete its message, beside those of A.
	for _, x := range own[:len(own)-1] {
		bus.inject(url, "", x)
	}
	require.Eventually(t, func() bool { return len(fields()) == 2 }, 5*time.Second, time.Millisecond)
	require.Equal(t, "name1", fields()[0].Name)
}

// TestDiscoverActionChunksOfSecurityGroups: the same for the chunks of an
// ActionMetaData that a Requestor waits for.
func TestDiscoverActionChunksOfSecurityGroups(t *testing.T) {
	t.Parallel()
	meta := func(name string) *message.Discovery {
		return &message.Discovery{Type: message.DiscoveryActionMetaData, SequenceNumber: 5, DataSetWriterID: 100,
			ActionTargets:   []*ua.ActionTargetDataType{{ActionTargetID: 1, Name: name, Description: ua.NewLocalizedText("")}},
			RequestMetaData: MetaData("request", Field{Name: "a", Type: ua.TypeIDInt32}),
			MetaData:        MetaData("response", Field{Name: "sum", Type: ua.TypeIDInt32})}
	}
	url := memURL(t)
	ks := regressKeys(t, "A", "B")
	a, b := regressSource(t, ks, "A"), regressSource(t, ks, "B")
	req := startReal(t, requestorConfig(url), WithKeySource("A", a), WithKeySource("B", b))
	waitRunning(t, req, "Requestor")
	type result struct {
		m   *ActionMetaData
		err error
	}
	results := map[string]chan result{"A": make(chan result, 1), "B": make(chan result, 1)}
	for g, ch := range results {
		tg := calcTarget()
		tg.PublisherID = uint16(8)
		tg.SecurityMode, tg.SecurityGroupID, tg.Timeout = ua.MessageSecurityModeSign, g, 10*time.Second
		go func() {
			m, err := req.DiscoverAction(context.Background(), tg)
			ch <- result{m, err}
		}()
	}
	c := req.conns[0]
	require.Eventually(t, func() bool {
		req.lock()
		defer req.unlock()
		return len(c.act.waiters) == 2
	}, 5*time.Second, time.Millisecond)
	// The waiters are there before the subscription.
	req.lock()
	gen, seq := c.gen, c.topicsSeq
	req.unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	require.NoError(t, req.waitSubscribed(ctx, c, gen, seq, ""))

	own, other := signedAnnouncement(t, b, meta("name1")), signedAnnouncement(t, a, meta("name2"))
	for _, x := range mixedChunks(t, other, own) {
		bus.inject(url, "", x)
	}
	for _, x := range own[:len(own)-1] {
		bus.inject(url, "", x)
	}
	r := <-results["B"]
	require.NoError(t, r.err)
	require.Equal(t, "name1", r.m.ActionTargets[0].Name)
	bus.inject(url, "", other[len(other)-1])
	r = <-results["A"]
	require.NoError(t, r.err)
	require.Equal(t, "name2", r.m.ActionTargets[0].Name)
}

// TestSecuredMetaDataFirst: a secured message is decoded with the
// DataSetMetaData of a secured reader rather than with that of an unsecured
// one with the same filter.
func TestSecuredMetaDataFirst(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	ks := regressKeys(t, "sg")
	src := regressSource(t, ks, "sg")
	rec := &recorder{}
	sub := newRuntime(t, NewConfiguration(nil, AttachReaderGroups(memConnection("sub", url, nil),
		ReaderGroup("open", DataSetReader("ro", uint16(8), 1, 1, MetaData("open", Field{Name: "a", Type: ua.TypeIDUint16}, Field{Name: "b", Type: ua.TypeIDUint16}))),
		Secure(ReaderGroup("rg", DataSetReader("rs", uint16(8), 1, 1, MetaData("pds", Field{Name: "a", Type: ua.TypeIDInt32}))), ua.MessageSecurityModeSign, "sg"))),
		WithDataSetHandler(rec.handler), WithKeySource("sg", src))
	require.NotNil(t, sub)
	require.Eventually(t, func() bool { return bus.subscribers(url) > 0 }, 5*time.Second, time.Millisecond)
	md := MetaData("pds", Field{Name: "a", Type: ua.TypeIDInt32})
	b, err := uadp.Encode(&message.NetworkMessage{
		Type: message.NetworkMessageDataSet, UADPMask: DefaultUADPNetworkMessageContentMask,
		PublisherID: message.NewPublisherID(message.PublisherIDUInt16, 8),
		GroupHeader: message.GroupHeader{WriterGroupID: 1, SequenceNumber: 1},
		Messages: []*message.DataSetMessage{{
			DataSetWriterID: 1, Type: message.DataSetMessageKeyFrame, Valid: true, FieldEncoding: message.FieldEncodingRawData,
			Fields: []*message.Field{{Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(int32(0x10002))}}},
		}},
	}, &uadp.EncodeOptions{SecurityMode: ua.MessageSecurityModeSign, Keys: src, NonceSequence: 1,
		MetaData: func(message.PublisherID, uint16, uint16) *ua.DataSetMetaDataType { return md }})
	require.NoError(t, err)
	bus.inject(url, "", b)
	require.Eventually(t, func() bool { return len(rec.dataSets()) == 2 }, 5*time.Second, time.Millisecond)
	for _, d := range rec.dataSets() {
		require.Equal(t, int32(0x10002), d.Fields[0].Value.Value.Value())
	}
}
