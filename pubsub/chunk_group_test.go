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

// rawSigned is a signed message of publisher 8, writer group 1, writer 1 with one
// RawData Int32; without keys it is not signed.
func rawSigned(t *testing.T, src security.KeySource, seq uint16, v int32) []byte {
	t.Helper()
	opts := &uadp.EncodeOptions{MetaData: func(message.PublisherID, uint16, uint16) *ua.DataSetMetaDataType {
		return MetaData("pds", Field{Name: "a", Type: ua.TypeIDInt32})
	}}
	if src != nil {
		opts.SecurityMode, opts.Keys, opts.NonceSequence = ua.MessageSecurityModeSign, src, uint32(seq)
	}
	b, err := uadp.Encode(&message.NetworkMessage{
		Type: message.NetworkMessageDataSet, UADPMask: DefaultUADPNetworkMessageContentMask,
		PublisherID: message.NewPublisherID(message.PublisherIDUInt16, 8),
		GroupHeader: message.GroupHeader{WriterGroupID: 1, SequenceNumber: seq},
		Messages: []*message.DataSetMessage{{
			DataSetWriterID: 1, Type: message.DataSetMessageKeyFrame, Valid: true, FieldEncoding: message.FieldEncodingRawData,
			UADPMask: ua.UADPDataSetMessageContentMaskSequenceNumber, SequenceNumber: uint32(seq),
			Fields: []*message.Field{{Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(v)}}},
		}},
	}, opts)
	require.NoError(t, err)
	return b
}

// TestMetaDataOfTheSecurity: RawData is decoded with the DataSetMetaData of a
// reader that takes the message, a secured one first: an unsecured reader with a
// more specific filter, whose DataSetMetaData anybody can send, does not decide,
// and neither does a reader that requires more security.
func TestMetaDataOfTheSecurity(t *testing.T) {
	t.Parallel()
	ks := regressKeys(t, "sg", "other")
	src := regressSource(t, ks, "sg")
	two := func() *ua.DataSetMetaDataType {
		return MetaData("two", Field{Name: "a", Type: ua.TypeIDUint16}, Field{Name: "b", Type: ua.TypeIDUint16})
	}
	one := func() *ua.DataSetMetaDataType { return MetaData("pds", Field{Name: "a", Type: ua.TypeIDInt32}) }
	for name, tc := range map[string]struct {
		groups []*ua.ReaderGroupDataType
		keys   security.KeySource
		want   int
	}{
		"specific unsecured reader": {[]*ua.ReaderGroupDataType{
			ReaderGroup("open", DataSetReader("ro", uint16(8), 1, 1, two())),
			Secure(ReaderGroup("rg", DataSetReader("rs", uint16(8), 0, 0, one())), ua.MessageSecurityModeSign, "sg"),
		}, src, 2},
		"secured reader without DataSetMetaData": {[]*ua.ReaderGroupDataType{
			ReaderGroup("open", DataSetReader("ro", uint16(8), 1, 1, two())),
			Secure(ReaderGroup("rg", DataSetReader("rs", uint16(8), 1, 1, nil)), ua.MessageSecurityModeSign, "sg"),
		}, src, 0},
		"specific reader of another group": {[]*ua.ReaderGroupDataType{
			Secure(ReaderGroup("rg", DataSetReader("rs", uint16(8), 0, 0, one())), ua.MessageSecurityModeSign, "sg"),
			Secure(ReaderGroup("ro", DataSetReader("ro", uint16(8), 1, 1, two())), ua.MessageSecurityModeSign, "other"),
		}, src, 1},
		"specific secured reader": {[]*ua.ReaderGroupDataType{
			Secure(ReaderGroup("rg", DataSetReader("rs", uint16(8), 1, 1, two())), ua.MessageSecurityModeSign, "sg"),
			ReaderGroup("open", DataSetReader("ro", uint16(8), 0, 0, one())),
		}, nil, 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			url := memURL(t)
			rec := &recorder{}
			sub := newRuntime(t, NewConfiguration(nil, AttachReaderGroups(memConnection("sub", url, nil), tc.groups...)),
				WithDataSetHandler(rec.handler), WithKeySource("sg", src), WithKeySource("other", regressSource(t, ks, "other")))
			require.Eventually(t, func() bool { return bus.subscribers(url) > 0 }, 5*time.Second, time.Millisecond)
			bus.inject(url, "", rawSigned(t, tc.keys, 1, 0x10002))
			if tc.want == 0 {
				require.Eventually(t, func() bool { return counters(t, sub).DecodeErrors > 0 }, 5*time.Second, time.Millisecond)
				require.Empty(t, rec.dataSets())
				return
			}
			require.Eventually(t, func() bool { return len(rec.dataSets()) == tc.want }, 5*time.Second, time.Millisecond)
			for _, d := range rec.dataSets() {
				require.Equal(t, int32(0x10002), d.Fields[0].Value.Value.Value())
			}
		})
	}
}

// TestKeysOfEveryReader: of several readers that match a message, the one whose
// keys verify it takes it, whatever their order, and a SecurityGroup without keys
// is no obstacle. A message that no keys verify is a decode error.
func TestKeysOfEveryReader(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	ks := regressKeys(t, "A", "B", "C")
	a, b, c := regressSource(t, ks, "A"), regressSource(t, ks, "B"), regressSource(t, ks, "C")
	md := MetaData("pds", Field{Name: "a", Type: ua.TypeIDInt32})
	group := func(g string) *ua.ReaderGroupDataType {
		return Secure(ReaderGroup("rg"+g, DataSetReader("r"+g, uint16(8), 1, 1, md)), ua.MessageSecurityModeSign, g)
	}
	rec := &recorder{}
	sub := newRuntime(t, NewConfiguration(nil, AttachReaderGroups(memConnection("sub", url, nil), group("X"), group("A"), group("B"))),
		WithDataSetHandler(rec.handler), WithKeySource("A", a), WithKeySource("B", b))
	require.Eventually(t, func() bool { return bus.subscribers(url) > 0 }, 5*time.Second, time.Millisecond)
	for i, x := range []struct {
		keys   security.KeySource
		reader string
	}{{b, "rB"}, {a, "rA"}, {b, "rB"}} {
		bus.inject(url, "", rawSigned(t, x.keys, uint16(i+1), int32(i)))
		require.Eventually(t, func() bool { return len(rec.dataSets()) == i+1 }, 5*time.Second, time.Millisecond)
		require.Equal(t, x.reader, rec.dataSets()[i].ReaderName)
		require.Equal(t, int32(i), rec.dataSets()[i].Fields[0].Value.Value.Value())
	}
	require.Zero(t, counters(t, sub).DecodeErrors)
	bus.inject(url, "", rawSigned(t, c, 9, 9))
	require.Eventually(t, func() bool { return counters(t, sub).DecodeErrors == 1 }, 5*time.Second, time.Millisecond)
	bus.inject(url, "", rawSigned(t, nil, 10, 10))
	require.Eventually(t, func() bool { return counters(t, sub).DecodeErrors == 2 }, 5*time.Second, time.Millisecond)
	st, err := sub.Status(mustID(t, sub, KindConnection, Root, "sub"))
	require.NoError(t, err)
	require.ErrorIs(t, st.LastError, uadp.ErrSecurityMode)
	require.Len(t, rec.dataSets(), 3)
	require.Zero(t, counters(t, sub).NonceSequenceDiscards)
}

// TestKeysOfEveryActionWriter: so it is with an ActionRequest that may be for the
// writers of several groups.
func TestKeysOfEveryActionWriter(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	ks := regressKeys(t, "A", "B", "C")
	opts := []Option{}
	cfg := responderConfig(url, 50*time.Millisecond, ua.MessageSecurityModeNone)
	cfg.Connections[0].WriterGroups = nil
	for i, g := range []string{"A", "B"} {
		opts = append(opts, WithKeySource(g, regressSource(t, ks, g)))
		AttachWriterGroups(cfg.Connections[0], Secure(WriterGroup("Actions"+g, uint16(10+i), 50*time.Millisecond,
			DataSetWriter("Writer"+g, uint16(100+i), "Calc")), ua.MessageSecurityModeSign, g))
	}
	resp := startReal(t, cfg, opts...)
	waitRunning(t, resp, "Responder")
	waitResponder(t, resp)
	require.Eventually(t, func() bool {
		resp.lock()
		defer resp.unlock()
		return len(resp.snapshotActions(resp.conns[0], resp.conns[0].wgs[0].auth).writers) == 2
	}, 5*time.Second, time.Millisecond, "the writers of both groups run")
	request := func(g string) []byte {
		// Without a DataSetWriterId: it is for any writer.
		parts, err := resp.encodeAction(&actionSend{ctx: context.Background(), enc: encUADP, mode: ua.MessageSecurityModeSign, groupID: g,
			nm: &message.NetworkMessage{
				Type: message.NetworkMessageDataSet, PublisherID: message.NewPublisherID(message.PublisherIDUInt16, 1),
				UADPMask: ua.UADPNetworkMessageContentMaskPublisherID,
				Messages: []*message.DataSetMessage{{Type: message.DataSetMessageActionRequest, Valid: true, ActionTargetID: 1, ActionState: ua.ActionStateExecuting}},
				Action:   &message.ActionHeader{Type: message.ActionRequest, CorrelationData: []byte(g)},
			}}, 0)
		require.NoError(t, err)
		return parts[0]
	}
	for i, g := range []string{"B", "A"} {
		bus.inject(url, "", request(g))
		require.Eventually(t, func() bool { return counters(t, resp).ActionRequestsRejected == uint64(i+1) }, 5*time.Second, time.Millisecond,
			"it is verified; no writer has the DataSetWriterId 0")
	}
	require.Zero(t, counters(t, resp).DecodeErrors)
	resp.SetKeySource("C", regressSource(t, ks, "C"))
	bus.inject(url, "", request("C"))
	require.Eventually(t, func() bool { return counters(t, resp).DecodeErrors == 1 }, 5*time.Second, time.Millisecond)
	require.EqualValues(t, 2, counters(t, resp).ActionRequestsRejected)
}
