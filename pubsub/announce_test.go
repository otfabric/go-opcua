// SPDX-License-Identifier: MIT

package pubsub

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/pubsub/uadp"
	"github.com/otfabric/go-opcua/ua"
)

// sentDiscovery decodes what was sent to a URL: the announcements, and a data
// message as nil.
func sentDiscovery(t *testing.T, url string) []*message.Discovery {
	t.Helper()
	var out []*message.Discovery
	for _, s := range bus.sentTo(url) {
		nm, err := uadp.Decode(s.Payload, nil)
		require.NoError(t, err)
		out = append(out, nm.Discovery)
	}
	return out
}

func announced(t *testing.T, url string, typ message.DiscoveryType) []*message.Discovery {
	t.Helper()
	return slices.DeleteFunc(sentDiscovery(t, url), func(d *message.Discovery) bool { return d == nil || d.Type != typ })
}

// The DataSetMetaData and the DataSetWriter configuration of a writer that is
// added or removed at run time are announced without a probe and without a
// DiscoveryAnnounceRate, before the first message of the writer (Part 14
// §7.2.4.6.1, §7.2.4.6.4, §7.2.4.6.9).
func TestAnnounceChanges(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	ds, pds := e2eData(t)
	p := newRuntime(t, NewConfiguration([]*ua.PublishedDataSetDataType{pds},
		AttachWriterGroups(memConnection("pub", url, uint16(5)), WriterGroup("wg", 7, 10*time.Millisecond, DataSetWriter("w", 1, "pds")))),
		WithDataSource(ds))
	require.Eventually(t, func() bool { return len(bus.sentTo(url)) > 3 }, 5*time.Second, time.Millisecond)
	for _, d := range sentDiscovery(t, url) {
		require.Nil(t, d, "an announcement of the configuration it starts with")
	}

	bus.mu.Lock()
	bus.failSend[url] = true
	bus.mu.Unlock()
	_, err := p.AddPublishedDataSet(PublishedDataItems("other", Var("c", nodeA, ua.TypeIDInt32)))
	require.NoError(t, err)
	wid, err := p.AddDataSetWriter(wgID(t, p), DataSetWriter("w2", 2, "other"))
	require.NoError(t, err)
	waitState(t, p, wid, ua.PubSubStateOperational)
	// Those that cannot be sent are sent later.
	require.Eventually(t, func() bool {
		st, err := p.Status(wgID(t, p))
		return err == nil && st.Counters.SendErrors > 4
	}, 5*time.Second, time.Millisecond)
	// Between two publish cycles, so that one cycle sends both.
	cycles := publishCycles(t, p)
	require.True(t, cycles.lock(t.Context()))
	n := len(bus.sentTo(url))
	bus.mu.Lock()
	bus.failSend[url] = false
	bus.mu.Unlock()
	cycles.unlock()
	require.Eventually(t, func() bool {
		return len(announced(t, url, message.DiscoveryDataSetWriterConfig)) > 0 && len(announced(t, url, message.DiscoveryDataSetMetaData)) > 0
	}, 5*time.Second, time.Millisecond)
	require.Eventually(t, func() bool { return len(bus.sentTo(url)) > n+3 }, 5*time.Second, time.Millisecond)

	cfg := announced(t, url, message.DiscoveryDataSetWriterConfig)
	require.Len(t, cfg, 1)
	require.Equal(t, []uint16{2}, cfg[0].DataSetWriterIDs)
	require.Equal(t, []ua.StatusCode{ua.StatusGood}, cfg[0].StatusCodes)
	require.Equal(t, uint16(7), cfg[0].WriterGroup.WriterGroupID)
	require.Len(t, cfg[0].WriterGroup.DataSetWriters, 1)
	require.Equal(t, "w2", cfg[0].WriterGroup.DataSetWriters[0].Name)
	md := announced(t, url, message.DiscoveryDataSetMetaData)
	require.Len(t, md, 1)
	require.Equal(t, uint16(2), md[0].DataSetWriterID)
	require.Equal(t, "c", md[0].MetaData.Fields[0].Name)
	require.Equal(t, md[0].SequenceNumber, cfg[0].SequenceNumber+1)
	// The announcements come first.
	first := sentDiscovery(t, url)[n:]
	require.NotNil(t, first[0])
	require.NotNil(t, first[1])

	require.NoError(t, p.RemoveDataSetWriter(wid))
	require.Eventually(t, func() bool { return len(announced(t, url, message.DiscoveryDataSetWriterConfig)) == 2 }, 5*time.Second, time.Millisecond)
	cfg = announced(t, url, message.DiscoveryDataSetWriterConfig)
	require.Equal(t, []uint16{2}, cfg[1].DataSetWriterIDs)
	require.Equal(t, []ua.StatusCode{ua.StatusBadNotFound}, cfg[1].StatusCodes)
	require.Empty(t, cfg[1].WriterGroup.DataSetWriters)
	require.Len(t, announced(t, url, message.DiscoveryDataSetMetaData), 1)
}

// A group without a writer that publishes announces its configuration all the
// same, and a runtime without discovery announces nothing.
func TestAnnounceLastWriterRemoved(t *testing.T) {
	t.Parallel()
	for name, off := range map[string]bool{"on": false, "off": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			url := memURL(t)
			ds, pds := e2eData(t)
			p := newRuntime(t, NewConfiguration([]*ua.PublishedDataSetDataType{pds},
				AttachWriterGroups(memConnection("pub", url, uint16(5)), WriterGroup("wg", 7, 10*time.Millisecond, DataSetWriter("w", 1, "pds")))),
				WithDataSource(ds), WithDiscovery(DiscoveryOptions{Disabled: off}))
			require.Eventually(t, func() bool { return len(bus.sentTo(url)) > 1 }, 5*time.Second, time.Millisecond)
			require.NoError(t, p.RemoveDataSetWriter(mustID(t, p, KindDataSetWriter, wgID(t, p), "w")))
			if !off {
				require.Eventually(t, func() bool { return len(announced(t, url, message.DiscoveryDataSetWriterConfig)) == 1 }, 5*time.Second, time.Millisecond)
				require.Eventually(t, func() bool { return counters(t, p).DiscoveryResponsesSent == 1 }, 5*time.Second, time.Millisecond)
				return
			}
			_, err := p.AddDataSetWriter(wgID(t, p), DataSetWriter("w2", 2, "pds"))
			require.NoError(t, err)
			n := len(bus.sentTo(url))
			require.Eventually(t, func() bool { return len(bus.sentTo(url)) > n+3 }, 5*time.Second, time.Millisecond)
			for _, d := range sentDiscovery(t, url) {
				require.Nil(t, d)
			}
		})
	}
}

// An announcement that cannot be encoded, here in chunks of the
// DiscoveryMaxMessageSize, is an encode error.
func TestAnnounceEncodeError(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	ds, pds := e2eData(t)
	p := newRuntime(t, NewConfiguration([]*ua.PublishedDataSetDataType{pds},
		AttachWriterGroups(withDiscoveryAddress(memConnection("pub", url, uint16(5)), "", 1, 10), WriterGroup("wg", 7, 10*time.Millisecond, DataSetWriter("w", 1, "pds")))),
		WithDataSource(ds))
	require.Eventually(t, func() bool { return counters(t, p).EncodeErrors > 1 && len(bus.sentTo(url)) > 1 }, 5*time.Second, time.Millisecond)
	require.Zero(t, counters(t, p).DiscoveryResponsesSent)
}

// With a DiscoveryAnnounceRate the configuration is announced cyclically, all
// writers together ("by periodically sending unsolicited discovery response
// messages", ConformanceUnit PubSub Publisher MetaData Discovery Option
// Periodic).
func TestAnnounceConfigurationPeriodically(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	ds, pds := e2eData(t)
	g := WriterGroup("wg", 7, 10*time.Millisecond, DataSetWriter("w", 1, "pds"), DataSetWriter("w2", 2, "pds"))
	g.TransportSettings = ua.NewExtensionObject(&ua.DatagramWriterGroupTransport2DataType{DiscoveryAnnounceRate: 1})
	p := newRuntime(t, NewConfiguration([]*ua.PublishedDataSetDataType{pds}, AttachWriterGroups(memConnection("pub", url, uint16(5)), g)), WithDataSource(ds))
	require.Eventually(t, func() bool { return len(announced(t, url, message.DiscoveryDataSetWriterConfig)) == 1 }, 5*time.Second, time.Millisecond)
	// A change is announced at once, not with the next cyclic one.
	_, err := p.AddDataSetWriter(wgID(t, p), DataSetWriter("w3", 3, "pds"))
	require.NoError(t, err)
	require.Eventually(t, func() bool { return len(announced(t, url, message.DiscoveryDataSetWriterConfig)) == 3 }, 5*time.Second, time.Millisecond)
	cfg := announced(t, url, message.DiscoveryDataSetWriterConfig)
	require.Equal(t, []uint16{1, 2}, cfg[0].DataSetWriterIDs)
	require.Equal(t, []uint16{3}, cfg[1].DataSetWriterIDs)
	require.Equal(t, []uint16{1, 2, 3}, cfg[2].DataSetWriterIDs)
	require.Len(t, cfg[2].WriterGroup.DataSetWriters, 3)
	// The DataSetMetaData come before the data.
	require.NotNil(t, sentDiscovery(t, url)[0])
	require.NotNil(t, sentDiscovery(t, url)[1])
}

// The ActionMetaData of an Action writer added to a group that runs is
// announced: "The Responder shall send this message without a corresponding
// discovery probe if the configuration of the Action changed" (Part 14
// §7.2.4.6.11).
func TestAnnounceAddedAction(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	p := startReal(t, responderConfig(url, 10*time.Millisecond, ua.MessageSecurityModeNone),
		WithActionHandler("Calc", 1, addHandler), WithActionHandler("Calc2", 1, addHandler))
	ids := func() (ids []uint16) {
		for _, d := range announced(t, url, message.DiscoveryActionMetaData) {
			ids = append(ids, d.DataSetWriterID)
		}
		return ids
	}
	require.Eventually(t, func() bool { return slices.Equal(ids(), []uint16{100}) }, 5*time.Second, time.Millisecond)
	other := actionPDS()
	other.Name = "Calc2"
	_, err := p.AddPublishedDataSet(other)
	require.NoError(t, err)
	g := mustID(t, p, KindWriterGroup, mustID(t, p, KindConnection, Root, "Responder"), "Actions")
	_, err = p.AddDataSetWriter(g, DataSetWriter("w2", 101, "Calc2"))
	require.NoError(t, err)
	require.Eventually(t, func() bool { return slices.Equal(ids(), []uint16{100, 101}) }, 5*time.Second, time.Millisecond, "%v", fmt.Sprint(ids()))
}

// An announcement does not give the DataSetMetaData of a configuration a
// version: the reader would refuse a publisher that restarts with another one.
// Other fields replace it.
func TestAnnouncedVersion(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	pds := PublishedDataItems("pds", Var("a", nodeA, ua.TypeIDInt32), Var("b", nodeB, ua.TypeIDString))
	sub := newRuntime(t, NewConfiguration(nil, AttachReaderGroups(memConnection("sub", url, nil), ReaderGroup("rg", DataSetReader("r", uint16(5), 7, 1, DataSetMetaDataOf(pds))))))
	rid := mustID(t, sub, KindDataSetReader, mustID(t, sub, KindReaderGroup, mustID(t, sub, KindConnection, Root, "sub"), "rg"), "r")
	require.Eventually(t, func() bool { return bus.subscribers(url) > 0 }, 5*time.Second, time.Millisecond)
	before, err := sub.DataSetReaderConfig(rid)
	require.NoError(t, err)
	announce := func(n int, set func(*ua.DataSetMetaDataType)) *ua.DataSetReaderDataType {
		md, err := clone(before.DataSetMetaData)
		require.NoError(t, err)
		md.ConfigurationVersion = &ua.ConfigurationVersionDataType{MajorVersion: uint32(n), MinorVersion: uint32(n)}
		set(md)
		b, err := uadp.Encode(&message.NetworkMessage{
			Type: message.NetworkMessageDiscoveryResponse, UADPMask: ua.UADPNetworkMessageContentMaskPublisherID,
			PublisherID: message.NewPublisherID(message.PublisherIDUInt16, 5),
			Discovery:   &message.Discovery{Type: message.DiscoveryDataSetMetaData, DataSetWriterID: 1, MetaData: md},
		}, nil)
		require.NoError(t, err)
		bus.inject(url, "", b)
		require.Eventually(t, func() bool { return counters(t, sub).MetaDataReceived == uint64(n) }, 5*time.Second, time.Millisecond)
		cfg, err := sub.DataSetReaderConfig(rid)
		require.NoError(t, err)
		return cfg
	}
	require.Equal(t, before, announce(1, func(*ua.DataSetMetaDataType) {}))
	got := announce(2, func(md *ua.DataSetMetaDataType) { md.Fields = md.Fields[:1] })
	require.Len(t, got.DataSetMetaData.Fields, 1)
	// One with a version follows the publisher.
	got = announce(3, func(md *ua.DataSetMetaDataType) { md.Fields = md.Fields[:1] })
	require.Equal(t, uint32(3), got.DataSetMetaData.ConfigurationVersion.MajorVersion)
}

// A reader without DataSetMetaData asks for it once it receives messages, not
// before: "Such a request shall be sent only if the Subscriber receives
// messages and has no meta data with matching version information"
// (ConformanceUnit PubSub Subscriber MetaData Discovery Option Request).
func TestReaderProbesOnceHeard(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	sub := newRuntime(t, NewConfiguration(nil, AttachReaderGroups(memConnection("sub", url, nil), ReaderGroup("rg", DataSetReader("r", uint16(5), 7, 1, nil)))))
	require.Eventually(t, func() bool { return bus.subscribers(url) > 0 }, 5*time.Second, time.Millisecond)
	send := func(pub uint16, g uint16) {
		b, err := uadp.Encode(&message.NetworkMessage{
			UADPMask:    DefaultUADPNetworkMessageContentMask,
			PublisherID: message.NewPublisherID(message.PublisherIDUInt16, uint64(pub)),
			GroupHeader: message.GroupHeader{WriterGroupID: g},
			Messages: []*message.DataSetMessage{{
				Type: message.DataSetMessageKeyFrame, Valid: true, DataSetWriterID: 1,
				Fields: []*message.Field{{Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(int32(1))}}},
			}},
		}, nil)
		require.NoError(t, err)
		bus.inject(url, "", b)
	}
	// Longer than the delay of the first probe.
	send(6, 7)
	send(5, 8)
	time.Sleep(700 * time.Millisecond)
	require.Zero(t, counters(t, sub).DiscoveryRequestsSent)
	send(5, 7)
	send(5, 7)
	require.Eventually(t, func() bool { return counters(t, sub).DiscoveryRequestsSent > 0 }, 5*time.Second, time.Millisecond)

	// A message for a connection that stopped meanwhile.
	c := sub.conns[0]
	sub.heard(c, c.gen+1, nil)
}

// A secured announcement does not name the group it describes before it is
// decrypted: the readers of every SecurityGroup of the connection get theirs,
// and one for a group without reader is not a failure of the connection. An
// unsecured one is, where the readers require security.
//
// Regression: the keys of the first secured reader were tried only, and the
// others counted as decode errors.
func TestAnnouncementOfOtherSecurityGroup(t *testing.T) {
	t.Parallel()
	_, pds := e2eData(t)
	md := DataSetMetaDataOf(pds)
	ringA, ringB, ringC := testRing(t), testRing(t), testRing(t)
	secured := func(name string, gid uint16, group string) *ua.ReaderGroupDataType {
		rg := ReaderGroup(name, DataSetReader(name, uint16(5), gid, gid, nil))
		if group != "" {
			Secure(rg, ua.MessageSecurityModeSignAndEncrypt, group)
		}
		return rg
	}
	announce := func(t *testing.T, url string, dswid uint16, ring *security.KeyRing) {
		t.Helper()
		opts := &uadp.EncodeOptions{}
		if ring != nil {
			opts = &uadp.EncodeOptions{SecurityMode: ua.MessageSecurityModeSignAndEncrypt, Keys: ring, NonceSequence: 1}
		}
		b, err := uadp.Encode(&message.NetworkMessage{
			Type:        message.NetworkMessageDiscoveryResponse,
			UADPMask:    ua.UADPNetworkMessageContentMaskPublisherID,
			PublisherID: message.NewPublisherID(message.PublisherIDUInt16, 5),
			Discovery:   &message.Discovery{Type: message.DiscoveryDataSetMetaData, DataSetWriterID: dswid, MetaData: md, StatusCode: ua.StatusGood},
		}, opts)
		require.NoError(t, err)
		bus.inject(url, "", b)
	}
	for name, tc := range map[string]struct {
		groups             []*ua.ReaderGroupDataType
		rings              []*security.KeyRing // of the announcements of the writers 1, 2, ...
		received, failures uint64
	}{
		"each its own": {[]*ua.ReaderGroupDataType{secured("a", 1, "a"), secured("b", 2, "b")}, []*security.KeyRing{ringA, ringB}, 2, 0},
		"other group":  {[]*ua.ReaderGroupDataType{secured("a", 1, "a")}, []*security.KeyRing{ringA, ringC}, 1, 0},
		"no keys":      {[]*ua.ReaderGroupDataType{secured("n", 1, "")}, []*security.KeyRing{nil, ringC}, 1, 0},
		"unsecured":    {[]*ua.ReaderGroupDataType{secured("a", 1, "a")}, []*security.KeyRing{nil, ringA}, 1, 1},
		"same for two": {[]*ua.ReaderGroupDataType{secured("a", 1, "b"), secured("b", 2, "b")}, []*security.KeyRing{ringC, ringB}, 1, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			url := memURL(t)
			sub := newRuntime(t, NewConfiguration(nil, AttachReaderGroups(memConnection("sub", url, nil), tc.groups...)),
				WithKeySource("a", ringA), WithKeySource("b", ringB))
			require.Eventually(t, func() bool { return bus.subscribers(url) > 0 }, 5*time.Second, time.Millisecond)
			for i, ring := range tc.rings {
				announce(t, url, uint16(i+1), ring)
			}
			require.Eventually(t, func() bool {
				return counters(t, sub).NetworkMessagesReceived == uint64(len(tc.rings)) && counters(t, sub).DiscoveryResponsesReceived == tc.received
			}, 5*time.Second, time.Millisecond)
			require.Equal(t, tc.failures, counters(t, sub).DecodeErrors)
		})
	}
}
