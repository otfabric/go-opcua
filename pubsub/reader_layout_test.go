// SPDX-License-Identifier: MIT

package pubsub

import (
	"testing"
	"time"

	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/pubsub/uadp"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// writerConfigOf is the DataSetWriter configuration announcement of publisher
// 1 for writer, in a group with GroupVersion v.
func writerConfigOf(v uint32, writer, number, offset uint16, status ua.StatusCode, adjust func(g *ua.WriterGroupDataType)) *message.NetworkMessage {
	g := &ua.WriterGroupDataType{WriterGroupID: 0x0102,
		MessageSettings: ua.NewExtensionObject(&ua.UADPWriterGroupMessageDataType{GroupVersion: v, NetworkMessageContentMask: maskFixed}),
		DataSetWriters: []*ua.DataSetWriterDataType{{DataSetWriterID: writer,
			MessageSettings: ua.NewExtensionObject(&ua.UADPDataSetWriterMessageDataType{NetworkMessageNumber: number, DataSetOffset: offset})}},
	}
	if adjust != nil {
		adjust(g)
	}
	return &message.NetworkMessage{
		Type: message.NetworkMessageDiscoveryResponse, UADPMask: ua.UADPNetworkMessageContentMaskPublisherID,
		PublisherID: message.NewPublisherID(message.PublisherIDUInt16, 1),
		Discovery: &message.Discovery{Type: message.DiscoveryDataSetWriterConfig, DataSetWriterIDs: []uint16{writer},
			WriterGroup: g, StatusCodes: []ua.StatusCode{status}},
	}
}

// needed tells whether reader w asks for its layout.
func (f *readers) needed(w uint16) bool {
	f.p.lock()
	defer f.p.unlock()
	return f.reader(w).layout.needed
}

func (f *readers) reader(w uint16) *dataSetReader {
	for _, r := range f.p.conns[0].rgs[0].readers {
		if r.cfg.DataSetWriterID == w {
			return r
		}
	}
	f.t.Fatalf("no reader %d", w)
	return nil
}

func fixedNMOf(v uint32, number uint16, msgs ...*message.DataSetMessage) *message.NetworkMessage {
	nm := fixedNM(maskFixed, number, msgs...)
	nm.GroupHeader.GroupVersion = v
	return nm
}

// A reader with a GroupVersion takes the layout of the GroupVersion its
// messages have from the DataSetWriter configuration announcement, whether
// that comes before or after them (§7.2.4.6.9, §6.3.1.4.1 to §6.3.1.4.3).
func TestReaderLayout(t *testing.T) {
	t.Parallel()
	head := fixedHeader(uint16(0), ua.MessageSecurityModeNone) - 2
	f := newReaders(t, ua.MessageSecurityModeNone, nil, fixedReaders(t,
		&readerSettings{GroupVersion: 4, NetworkMessageNumber: 1, DataSetOffset: head},
		&readerSettings{GroupVersion: 4, NetworkMessageNumber: 1, DataSetOffset: head + 7})...)
	require.Equal(t, []string{"r1:100", "r2:200"}, f.send(fixedNMOf(4, 1, rawFrame(1), rawFrame(2))))

	// The announcement before the messages: theirs is still the old layout.
	require.Empty(t, f.send(writerConfigOf(5, 1, 1, head+7, ua.StatusGood, nil)))
	require.Equal(t, []string{"r1:100", "r2:200"}, f.send(fixedNMOf(4, 1, rawFrame(1), rawFrame(2))))
	// Reader 2 does not know the new one.
	require.Empty(t, f.send(fixedNMOf(5, 1, rawFrame(2), rawFrame(1))))
	require.False(t, f.needed(1))
	require.True(t, f.needed(2))
	require.Equal(t, []string{"r1:100"}, f.send(fixedNMOf(5, 1, rawFrame(2), rawFrame(1))))
	require.Equal(t, uint64(1), f.counters(1).VersionMismatches)
	// The announcement after them.
	require.Empty(t, f.send(writerConfigOf(5, 2, 1, head, ua.StatusGood, nil)))
	require.False(t, f.needed(2))
	require.Equal(t, []string{"r1:100", "r2:200"}, f.send(fixedNMOf(5, 1, rawFrame(2), rawFrame(1))))

	// Another NetworkMessage.
	require.Empty(t, f.send(writerConfigOf(6, 1, 2, head, ua.StatusGood, nil)))
	require.Equal(t, []string{"r1:100", "r2:200"}, f.send(fixedNMOf(5, 1, rawFrame(2), rawFrame(1))))
	require.Empty(t, f.send(fixedNMOf(6, 1, rawFrame(2))))
	require.Equal(t, []string{"r1:100"}, f.send(fixedNMOf(6, 2, rawFrame(1))))

	// The configuration is what it was: it, the address space and what is
	// stored agree.
	cfg := f.p.Configuration().Connections[0].ReaderGroups[0].DataSetReaders[0]
	require.Equal(t, uint32(4), cfg.MessageSettings.Value.(*ua.UADPDataSetReaderMessageDataType).GroupVersion)
}

// A reader takes nothing its configuration does not have, and no
// configuration of another writer, group, publisher or version.
func TestReaderLayoutOfOthers(t *testing.T) {
	t.Parallel()
	head := fixedHeader(uint16(0), ua.MessageSecurityModeNone) - 2
	f := newReaders(t, ua.MessageSecurityModeNone, nil, fixedReaders(t, &readerSettings{GroupVersion: 4}, &readerSettings{})...)
	require.Equal(t, []string{"r2:100"}, f.send(fixedNMOf(5, 1, rawFrame(1))))
	require.True(t, f.needed(1))
	require.False(t, f.needed(2), "of any GroupVersion")
	for name, nm := range map[string]*message.NetworkMessage{
		"another GroupVersion": writerConfigOf(6, 1, 0, 0, ua.StatusGood, nil),
		"another writer":       writerConfigOf(5, 2, 0, 0, ua.StatusGood, nil),
		"another group":        writerConfigOf(5, 1, 0, 0, ua.StatusGood, func(g *ua.WriterGroupDataType) { g.WriterGroupID = 9 }),
	} {
		require.Empty(t, f.send(nm), name)
		require.True(t, f.needed(1), name)
	}
	nm := writerConfigOf(5, 1, 0, 0, ua.StatusGood, nil)
	nm.PublisherID = message.NewPublisherID(message.PublisherIDUInt16, 2)
	require.Empty(t, f.send(nm))
	require.True(t, f.needed(1))

	require.Empty(t, f.send(writerConfigOf(5, 1, 3, head+7, ua.StatusGood, nil)))
	require.False(t, f.needed(1))
	// It was configured without NetworkMessageNumber and DataSetOffset.
	require.Equal(t, []string{"r1:100", "r2:100"}, f.send(fixedNMOf(5, 1, rawFrame(1))))

	// The messages of its GroupVersion end the question for another.
	require.Equal(t, []string{"r2:100"}, f.send(fixedNMOf(7, 1, rawFrame(1))))
	require.True(t, f.needed(1))
	require.Equal(t, []string{"r1:100", "r2:100"}, f.send(fixedNMOf(5, 1, rawFrame(1))))
	require.False(t, f.needed(1))
	// A message without GroupVersion has none to ask for.
	require.Equal(t, []string{"r2:100"}, f.send(fixedNM(maskFixed&^ua.UADPNetworkMessageContentMaskGroupVersion, 1, rawFrame(1))))
	require.False(t, f.needed(1))
}

// A configuration that is denied or does not say where the DataSetMessages
// are is not asked for again; that of the next GroupVersion is.
func TestReaderLayoutDenied(t *testing.T) {
	t.Parallel()
	head := fixedHeader(uint16(0), ua.MessageSecurityModeNone) - 2
	for name, nm := range map[string]*message.NetworkMessage{
		"denied":         writerConfigOf(5, 1, 1, head, ua.StatusBadNotFound, nil),
		"no writer":      writerConfigOf(5, 1, 1, head, ua.StatusGood, func(g *ua.WriterGroupDataType) { g.DataSetWriters = []*ua.DataSetWriterDataType{nil} }),
		"no settings":    writerConfigOf(5, 1, 1, head, ua.StatusGood, func(g *ua.WriterGroupDataType) { g.MessageSettings = nil }),
		"no position":    writerConfigOf(5, 1, 0, 0, ua.StatusGood, nil),
		"other settings": writerConfigOf(5, 1, 1, head, ua.StatusGood, func(g *ua.WriterGroupDataType) { g.DataSetWriters[0].MessageSettings = nil }),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newReaders(t, ua.MessageSecurityModeNone, nil, fixedReaders(t, &readerSettings{GroupVersion: 4, NetworkMessageNumber: 1, DataSetOffset: head})...)
			require.Empty(t, f.send(fixedNMOf(5, 1, rawFrame(1))))
			require.True(t, f.needed(1))
			require.Empty(t, f.send(nm))
			require.False(t, f.needed(1))
			require.Empty(t, f.send(fixedNMOf(5, 1, rawFrame(1))))
			require.False(t, f.needed(1))
			require.Empty(t, f.send(fixedNMOf(6, 1, rawFrame(1))))
			require.True(t, f.needed(1))
			// The Publisher may say it after all.
			require.Empty(t, f.send(writerConfigOf(6, 1, 1, head, ua.StatusGood, nil)))
			require.Equal(t, []string{"r1:100"}, f.send(fixedNMOf(6, 1, rawFrame(1))))
		})
	}
	t.Run("a PayloadHeader says whose they are", func(t *testing.T) {
		t.Parallel()
		f := newReaders(t, ua.MessageSecurityModeNone, nil, fixedReaders(t, &readerSettings{GroupVersion: 4, NetworkMessageNumber: 1, DataSetOffset: head})...)
		nm := fixedNM(maskFixed|maskPayloadHeader, 2, rawFrame(1))
		require.Empty(t, f.send(fixedNM(maskFixed|maskPayloadHeader, 1, rawFrame(1))))
		require.Empty(t, f.send(writerConfigOf(5, 1, 0, 0, ua.StatusGood, func(g *ua.WriterGroupDataType) {
			g.MessageSettings.Value.(*ua.UADPWriterGroupMessageDataType).NetworkMessageContentMask |= maskPayloadHeader
		})))
		require.Equal(t, []string{"r1:100"}, f.send(nm))
	})
}

// The configuration has the security of the DataSetMessages.
func TestReaderLayoutSecured(t *testing.T) {
	t.Parallel()
	ring := testRing(t)
	f := newReaders(t, ua.MessageSecurityModeSign, ring, fixedReaders(t, &readerSettings{GroupVersion: 4})...)
	seq := uint32(0)
	opts := &uadp.EncodeOptions{MetaData: fixedMetaData(t), SecurityMode: ua.MessageSecurityModeSign, Keys: ring,
		NextNonceSequence: func() uint32 { seq++; return seq }}
	secure := func(nm *message.NetworkMessage) []byte {
		b, err := uadp.Encode(nm, opts)
		require.NoError(t, err)
		return b
	}
	// An unsecured or forged message is of no GroupVersion.
	require.Empty(t, f.send(fixedNMOf(5, 1, rawFrame(1))))
	require.False(t, f.needed(1))
	require.Empty(t, f.inject(secure(fixedNMOf(5, 1, rawFrame(1)))))
	require.True(t, f.needed(1))
	require.Empty(t, f.send(writerConfigOf(5, 1, 0, 0, ua.StatusGood, nil)))
	require.True(t, f.needed(1), "an unsecured announcement")
	pub := message.NewPublisherID(message.PublisherIDUInt16, 1)
	conf := writerConfigOf(5, 1, 0, 0, ua.StatusGood, nil).Discovery
	apply := func(gen uint64, mode ua.MessageSecurityMode, group string) {
		c := f.p.conns[0]
		f.p.applyWriterConfig(c, c.gen+gen, pub, conf, mode, group)
	}
	apply(0, ua.MessageSecurityModeNone, "")
	require.True(t, f.needed(1), "of a lower security")
	apply(0, ua.MessageSecurityModeSign, "other")
	require.True(t, f.needed(1), "of another SecurityGroup")
	apply(1, ua.MessageSecurityModeSign, "sg")
	require.True(t, f.needed(1), "of an earlier connection")
	require.Empty(t, f.inject(secure(writerConfigOf(5, 1, 0, 0, ua.StatusGood, nil))))
	require.False(t, f.needed(1))
	require.Equal(t, []string{"r1:100"}, f.inject(secure(fixedNMOf(5, 1, rawFrame(1)))))
}

// A reader asks for the configuration with its own probe, waits for that
// another reader asked for, and takes it from the publisher.
func TestReaderLayoutProbe(t *testing.T) {
	t.Parallel()
	for name, layout := range map[string]message.DiscoveryLayout{"spec": message.DiscoveryLayoutSpec, "dotnet": message.DiscoveryLayoutDotNet} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, sub, rec := discoveryPair(t, func(pub, sub *ua.PubSubConfigurationDataType) {
				g := pub.Connections[0].WriterGroups[0]
				ms := &ua.UADPWriterGroupMessageDataType{GroupVersion: 5, NetworkMessageContentMask: DefaultUADPNetworkMessageContentMask |
					ua.UADPNetworkMessageContentMaskGroupHeader | ua.UADPNetworkMessageContentMaskGroupVersion}
				g.MessageSettings = ua.NewExtensionObject(ms)
				r := sub.Connections[0].ReaderGroups[0].DataSetReaders[0]
				r.DataSetMetaData = DataSetMetaDataOf(pub.PublishedDataSets[0])
				r.MessageSettings = ua.NewExtensionObject(&readerSettings{GroupVersion: 4})
			}, nil, []Option{WithDiscovery(DiscoveryOptions{Layout: layout})})
			waitValue(t, rec, "text")
			require.NotZero(t, counters(t, sub).DiscoveryRequestsSent)
		})
	}
}

func TestReaderLayoutProbeSeen(t *testing.T) {
	t.Parallel()
	p, err := New(nil)
	require.NoError(t, err)
	pub := message.NewPublisherID(message.PublisherIDUInt16, 7)
	r := &dataSetReader{running: true, hasPub: true, pub: pub, cfg: &ua.DataSetReaderDataType{},
		meta: probing{info: message.InformationDataSetMetaData}, conf: probing{info: message.InformationDataSetWriterConfig}}
	c := &connection{rgs: []*readerGroup{{readers: []*dataSetReader{r}}}}
	nm := &message.NetworkMessage{PublisherID: pub, UADPMask: ua.UADPNetworkMessageContentMaskPublisherID, Request: &message.DiscoveryRequest{
		Layout: message.DiscoveryLayoutSpec, ProbeType: message.ProbePublisherInformation, InformationType: message.InformationDataSetWriterConfig}}
	now := time.Now()
	r.conf.sent = now
	p.markProbeSeen(c, nm, now)
	require.Zero(t, r.conf.seen, "its own")
	now = now.Add(p.opts.discovery.MinInterval)
	p.markProbeSeen(c, nm, now)
	require.Equal(t, now, r.conf.seen)
	require.Zero(t, r.meta.seen)
}
