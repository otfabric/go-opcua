// SPDX-License-Identifier: MIT

package pubsub

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/pubsub/jsonmsg"
	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/pubsub/uadp"
	"github.com/otfabric/go-opcua/ua"
)

// sequenceGroup is a writer group "wg" with one writer "w" whose messages carry
// the sequence numbers of the DataSetMessages and of the NetworkMessages.
func sequenceGroup() *ua.WriterGroupDataType {
	wg := WriterGroup("wg", 7, 10*time.Millisecond, DataSetWriter("w", 3, "pds"))
	wg.MessageSettings = ua.NewExtensionObject(&ua.UADPWriterGroupMessageDataType{
		NetworkMessageContentMask: DefaultUADPNetworkMessageContentMask | ua.UADPNetworkMessageContentMaskGroupHeader |
			ua.UADPNetworkMessageContentMaskWriterGroupID | ua.UADPNetworkMessageContentMaskSequenceNumber,
	})
	return wg
}

// TestSequenceContinues: a writer, its group, its connection or its data set
// that is changed at run time (removed and added again) goes on with the
// sequence numbers of its DataSetMessages and NetworkMessages ("monotonically
// increasing sequence number", Part 14 §7.2.3) and, under the same token, with
// those of its MessageNonces (§7.2.4.4.3.2 Table 156). A subscriber without
// MessageReceiveTimeout would ignore the messages of one that starts over,
// for good.
func TestSequenceContinues(t *testing.T) {
	t.Parallel()
	changed := func(w *ua.DataSetWriterDataType) *ua.DataSetWriterDataType {
		w.DataSetFieldContentMask = ua.DataSetFieldContentMaskStatusCode // another layout
		return w
	}
	for what, change := range map[string]func(t *testing.T, p *PubSub, conn ComponentID){
		"writer": func(t *testing.T, p *PubSub, conn ComponentID) {
			g := mustID(t, p, KindWriterGroup, conn, "wg")
			require.NoError(t, p.RemoveDataSetWriter(mustID(t, p, KindDataSetWriter, g, "w")))
			_, err := p.AddDataSetWriter(g, changed(DataSetWriter("w", 3, "pds")))
			require.NoError(t, err)
		},
		"group": func(t *testing.T, p *PubSub, conn ComponentID) {
			g := mustID(t, p, KindWriterGroup, conn, "wg")
			cfg, err := p.WriterGroupConfig(g)
			require.NoError(t, err)
			changed(cfg.DataSetWriters[0])
			require.NoError(t, p.RemoveWriterGroup(g))
			_, err = p.AddWriterGroup(conn, cfg)
			require.NoError(t, err)
		},
		"connection": func(t *testing.T, p *PubSub, conn ComponentID) {
			cfg, err := p.ConnectionConfig(conn)
			require.NoError(t, err)
			changed(cfg.WriterGroups[0].DataSetWriters[0])
			require.NoError(t, p.RemoveConnection(conn))
			cfg.Name = "another"
			_, err = p.AddConnection(cfg)
			require.NoError(t, err)
		},
		"data set": func(t *testing.T, p *PubSub, conn ComponentID) {
			require.NoError(t, p.RemovePublishedDataSet(mustID(t, p, KindPublishedDataSet, Root, "pds")))
			_, err := p.AddPublishedDataSet(PublishedDataItems("pds", Var("a", nodeA, ua.TypeIDInt32), Var("b", nodeB, ua.TypeIDString)))
			require.NoError(t, err)
			_, err = p.AddDataSetWriter(mustID(t, p, KindWriterGroup, conn, "wg"), changed(DataSetWriter("w", 3, "pds")))
			require.NoError(t, err)
		},
	} {
		for _, mode := range []ua.MessageSecurityMode{ua.MessageSecurityModeNone, ua.MessageSecurityModeSign} {
			t.Run(fmt.Sprintf("%s, %v", what, mode), func(t *testing.T) {
				t.Parallel()
				url, ring := memURL(t), testRing(t)
				ds, pds := e2eData(t)
				wg := sequenceGroup()
				if mode != ua.MessageSecurityModeNone {
					Secure(wg, mode, "sg")
				}
				p := newRuntime(t, NewConfiguration([]*ua.PublishedDataSetDataType{pds},
					AttachWriterGroups(memConnection("pub", url, uint16(5)), wg)), WithDataSource(ds), WithKeySource("sg", ring))
				rec := &recorder{}
				rg := ReaderGroup("rg", DataSetReader("r", uint16(5), 7, 3, nil))
				if mode != ua.MessageSecurityModeNone {
					Secure(rg, mode, "sg")
				}
				s := newRuntime(t, NewConfiguration(nil, AttachReaderGroups(memConnection("sub", url, nil), rg)),
					WithDataSetHandler(rec.handler), WithKeySource("sg", ring), WithNonceSequencePerToken(true))
				require.Eventually(t, func() bool { return len(rec.dataSets()) > 5 }, 5*time.Second, time.Millisecond)

				before := sentSequences(t, url, ring)
				change(t, p, mustID(t, p, KindConnection, Root, "pub"))
				n := len(rec.dataSets())
				require.Eventually(t, func() bool { return len(rec.dataSets()) > n+10 }, 5*time.Second, time.Millisecond)
				last := before[len(before)-1]
				for _, x := range sentSequences(t, url, ring)[len(before):] {
					require.Greater(t, x.dataSet, last.dataSet)
					require.Greater(t, x.network, last.network)
					require.True(t, mode == ua.MessageSecurityModeNone || x.nonce > last.nonce, "%d > %d", x.nonce, last.nonce)
				}
				st, err := s.Status(Root)
				require.NoError(t, err)
				require.Zero(t, st.Counters.NonceSequenceDiscards)
				require.Zero(t, st.Counters.SequenceDiscards)
			})
		}
	}
}

// sequence are the sequence numbers of a message with one DataSetMessage.
type sequence struct {
	dataSet uint32
	network uint16
	nonce   uint32
}

// sentSequences decodes the data messages sent to a URL.
func sentSequences(t *testing.T, url string, ring *security.KeyRing) []sequence {
	t.Helper()
	var out []sequence
	for _, m := range bus.sentTo(url) {
		nm, err := uadp.Decode(m.Payload, &uadp.DecodeOptions{Security: func(h *message.NetworkMessage) (ua.MessageSecurityMode, security.KeySource, error) {
			return ua.MessageSecurityModeNone, ring, nil
		}})
		require.NoError(t, err)
		if nm.Discovery != nil || len(nm.Messages) == 0 || nm.Messages[0].Type == message.DataSetMessageKeepAlive {
			continue
		}
		x := sequence{dataSet: nm.Messages[0].SequenceNumber, network: nm.GroupHeader.SequenceNumber}
		if ring != nil {
			x.nonce, _ = nonceSequence(nm.Security, ring.Policy())
		}
		out = append(out, x)
	}
	return out
}

// waitSequences waits for the first DataSetMessage: the messages before it can be
// announcements, which have none.
func waitSequences(t *testing.T, url string, ring *security.KeyRing) []sequence {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
		if out := sentSequences(t, url, ring); len(out) > 0 {
			return out
		}
	}
	require.FailNow(t, "no DataSetMessage", url)
	return nil
}

// publishCycles is the lock of the publish cycles of the group "wg".
func publishCycles(t *testing.T, p *PubSub) *chanMutex {
	t.Helper()
	id := wgID(t, p)
	p.lock()
	defer p.unlock()
	return &p.comps[id].(*writerGroup).seqs.pubMu
}

// The last publish cycle of a group that is removed and added again is over
// before the first one that goes on with its numbers.
func TestSequenceLastCycle(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	ds, pds := e2eData(t)
	p := newRuntime(t, NewConfiguration([]*ua.PublishedDataSetDataType{pds},
		AttachWriterGroups(memConnection("pub", url, uint16(5)), sequenceGroup())), WithDataSource(ds))
	require.Eventually(t, func() bool { return len(bus.sentTo(url)) > 1 }, 5*time.Second, time.Millisecond)

	last := publishCycles(t, p)
	require.True(t, last.lock(t.Context()))
	cfg, err := p.WriterGroupConfig(wgID(t, p))
	require.NoError(t, err)
	require.NoError(t, p.RemoveWriterGroup(wgID(t, p)))
	_, err = p.AddWriterGroup(mustID(t, p, KindConnection, Root, "pub"), cfg)
	require.NoError(t, err)
	require.Same(t, last, publishCycles(t, p))
	waitState(t, p, wgID(t, p), ua.PubSubStateOperational)
	n := len(bus.sentTo(url))
	require.Never(t, func() bool { return len(bus.sentTo(url)) > n }, 100*time.Millisecond, time.Millisecond)
	last.unlock()
	require.Eventually(t, func() bool { return len(bus.sentTo(url)) > n+3 }, 5*time.Second, time.Millisecond)
	for i, x := range sentSequences(t, url, nil) {
		require.Equal(t, uint16(i), x.network)
	}
}

// TestSequenceRecords: the records are bounded, those removed first go first,
// and a record is used once.
func TestSequenceRecords(t *testing.T) {
	t.Parallel()
	var s sequenceRecords
	key := func(i int) sequenceKey { return sequenceKey{url: "opc.mem://x", id: uint16(i), writer: true} }
	require.Zero(t, s.take(key(1)).seq)
	for i := range maxSequenceRecords {
		s.keep(key(i), sequenceRecord{seq: uint32(i + 1)})
	}
	s.keep(key(0), sequenceRecord{seq: 100}) // again: no longer the oldest
	s.keep(key(maxSequenceRecords), sequenceRecord{seq: 200})
	require.Len(t, s.records, maxSequenceRecords)
	require.Zero(t, s.take(key(1)).seq, "the oldest")
	require.Equal(t, uint32(100), s.take(key(0)).seq)
	require.Zero(t, s.take(key(0)).seq, "taken")
	require.Equal(t, uint32(200), s.take(key(maxSequenceRecords)).seq)
	require.Equal(t, uint32(3), s.take(key(2)).seq)
}

// TestSequenceOfOthers: a writer of another PublisherId, DataSetWriterId or
// address and a group of another SecurityGroup start a sequence of their own.
func TestSequenceOfOthers(t *testing.T) {
	t.Parallel()
	c := &connection{url: "opc.mem://a", pubID: message.PublisherID{Type: message.PublisherIDUInt16, Num: 1}}
	g := &writerGroup{conn: c, cfg: &ua.WriterGroupDataType{WriterGroupID: 7, SecurityGroupID: "sg"}}
	w := &dataSetWriter{group: g, cfg: &ua.DataSetWriterDataType{DataSetWriterID: 7}, seq: 9}
	var s sequenceRecords
	s.keepWriter(w)
	g.seqs = s.takeGroup(g)
	g.seqs.nm.Store(0xffff)
	require.Equal(t, uint16(0xffff), g.seqs.next())
	g.seqs.nm.Add(1)
	require.Equal(t, uint16(0), g.seqs.next(), "the number wraps")
	s.keepGroup(g)
	s.keepWriter(&dataSetWriter{group: g, cfg: &ua.DataSetWriterDataType{DataSetWriterID: 8}})
	require.Len(t, s.records, 2, "a writer that sent nothing has no record")

	other := *g
	other.cfg = &ua.WriterGroupDataType{WriterGroupID: 7, SecurityGroupID: "other"}
	require.NotSame(t, g.seqs, s.takeGroup(&other))
	for _, conn := range []*connection{
		{url: "opc.mem://b", pubID: c.pubID},
		{url: c.url, pubID: message.PublisherID{Type: message.PublisherIDUInt32, Num: 1}},
	} {
		og := &writerGroup{conn: conn, cfg: g.cfg}
		require.NotSame(t, g.seqs, s.takeGroup(og))
		require.Zero(t, s.take((&dataSetWriter{group: og, cfg: w.cfg}).sequenceKey()).seq)
	}
	require.Same(t, g.seqs, s.takeGroup(g))
	// The writer of another group of the connection goes on.
	require.Equal(t, uint32(9), s.take((&dataSetWriter{group: &other, cfg: w.cfg}).sequenceKey()).seq)
}

// TestNonceSequenceOfTheKey: the MessageNonces of a group go on at another
// address, whoever counts them there.
func TestNonceSequenceOfTheKey(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	ring := testRing(t)
	ds, pds := e2eData(t)
	wg := sequenceGroup()
	Secure(wg, ua.MessageSecurityModeSign, "sg")
	p := newRuntime(t, NewConfiguration([]*ua.PublishedDataSetDataType{pds},
		AttachWriterGroups(memConnection("pub", url, uint16(5)), wg)), WithDataSource(ds), WithKeySource("sg", ring))
	waitSequences(t, url, ring)
	conn := mustID(t, p, KindConnection, Root, "pub")
	cfg, err := p.ConnectionConfig(conn)
	require.NoError(t, err)
	require.NoError(t, p.RemoveConnection(conn))
	before := sentSequences(t, url, ring)
	cfg.Name = "moved"
	cfg.Address = ua.NewExtensionObject(&ua.NetworkAddressURLDataType{URL: url + "-moved"})
	_, err = p.AddConnection(cfg)
	require.NoError(t, err)
	after := waitSequences(t, url+"-moved", ring)
	require.Greater(t, after[0].nonce, before[len(before)-1].nonce)
	require.Zero(t, after[0].network, "its own")

	// Groups at the same time share them; the last one that is removed keeps
	// them.
	var s sequenceRecords
	group := func(url string) (*connection, *writerGroup) {
		c := &connection{url: url, pubID: message.PublisherID{Type: message.PublisherIDUInt16, Num: 1}}
		g := &writerGroup{conn: c, cfg: &ua.WriterGroupDataType{WriterGroupID: 7, SecurityGroupID: "sg"}}
		c.wgs = []*writerGroup{g}
		return c, g
	}
	ca, a := group("a")
	cb, b := group("b")
	a.nonces = s.takeNonces(a, nil)
	b.nonces = s.takeNonces(b, []*connection{{}, ca})
	require.Same(t, a.nonces, b.nonces)
	s.keepNonces(a, []*connection{cb})
	require.Empty(t, s.records)
	s.keepNonces(b, nil)
	require.Len(t, s.records, 1)
	_, c := group("c")
	require.Same(t, a.nonces, s.takeNonces(c, nil))
	require.Empty(t, s.records)
	c.cfg.SecurityGroupID = ""
	c.nonces = s.takeNonces(c, nil)
	s.keepNonces(c, nil)
	require.Empty(t, s.records, "an unsecured one has none")
}

// "The SequenceNumber starts at 0 and shall be incremented by exactly one"
// (Part 14 §7.2.3): that of the NetworkMessages, the DataSetMessages of both
// mappings, the announcements (§7.2.4.6.3) and the chunked Action messages
// (§7.2.4.4.4). A keep-alive carries the next one (§7.2.4.5.8).
func TestSequenceStart(t *testing.T) {
	t.Parallel()
	t.Run("UADP", func(t *testing.T) {
		t.Parallel()
		url := memURL(t)
		ds, pds := e2eData(t)
		newRuntime(t, NewConfiguration([]*ua.PublishedDataSetDataType{pds},
			AttachWriterGroups(memConnection("pub", url, uint16(5)), sequenceGroup())), WithDataSource(ds))
		waitSentTo(t, url, 3)
		for i, x := range sentSequences(t, url, nil)[:3] {
			require.Equal(t, sequence{dataSet: uint32(i), network: uint16(i)}, x)
		}
	})
	t.Run("JSON", func(t *testing.T) {
		t.Parallel()
		url := memURL(t)
		ds, pds := e2eData(t)
		newRuntime(t, NewConfiguration([]*ua.PublishedDataSetDataType{pds}, AttachWriterGroups(brokerConnection("pub", url, uint16(5), MappingJSON),
			JSONWriterGroup("wg", 7, 10*time.Millisecond, "q", DataSetWriter("w", 3, "pds")))), WithDataSource(ds))
		waitSentTo(t, url, 3)
		for i, m := range bus.sentTo(url)[:3] {
			nm, err := jsonmsg.Decode(m.Payload, nil)
			require.NoError(t, err)
			require.Equal(t, uint32(i), nm.Messages[0].SequenceNumber)
		}
	})
	t.Run("announcements", func(t *testing.T) {
		t.Parallel()
		_, url := announcer(t)
		bus.inject(url, "", probeBytes(t, &message.DiscoveryRequest{ProbeType: message.ProbePublisherInformation, InformationType: message.InformationDataSetMetaData}, 5))
		require.Eventually(t, func() bool { return len(announcements(t, url)) == 2 }, 5*time.Second, time.Millisecond)
		for i, d := range announcements(t, url) {
			require.Equal(t, uint16(i), d.SequenceNumber)
		}
	})
	t.Run("announcements, broker", func(t *testing.T) {
		t.Parallel()
		url := memURL(t)
		ds, pds := e2eData(t)
		wg := WriterGroup("wg", 7, time.Hour, SetWriterQueue(DataSetWriter("w", 3, "pds"), "q", "m"), SetWriterQueue(DataSetWriter("w2", 4, "pds"), "q", "m2"))
		newRuntime(t, NewConfiguration([]*ua.PublishedDataSetDataType{pds},
			AttachWriterGroups(brokerConnection("pub", url, uint16(5), MappingUADP), wg)), WithDataSource(ds))
		require.Eventually(t, func() bool { return len(announcements(t, url)) == 2 }, 5*time.Second, time.Millisecond)
		for i, d := range announcements(t, url) {
			require.Equal(t, uint16(i), d.SequenceNumber)
		}
	})
	t.Run("chunked Action", func(t *testing.T) {
		t.Parallel()
		p := newRuntime(t, NewConfiguration(nil))
		request, err := uadp.Decode(rawRequest(t, 1, 1, 1, ua.ActionStateExecuting, "c", make([]int32, 200)...), nil)
		require.NoError(t, err)
		for i := range 2 {
			chunks, err := p.encodeAction(&actionSend{enc: encUADP, nm: request}, 400)
			require.NoError(t, err)
			require.Greater(t, len(chunks), 1)
			nm, err := uadp.Decode(chunks[0], nil)
			require.NoError(t, err)
			require.Equal(t, uint16(i), nm.Chunk.MessageSequenceNumber)
		}
	})
}

// TestSequenceOfAnnouncements: the announcements are numbered "in the scope of a
// PublisherId" (Part 14 §7.2.4.6.3 Table 168).
func TestSequenceOfAnnouncements(t *testing.T) {
	t.Parallel()
	p, err := New(nil)
	require.NoError(t, err)
	add := func(name string, publisher any) *connection {
		t.Helper()
		id, err := p.AddConnection(UDPConnection(name, "opc.udp://127.0.0.1:"+name, publisher))
		require.NoError(t, err)
		p.lock()
		defer p.unlock()
		return p.comps[id].(*connection)
	}
	remove := func(c *connection) { t.Helper(); require.NoError(t, p.RemoveConnection(c.id)) }

	a, b := add("4841", uint16(1)), add("4842", uint16(1))
	require.Equal(t, uint16(0), a.nextAnnouncement())
	require.Equal(t, uint16(1), b.nextAnnouncement())
	require.Equal(t, uint16(0), add("4843", uint32(1)).nextAnnouncement(), "another PublisherId")
	remove(a)
	require.Equal(t, uint16(2), b.nextAnnouncement())
	remove(b)
	require.Equal(t, uint16(3), b.nextAnnouncement(), "one that is still sent")
	a = add("4844", uint16(1))
	require.Equal(t, uint16(4), a.nextAnnouncement())
	remove(add("4845", uint16(9))) // sent nothing
	require.Empty(t, p.seqs.records)
}
