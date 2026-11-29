// SPDX-License-Identifier: MIT

package pubsub

import (
	"testing"
	"time"

	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

func probeOf(info message.InformationType, ids ...uint16) *message.DiscoveryRequest {
	return &message.DiscoveryRequest{ProbeType: message.ProbePublisherInformation, InformationType: info, DataSetWriterIDs: ids}
}

// §7.2.4.6.12.2: subsequent announcements are delayed, not left out; duplicate
// probes are discarded, probes for different DataSetWriters of a WriterGroup
// answered by one announcement.
func TestDiscoveryDelay(t *testing.T) {
	t.Parallel()
	const interval = 300 * time.Millisecond
	_, url := announcer(t, WithDiscovery(DiscoveryOptions{MinInterval: interval}))
	start := time.Now()
	send := func(reqs ...*message.DiscoveryRequest) {
		for _, r := range reqs {
			bus.inject(url, "", probeBytes(t, r, 5))
		}
		require.Eventually(t, func() bool { return bus.settled(url) }, 5*time.Second, time.Millisecond)
	}
	configs := func() (out [][]uint16) {
		for _, d := range announcements(t, url) {
			if d.Type == message.DiscoveryDataSetWriterConfig {
				out = append(out, d.DataSetWriterIDs)
			}
		}
		return out
	}
	send(probeOf(message.InformationDataSetWriterConfig, 2))
	require.Equal(t, [][]uint16{{2}}, configs())
	send(probeOf(message.InformationDataSetWriterConfig, 2), probeOf(message.InformationDataSetWriterConfig, 1),
		probeOf(message.InformationDataSetWriterConfig, 2), probeOf(message.InformationDataSetWriterConfig, 1))
	require.Eventually(t, func() bool { return len(configs()) == 2 }, 10*time.Second, time.Millisecond)
	require.GreaterOrEqual(t, time.Since(start), interval)
	require.Equal(t, []uint16{1, 2}, configs()[1])

	// What is included is that of all probes.
	send(&message.DiscoveryRequest{ProbeType: message.ProbePublisherInformation, InformationType: message.InformationPubSubConnections},
		&message.DiscoveryRequest{ProbeType: message.ProbePublisherInformation, InformationType: message.InformationPubSubConnections, IncludeWriterGroups: true},
		&message.DiscoveryRequest{ProbeType: message.ProbePublisherInformation, InformationType: message.InformationPubSubConnections, IncludeWriterGroups: true, IncludeDataSetWriters: true})
	var conns []*ua.PubSubConnectionDataType
	require.Eventually(t, func() bool {
		conns = nil
		for _, d := range announcements(t, url) {
			if d.Type == message.DiscoveryPubSubConnection {
				conns = append(conns, d.Connections...)
			}
		}
		return len(conns) == 2
	}, 10*time.Second, time.Millisecond)
	require.Empty(t, conns[0].WriterGroups)
	require.Len(t, conns[1].WriterGroups[0].DataSetWriters, 2)
}

// Beyond the rate an announcement is delayed until the rate allows it.
func TestDiscoveryDelayRate(t *testing.T) {
	t.Parallel()
	pub, url := announcer(t, WithDiscovery(DiscoveryOptions{MinInterval: time.Millisecond, Rate: 20, Burst: 1}))
	for _, r := range []*message.DiscoveryRequest{probeOf(message.InformationDataSetMetaData), {ProbeType: message.ProbeFindApplications}} {
		bus.inject(url, "", probeBytes(t, r, 5))
	}
	require.Eventually(t, func() bool { return len(announcements(t, url)) == 3 }, 10*time.Second, time.Millisecond)
	require.Equal(t, uint64(2), counters(t, pub).DiscoveryRequestsReceived)
}

// What is no more when a delayed announcement is due is not announced, and
// nothing is after the connection stopped.
func TestDiscoveryDelayGone(t *testing.T) {
	t.Parallel()
	pub, url := announcer(t, WithDiscovery(DiscoveryOptions{MinInterval: time.Hour}))
	cid := mustID(t, pub, KindConnection, Root, "pub")
	gid := mustID(t, pub, KindWriterGroup, cid, "wg")
	for range 2 {
		for _, r := range []*message.DiscoveryRequest{probeOf(message.InformationDataSetMetaData, 1), probeOf(message.InformationDataSetWriterConfig, 1),
			{ProbeType: message.ProbePublisherInformation, InformationType: message.InformationWriterGroupConfig, WriterGroupID: 7, IncludeDataSetWriters: true},
			{ProbeType: message.ProbeFindApplications}} {
			bus.inject(url, "", probeBytes(t, r, 5))
		}
	}
	require.Eventually(t, func() bool { return bus.settled(url) }, 5*time.Second, time.Millisecond)
	before := len(announcements(t, url))
	require.Equal(t, 4, before)
	pub.lock()
	c := pub.comps[cid].(*connection)
	require.Len(t, c.delayed, 4)
	pub.unlock()
	fire := func(allow bool) {
		pub.lock()
		for k, a := range c.delayed {
			a.due = time.Now()
			if allow {
				delete(c.limiter.last, k)
			}
		}
		ref := c.answers
		pub.unlock()
		require.NotNil(t, ref)
		pub.answerTimer(c, ref)
		pub.answerTimer(c, ref) // fired twice
	}
	// The limiter decides, again.
	fire(false)
	require.Len(t, announcements(t, url), before)
	// Early: none is due.
	pub.lock()
	ref := c.answers
	pub.unlock()
	pub.answerTimer(c, ref)
	require.Len(t, announcements(t, url), before)
	require.NoError(t, pub.RemoveDataSetWriter(mustID(t, pub, KindDataSetWriter, gid, "w")))
	require.NoError(t, pub.Disable(gid))
	fire(true)
	got := announcements(t, url)[before:]
	require.Len(t, got, 1, "the writer and the group do not run")
	require.Equal(t, message.DiscoveryApplicationInformation, got[0].Type)

	// Nor is the configuration of a group that does not run announced.
	bus.inject(url, "", probeBytes(t, probeOf(message.InformationDataSetWriterConfig, 2), 5))
	require.Eventually(t, func() bool { return bus.settled(url) }, 5*time.Second, time.Millisecond)
	require.Len(t, announcements(t, url), before+1)

	bus.inject(url, "", probeBytes(t, &message.DiscoveryRequest{ProbeType: message.ProbeFindApplications}, 5))
	require.NoError(t, pub.Disable(cid))
	pub.lock()
	require.Empty(t, c.delayed)
	require.Nil(t, c.answers)
	pub.unlock()
}

func TestDiscoveryLimiterRetry(t *testing.T) {
	t.Parallel()
	o := DiscoveryOptions{Rate: 2, Burst: 1}.normalized()
	l := newDiscoveryLimiter()
	now := time.Unix(1000, 0)
	k := discoveryKey{info: 2, id: 1}
	require.True(t, l.allow(k, now, &o))
	require.Equal(t, o.MinInterval, l.retry(k, now, &o))
	require.Equal(t, 500*time.Millisecond, l.retry(discoveryKey{info: 3}, now, &o), "the next token")
	l.tokens = 1
	require.Equal(t, 400*time.Millisecond, l.retry(k, now.Add(100*time.Millisecond), &o))
	require.Equal(t, o.MinInterval, l.retry(k, now.Add(-time.Hour), &o), "the clock was set back")
	require.Equal(t, time.Millisecond, l.retry(discoveryKey{info: 3}, now, &o))
}

// §7.2.4.6.12.2: the probes end when the announcement is "received or denied".
func TestDiscoveryDenied(t *testing.T) {
	t.Parallel()
	deny := func(writer uint16) *message.NetworkMessage {
		return &message.NetworkMessage{Type: message.NetworkMessageDiscoveryResponse, UADPMask: ua.UADPNetworkMessageContentMaskPublisherID,
			PublisherID: message.NewPublisherID(message.PublisherIDUInt16, 1),
			Discovery:   &message.Discovery{Type: message.DiscoveryDataSetMetaData, DataSetWriterID: writer, MetaData: &ua.DataSetMetaDataType{}, StatusCode: ua.StatusBadNotFound}}
	}
	wants := func(f *readers) bool {
		f.p.lock()
		defer f.p.unlock()
		r := f.reader(1)
		// The readers of these tests have discovery disabled.
		f.p.opts.discovery.Disabled = false
		defer func() { f.p.opts.discovery.Disabled = true }()
		return f.p.wantsProbe(r, &r.meta)
	}
	frame := func(major uint32) *message.NetworkMessage {
		m := rawFrame(1)
		m.UADPMask, m.MetaDataVersion = ua.UADPDataSetMessageContentMaskMajorVersion, ua.ConfigurationVersionDataType{MajorVersion: major}
		return fixedNM(maskFixed|maskPayloadHeader, 1, m)
	}
	t.Run("another version", func(t *testing.T) {
		t.Parallel()
		r := fixedReaders(t, &readerSettings{})[0]
		r.DataSetMetaData.ConfigurationVersion = &ua.ConfigurationVersionDataType{MajorVersion: 3}
		f := newReaders(t, ua.MessageSecurityModeNone, nil, r)
		require.Empty(t, f.send(frame(4)))
		require.True(t, wants(f))
		require.Empty(t, f.send(deny(2)))
		require.True(t, wants(f), "another writer")
		require.Empty(t, f.send(deny(1)))
		require.False(t, wants(f))
		require.Empty(t, f.send(frame(4)))
		require.False(t, wants(f))
		require.Empty(t, f.send(frame(5)))
		require.True(t, wants(f))
	})
	t.Run("none", func(t *testing.T) {
		t.Parallel()
		r := fixedReaders(t, &readerSettings{})[0]
		r.DataSetMetaData = nil
		f := newReaders(t, ua.MessageSecurityModeNone, nil, r)
		require.Empty(t, f.send(frame(4)))
		require.True(t, wants(f))
		require.Empty(t, f.send(deny(1)))
		require.False(t, wants(f))
		// It has one after all.
		nm := deny(1)
		nm.Discovery.StatusCode, nm.Discovery.MetaData = ua.StatusGood, fixedReaders(t, &readerSettings{})[0].DataSetMetaData
		require.Empty(t, f.send(nm))
		require.Equal(t, []string{"r1:100"}, f.send(frame(4)))
	})
	t.Run("secured", func(t *testing.T) {
		t.Parallel()
		r := fixedReaders(t, &readerSettings{})[0]
		f := newReaders(t, ua.MessageSecurityModeSign, testRing(t), r)
		f.p.lock()
		f.reader(1).needMeta = true
		f.p.unlock()
		require.Empty(t, f.send(deny(1)))
		require.True(t, wants(f))
		f.p.denyMetaData(f.p.conns[0], 0, message.PublisherID{}, 1, ua.MessageSecurityModeSign, "sg")
		require.True(t, wants(f), "an older connection")
		pub := message.NewPublisherID(message.PublisherIDUInt16, 1)
		f.p.denyMetaData(f.p.conns[0], f.p.conns[0].gen, pub, 1, ua.MessageSecurityModeNone, "")
		require.True(t, wants(f), "of a lower security")
		f.p.denyMetaData(f.p.conns[0], f.p.conns[0].gen, pub, 1, ua.MessageSecurityModeSign, "other")
		require.True(t, wants(f), "of another SecurityGroup")
	})
}

// The ActionResponder announcement has what the probes for it asked for.
func TestResponderAnnouncement(t *testing.T) {
	t.Parallel()
	require.Nil(t, responderAnnouncement(&connection{cfg: &ua.PubSubConnectionDataType{}}, &probeAnswer{}))
	p, err := New(responderConfig(memURL(t), time.Hour, ua.MessageSecurityModeNone))
	require.NoError(t, err)
	p.lock()
	defer p.unlock()
	c := p.conns[0]
	groups := func(a *probeAnswer) []*ua.WriterGroupDataType {
		d := responderAnnouncement(c, a)
		require.Equal(t, message.DiscoveryActionResponder, d.Type)
		return d.Connections[0].WriterGroups
	}
	require.Empty(t, groups(&probeAnswer{}))
	g := groups(&probeAnswer{groups: true})
	require.Len(t, g, 1)
	require.Empty(t, g[0].DataSetWriters)
	require.Len(t, groups(&probeAnswer{groups: true, writers: true})[0].DataSetWriters, 1)
}

// A probe timer that is not armed any more does nothing, one whose reader
// wants nothing sends nothing, and one that finds no channel, or that another
// subscriber asked, waits.
func TestProbeTimer(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	p := newRuntime(t, NewConfiguration(nil, AttachReaderGroups(memConnection("sub", url, nil),
		ReaderGroup("rg", DataSetReader("r", uint16(5), 1, 1, nil)))), WithDiscovery(DiscoveryOptions{MinInterval: time.Hour}))
	waitRunning(t, p, "sub")
	require.Eventually(t, func() bool {
		p.lock()
		defer p.unlock()
		return p.conns[0].tc != nil && p.conns[0].rgs[0].readers[0].running
	}, 5*time.Second, time.Millisecond)
	p.lock()
	c := p.conns[0]
	r := c.rgs[0].readers[0]
	s := &r.meta
	p.unlock()
	fire := func(stale bool, adjust func()) {
		p.lock()
		s.stop()
		s.wait, s.seen = 0, time.Time{}
		r.heard = true
		ref := &timerRef{t: time.NewTimer(time.Hour)}
		s.timer = ref
		p.scheduleProbe(r, s, 0)
		require.Same(t, ref, s.timer, "armed")
		if stale {
			ref = &timerRef{}
		}
		adjust()
		p.unlock()
		p.probeTimer(r, s, ref)
	}
	armed := func() bool {
		p.lock()
		defer p.unlock()
		return s.timer != nil
	}
	fire(true, func() {})
	require.True(t, armed())
	fire(false, func() { r.heard = false })
	require.False(t, armed())
	fire(false, func() { s.seen = time.Now() })
	require.True(t, armed())
	fire(false, func() { c.shared = false; c.disc.url = "opc.udp://239.0.0.1" })
	require.True(t, armed())
	require.Zero(t, counters(t, p).DiscoveryRequestsSent)
	fire(false, func() { c.shared = true; c.disc.url = "" })
	require.True(t, armed())
	require.Equal(t, uint64(1), counters(t, p).DiscoveryRequestsSent)

	// The interval goes on where it was.
	p.lock()
	defer p.unlock()
	s.stop()
	require.Nil(t, s.timer)
	s.wait = time.Minute
	p.wantProbe(r, s)
	require.NotNil(t, s.timer)
	require.Greater(t, s.wait, time.Minute)
	require.True(t, p.wantsProbe(r, s))
}
