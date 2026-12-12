// SPDX-License-Identifier: MIT

package pubsub

import (
	"context"
	"fmt"
	"log/slog"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/internal/callback"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/pubsub/transport"
	"github.com/otfabric/go-opcua/pubsub/uadp"
	"github.com/otfabric/go-opcua/ua"
)

// connProber is a runtime with the connection "sub" that only discovers, with
// opts.
func connProber(t *testing.T, url string, opts ...Option) *PubSub {
	t.Helper()
	p := newRuntime(t, NewConfiguration(nil, memConnection("sub", url, uint16(9))), append([]Option{WithRetryInterval(20 * time.Millisecond)}, opts...)...)
	waitRunning(t, p, "sub")
	return p
}

// announcedPayload encodes a PubSubConnection announcement of the PublisherId 5.
func announcedPayload(t *testing.T, d *message.Discovery, opts *uadp.EncodeOptions) []byte {
	t.Helper()
	cp := *d
	cp.Type = message.DiscoveryPubSubConnection
	b, err := uadp.Encode(&message.NetworkMessage{Type: message.NetworkMessageDiscoveryResponse, UADPMask: ua.UADPNetworkMessageContentMaskPublisherID,
		PublisherID: message.NewPublisherID(message.PublisherIDUInt16, 5), Discovery: &cp}, opts)
	require.NoError(t, err)
	return b
}

func announcedConn(name string) *ua.PubSubConnectionDataType {
	return &ua.PubSubConnectionDataType{Name: name, TransportProfileURI: "uri",
		ConnectionProperties: []*ua.KeyValuePair{{Key: &ua.QualifiedName{Name: "k"}}},
		ReaderGroups:         []*ua.ReaderGroupDataType{{Name: "rg"}},
		WriterGroups: []*ua.WriterGroupDataType{{Name: "wg", GroupProperties: []*ua.KeyValuePair{{Key: &ua.QualifiedName{Name: "k"}}},
			DataSetWriters: []*ua.DataSetWriterDataType{{Name: "w", DataSetWriterProperties: []*ua.KeyValuePair{{Key: &ua.QualifiedName{Name: "k"}}}}}}}}
}

// connProbes returns the PubSubConnections probes sent on a bus address.
func connProbes(url string) (out []*message.DiscoveryRequest) {
	for _, s := range bus.sentTo(url) {
		if nm, err := uadp.Decode(s.Payload, nil); err == nil && nm.Request != nil && nm.Request.InformationType == message.InformationPubSubConnections {
			out = append(out, nm.Request)
		}
	}
	return out
}

// answerProbes answers every PubSubConnections probe sent on url with the
// payloads.
func answerProbes(t *testing.T, url string, payloads ...[]byte) {
	t.Helper()
	tc, err := transport.Open(context.Background(), transport.Config{URL: url})
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = tc.Close() })
	_, err = tc.Subscribe(context.Background(), "", 0, func(m *transport.Message) {
		if nm, err := uadp.Decode(m.Payload, nil); err == nil && nm.Request != nil {
			for _, b := range payloads {
				bus.inject(url, "", b)
			}
		}
	})
	require.NoError(t, err)
}

type connResult struct {
	conns []*ua.PubSubConnectionDataType
	err   error
}

// discoverConns starts a DiscoverConnections and waits for it to listen.
func discoverConns(t *testing.T, p *PubSub, q ConnectionProbe) chan connResult {
	t.Helper()
	n := connWaiters(p)
	out := make(chan connResult, 1)
	go func() {
		conns, err := p.DiscoverConnections(context.Background(), q)
		out <- connResult{conns, err}
	}()
	require.Eventually(t, func() bool { return connWaiters(p) > n }, 5*time.Second, time.Millisecond)
	p.lock()
	c, gen, seq := p.conns[0], p.conns[0].gen, p.conns[0].topicsSeq
	p.unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	require.NoError(t, p.waitSubscribed(ctx, c, gen, seq, ""))
	return out
}

func connWaiters(p *PubSub) int {
	p.lock()
	defer p.unlock()
	return len(p.conns[0].act.waiters)
}

// Part 14 §7.2.4.6.12.4, Table 182 and §7.2.4.6.8: the PubSubConnections of a
// Publisher, with what the probe asks for.
func TestDiscoverConnections(t *testing.T) {
	t.Parallel()
	_, url := announcer(t)
	for name, q := range map[string]ConnectionProbe{
		"connections":     {},
		"writers ignored": {IncludeDataSetWriters: true},
		"groups":          {IncludeWriterGroups: true},
		"writers":         {IncludeWriterGroups: true, IncludeDataSetWriters: true},
		"profile":         {TransportProfileURIs: []string{"other", transport.ProfileUDPUADP}},
	} {
		t.Run(name, func(t *testing.T) {
			sub := connProber(t, url)
			before := sub.Configuration()
			q.Connection, q.PublisherID = "sub", uint16(5)
			conns, err := sub.DiscoverConnections(context.Background(), q)
			require.NoError(t, err)
			require.Len(t, conns, 1)
			c := conns[0]
			require.Equal(t, "pub", c.Name)
			require.Equal(t, uint16(5), c.PublisherID.Value())
			require.Equal(t, transport.ProfileUDPUADP, c.TransportProfileURI)
			require.Equal(t, url, eoValue(c.Address).(*ua.NetworkAddressURLDataType).URL)
			if !q.IncludeWriterGroups {
				require.Empty(t, c.WriterGroups)
			} else {
				require.Len(t, c.WriterGroups, 1)
				require.Equal(t, uint16(7), c.WriterGroups[0].WriterGroupID)
				n := 0
				if q.IncludeDataSetWriters {
					n = 2
				}
				require.Len(t, c.WriterGroups[0].DataSetWriters, n)
			}
			require.NotZero(t, counters(t, sub).DiscoveryResponsesReceived)
			require.Zero(t, counters(t, sub).DecodeErrors)
			// Nothing of it is applied.
			require.Equal(t, before, sub.Configuration())
			require.Zero(t, connWaiters(sub))
			require.NoError(t, sub.Close())
		})
	}
}

// The DiscoveryAddress is asked, and in turn the shared connection address.
func TestDiscoverConnectionsDefaultAddress(t *testing.T) {
	t.Parallel()
	_, url, disc := stdAnnouncer(t)
	sub := startStd(t, NewConfiguration(nil, memConnection("sub", url, nil)), disc)
	conns, err := sub.DiscoverConnections(context.Background(), ConnectionProbe{Connection: "sub", PublisherID: uint16(5)})
	require.NoError(t, err)
	require.Len(t, conns, 1)
	require.Len(t, connProbes(disc), 1)
	require.Empty(t, connProbes(url))

	// A DiscoveryAddress that is not open yet is waited for, and a Publisher
	// that does not answer is asked again.
	url, disc = memURL(t)+"/2", memURL(t)+"/2/disc"
	bus.mu.Lock()
	bus.failOpen[disc] = 1
	bus.mu.Unlock()
	p, err := New(NewConfiguration(nil, memConnection("sub", url, nil)), WithDiscovery(DiscoveryOptions{MinInterval: time.Millisecond}))
	require.NoError(t, err)
	p.conns[0].disc.url, p.conns[0].disc.std, p.conns[0].shared = disc, true, false
	require.NoError(t, p.Start(context.Background()))
	cleanup.Register(t, func() { _ = p.Close() })
	waitRunning(t, p, "sub")
	_, err = p.DiscoverConnections(context.Background(), ConnectionProbe{Connection: "sub", PublisherID: uint16(5), Timeout: time.Second})
	require.ErrorIs(t, err, ua.StatusBadTimeout)
	require.Empty(t, bus.sentTo(disc))
	require.Zero(t, counters(t, p).DiscoveryRequestsSent)
}

// The .NET stack announces one PubSubConnection, or denies it.
func TestDiscoverConnectionsDotNet(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	sub := connProber(t, url, WithDiscovery(DiscoveryOptions{Layout: message.DiscoveryLayoutDotNet, MinInterval: 50 * time.Millisecond}))
	d := &message.Discovery{Layout: message.DiscoveryLayoutDotNet, Connections: []*ua.PubSubConnectionDataType{announcedConn("a")}}
	q := ConnectionProbe{Connection: "sub", PublisherID: uint16(5)}
	out := discoverConns(t, sub, q)
	bus.inject(url, "", announcedPayload(t, d, nil))
	r := <-out
	require.NoError(t, r.err)
	require.Len(t, r.conns, 1)

	d.StatusCode = ua.StatusBadNotSupported
	out = discoverConns(t, sub, q)
	bus.inject(url, "", announcedPayload(t, d, nil))
	require.ErrorIs(t, (<-out).err, ua.StatusBadNotSupported)

	q.IncludeWriterGroups = true
	_, err := sub.DiscoverConnections(context.Background(), q)
	require.ErrorIs(t, err, ua.StatusBadNotSupported)
	require.ErrorIs(t, err, uadp.ErrUnsupported)
}

// What "shall be empty" and "shall not be included" (§7.2.4.6.8) is not
// returned, neither is what was not asked for.
func TestDiscoverConnectionsPick(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	sub := connProber(t, url, WithDiscovery(DiscoveryOptions{MinInterval: 600 * time.Millisecond}))
	other := announcedConn("other")
	other.TransportProfileURI = "other"
	answerProbes(t, url, announcedPayload(t, &message.Discovery{Connections: []*ua.PubSubConnectionDataType{announcedConn("a"), other}}, nil))
	for groups, writers := range map[bool]bool{false: true, true: false} {
		conns, err := sub.DiscoverConnections(context.Background(), ConnectionProbe{Connection: "sub", PublisherID: uint16(5),
			TransportProfileURIs: []string{"uri"}, IncludeWriterGroups: groups, IncludeDataSetWriters: writers})
		require.NoError(t, err)
		want := &ua.PubSubConnectionDataType{Name: "a", TransportProfileURI: "uri"}
		if groups {
			want.WriterGroups = []*ua.WriterGroupDataType{{Name: "wg"}}
		}
		require.Len(t, conns, 1)
		require.Equal(t, encodedStruct(t, want), encodedStruct(t, conns[0]))
	}
	conns, err := sub.DiscoverConnections(context.Background(), ConnectionProbe{Connection: "sub", PublisherID: uint16(5), IncludeWriterGroups: true, IncludeDataSetWriters: true})
	require.NoError(t, err)
	require.Len(t, conns, 2)
	w := conns[0].WriterGroups[0].DataSetWriters
	require.Len(t, w, 1)
	require.Equal(t, "w", w[0].Name)
	require.Empty(t, w[0].DataSetWriterProperties)
}

func encodedStruct(t *testing.T, v any) []byte {
	t.Helper()
	b, err := ua.Encode(v)
	require.NoError(t, err)
	return b
}

// The announcements of a Publisher that answers on several PubSubConnections
// are merged by their Name: the one that holds more counts.
func TestDiscoverConnectionsMerge(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	sub := connProber(t, url, WithDiscovery(DiscoveryOptions{MinInterval: time.Second}))
	ann := func(conns ...*ua.PubSubConnectionDataType) []byte {
		return announcedPayload(t, &message.Discovery{Connections: conns}, nil)
	}
	bare := announcedConn("a")
	bare.WriterGroups = nil
	answerProbes(t, url, ann(bare), ann(announcedConn("a")), ann(bare), ann(announcedConn("b")))
	conns, err := sub.DiscoverConnections(context.Background(), ConnectionProbe{Connection: "sub", PublisherID: uint16(5), IncludeWriterGroups: true})
	require.NoError(t, err)
	require.Len(t, conns, 2)
	require.Equal(t, "a", conns[0].Name)
	require.Len(t, conns[0].WriterGroups, 1)
	require.Equal(t, "b", conns[1].Name)
	require.Equal(t, uint64(4), counters(t, sub).DiscoveryResponsesReceived)
}

// A flood of announcements is bounded.
func TestDiscoverConnectionsFlood(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	sub := connProber(t, url, WithDiscovery(DiscoveryOptions{MinInterval: time.Second}))
	var flood [][]byte
	for i := range 3 * maxConnectionAnnouncements {
		flood = append(flood, announcedPayload(t, &message.Discovery{Connections: []*ua.PubSubConnectionDataType{announcedConn(fmt.Sprint(i))}}, nil))
	}
	answerProbes(t, url, flood...)
	conns, err := sub.DiscoverConnections(context.Background(), ConnectionProbe{Connection: "sub", PublisherID: uint16(5)})
	require.NoError(t, err)
	require.Len(t, conns, maxConnectionAnnouncements)
	require.Equal(t, uint64(maxConnectionAnnouncements), counters(t, sub).DiscoveryResponsesReceived)
}

// "The probe shall be skipped if the information is already received during
// this time or another Subscriber sent already a probe and the announcement to
// this probe is used" (§7.2.4.6.12.2).
func TestDiscoverConnectionsTrafficReduction(t *testing.T) {
	t.Parallel()
	all := &message.DiscoveryRequest{ProbeType: message.ProbePublisherInformation, InformationType: message.InformationPubSubConnections,
		IncludeWriterGroups: true, IncludeDataSetWriters: true}
	full := &message.Discovery{Connections: []*ua.PubSubConnectionDataType{announcedConn("a")}}
	bare := &message.Discovery{Connections: []*ua.PubSubConnectionDataType{{Name: "a", TransportProfileURI: "uri"}}}
	noWriters := &message.Discovery{Connections: []*ua.PubSubConnectionDataType{{Name: "a", TransportProfileURI: "uri", WriterGroups: []*ua.WriterGroupDataType{{Name: "wg"}}}}}
	for name, tc := range map[string]struct {
		uris  []string
		probe *message.DiscoveryRequest
		pub   uint64
		anns  []*message.Discovery
		sent  bool
	}{
		"information received": {anns: []*message.Discovery{full}},
		"not all of it":        {anns: []*message.Discovery{bare, noWriters}, sent: true},
		"unknown selection":    {uris: []string{"uri"}, anns: []*message.Discovery{full}, sent: true},
		"probe of another":     {probe: all, pub: 5, anns: []*message.Discovery{bare}},
		"of another publisher": {probe: all, pub: 6, anns: []*message.Discovery{bare}, sent: true},
		"that asks for less":   {probe: &message.DiscoveryRequest{ProbeType: 1, InformationType: message.InformationPubSubConnections}, pub: 5, anns: []*message.Discovery{bare}, sent: true},
		"that selects others": {uris: []string{"uri"}, probe: &message.DiscoveryRequest{ProbeType: 1, InformationType: message.InformationPubSubConnections,
			TransportProfileURIs: []string{"x"}, IncludeWriterGroups: true, IncludeDataSetWriters: true}, pub: 5, anns: []*message.Discovery{full}, sent: true},
		"that selects these": {uris: []string{"uri"}, probe: &message.DiscoveryRequest{ProbeType: 1, InformationType: message.InformationPubSubConnections,
			TransportProfileURIs: []string{"x", "uri"}, IncludeWriterGroups: true, IncludeDataSetWriters: true}, pub: 5, anns: []*message.Discovery{full}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			url := memURL(t)
			sub := connProber(t, url, WithDiscovery(DiscoveryOptions{MinInterval: time.Hour}))
			w := &connectionWaiter{uris: tc.uris, groups: true, writers: true, ch: make(chan connectionAnswer, 4)}
			sub.lock()
			c := sub.conns[0]
			stop := sub.addWaiter(c, &discoveryWaiter{pub: message.NewPublisherID(message.PublisherIDUInt16, 5), mode: ua.MessageSecurityModeNone, conns: w}, "", true)
			gen, seq := c.gen, c.topicsSeq
			sub.unlock()
			defer stop()
			require.NoError(t, sub.waitSubscribed(context.Background(), c, gen, seq, ""))
			if tc.probe != nil {
				bus.inject(url, "", probeBytes(t, tc.probe, tc.pub))
			}
			for _, d := range tc.anns {
				bus.inject(url, "", announcedPayload(t, d, nil))
			}
			require.Eventually(t, func() bool { return bus.settled(url) }, 5*time.Second, time.Millisecond)
			if tc.sent {
				require.Empty(t, w.ch)
			} else {
				require.Len(t, w.ch, 1)
			}
			if tc.probe == nil && !tc.sent {
				return // the call ends, see below
			}
			require.NoError(t, sub.probeConnections(context.Background(), c, gen, w, &probing{}, probeBytes(t, all, 5)))
			if !tc.sent {
				require.Empty(t, connProbes(url))
				return
			}
			// Its own probe, which came back, is not one of another, and
			// what comes now is its answer.
			require.Len(t, connProbes(url), 1)
			bus.inject(url, "", announcedPayload(t, tc.anns[0], nil))
			require.Eventually(t, func() bool { return bus.settled(url) }, 5*time.Second, time.Millisecond)
			require.Len(t, w.ch, 1)
			sub.lock()
			defer sub.unlock()
			require.True(t, w.seen.IsZero())
		})
	}
	t.Run("call", func(t *testing.T) {
		t.Parallel()
		// The delay of the probe is random, from 100 ms on.
		for i := range 20 {
			url := fmt.Sprint(memURL(t), "/", i)
			sub := connProber(t, url, WithDiscovery(DiscoveryOptions{MinInterval: 600 * time.Millisecond}))
			out := discoverConns(t, sub, ConnectionProbe{Connection: "sub", PublisherID: uint16(5), IncludeWriterGroups: true, IncludeDataSetWriters: true})
			bus.inject(url, "", announcedPayload(t, full, nil))
			r := <-out
			require.NoError(t, sub.Close())
			require.NoError(t, r.err)
			require.Len(t, r.conns, 1)
			if len(connProbes(url)) == 0 {
				return
			}
		}
		t.Fatal("a probe was sent for information received before")
	})
}

// Without an answer the interval of the probes doubles up to the
// MaxProbeInterval; one seen of another subscriber takes the place of one.
func TestDiscoverConnectionsRepeats(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	sub := connProber(t, url, WithDiscovery(DiscoveryOptions{MinInterval: 100 * time.Millisecond, MaxProbeInterval: 200 * time.Millisecond}))
	// The call ends with the deadline of the context, whose error is
	// Bad_Timeout, too.
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	_, err := sub.DiscoverConnections(ctx, ConnectionProbe{Connection: "sub", PublisherID: uint16(5)})
	require.ErrorIs(t, err, ua.StatusBadTimeout)
	n := counters(t, sub).DiscoveryRequestsSent
	require.Equal(t, int(n), len(connProbes(url)))
	// The first probe within 500 ms, the second 100 ms, the others 200 ms after
	// the one before.
	require.GreaterOrEqual(t, n, uint64(2))
	require.LessOrEqual(t, n, uint64(1+1+(1500-100-100)/200+1))

	// A send that fails is no error of the call: it probes again.
	log := &recordHandler{}
	url = memURL(t) + "/fail"
	sub = connProber(t, url, WithLogger(slog.New(callback.SyncHandler{Handler: log})))
	bus.mu.Lock()
	bus.failSend[url] = true
	bus.mu.Unlock()
	_, err = sub.DiscoverConnections(context.Background(), ConnectionProbe{Connection: "sub", PublisherID: uint16(5), Timeout: time.Second})
	require.ErrorIs(t, err, ua.StatusBadTimeout)
	require.NoError(t, sub.Close())
	require.Contains(t, log.records, "DEBUG pubsub: discovery probe failed")
}

// An announcement without PubSubConnections says that there are none; one with
// others only answers the probe of somebody else.
func TestDiscoverConnectionsNone(t *testing.T) {
	t.Parallel()
	for name, conns := range map[string][]*ua.PubSubConnectionDataType{"none": nil, "others": {announcedConn("a")}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			url := memURL(t)
			sub := connProber(t, url)
			answerProbes(t, url, announcedPayload(t, &message.Discovery{Connections: conns}, nil))
			out := discoverConns(t, sub, ConnectionProbe{Connection: "sub", PublisherID: uint16(5), TransportProfileURIs: []string{"x"}, Timeout: 2 * time.Second})
			r := <-out
			require.Empty(t, r.conns)
			if conns == nil {
				require.NoError(t, r.err)
			} else {
				require.ErrorIs(t, r.err, ua.StatusBadTimeout)
			}
		})
	}
}

// What was found is returned at the end of the Timeout.
func TestDiscoverConnectionsTimeout(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	sub := connProber(t, url, WithDiscovery(DiscoveryOptions{MinInterval: time.Minute}))
	answerProbes(t, url, announcedPayload(t, &message.Discovery{Connections: []*ua.PubSubConnectionDataType{announcedConn("a")}}, nil))
	conns, err := sub.DiscoverConnections(context.Background(), ConnectionProbe{Connection: "sub", PublisherID: uint16(5), Timeout: 2 * time.Second})
	require.NoError(t, err)
	require.Len(t, conns, 1)
}

// An announcement counts with the security the call asks for only: not
// unsecured, signed with the keys of another group, or signed only. Two calls
// with different groups get theirs.
func TestDiscoverConnectionsSecured(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	ks := regressKeys(t, "sg1", "sg2")
	srcs := map[string]*uadp.EncodeOptions{}
	var opts []Option
	for _, g := range []string{"sg1", "sg2"} {
		src := regressSource(t, ks, g)
		opts = append(opts, WithKeySource(g, src))
		srcs[g] = &uadp.EncodeOptions{SecurityMode: ua.MessageSecurityModeSign, Keys: src}
	}
	sub := connProber(t, url, append(opts, WithDiscovery(DiscoveryOptions{MinInterval: 300 * time.Millisecond}))...)
	ann := func(name string, o *uadp.EncodeOptions) []byte {
		return announcedPayload(t, &message.Discovery{Connections: []*ua.PubSubConnectionDataType{announcedConn(name)}}, o)
	}
	call := func(mode ua.MessageSecurityMode, group string) chan connResult {
		return discoverConns(t, sub, ConnectionProbe{Connection: "sub", PublisherID: uint16(5), SecurityMode: mode, SecurityGroupID: group, Timeout: 3 * time.Second})
	}
	out1, out2, out3 := call(ua.MessageSecurityModeSign, "sg1"), call(ua.MessageSecurityModeSign, "sg2"), call(ua.MessageSecurityModeSignAndEncrypt, "sg1")
	bus.inject(url, "", ann("unsecured", nil))
	bus.inject(url, "", ann("one", srcs["sg1"]))
	bus.inject(url, "", ann("two", srcs["sg2"]))
	bus.inject(url, "", ann("forged", &uadp.EncodeOptions{SecurityMode: ua.MessageSecurityModeSign, Keys: testRing(t)}))
	for name, out := range map[string]chan connResult{"one": out1, "two": out2} {
		r := <-out
		require.NoError(t, r.err)
		require.Len(t, r.conns, 1)
		require.Equal(t, name, r.conns[0].Name)
	}
	require.ErrorIs(t, (<-out3).err, ua.StatusBadTimeout)

	// Chunked and encrypted.
	nm := &message.NetworkMessage{Type: message.NetworkMessageDiscoveryResponse, UADPMask: ua.UADPNetworkMessageContentMaskPublisherID,
		PublisherID: message.NewPublisherID(message.PublisherIDUInt16, 5),
		Discovery:   &message.Discovery{Type: message.DiscoveryPubSubConnection, Connections: []*ua.PubSubConnectionDataType{announcedConn("chunked")}}}
	parts, err := uadp.EncodeChunks(nm, &uadp.EncodeOptions{SecurityMode: ua.MessageSecurityModeSignAndEncrypt, Keys: srcs["sg1"].Keys}, 120)
	require.NoError(t, err)
	require.Greater(t, len(parts), 1)
	out3 = call(ua.MessageSecurityModeSignAndEncrypt, "sg1")
	for _, b := range parts {
		bus.inject(url, "", b)
	}
	r := <-out3
	require.NoError(t, r.err)
	require.Len(t, r.conns, 1)
	require.Equal(t, "chunked", r.conns[0].Name)
}

// A DiscoverAction beside takes no PubSubConnections, and what no call waits
// for is ignored.
func TestDiscoverConnectionsOthers(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	sub := connProber(t, url)
	done := make(chan error, 1)
	go func() {
		_, err := sub.DiscoverAction(context.Background(), ActionTarget{Connection: "sub", PublisherID: uint16(5), DataSetWriterID: 1, Timeout: 2 * time.Second})
		done <- err
	}()
	require.Eventually(t, func() bool { return connWaiters(sub) == 1 && bus.subscribed(url, "") }, 5*time.Second, time.Millisecond)
	bus.inject(url, "", probeBytes(t, probeOf(message.InformationPubSubConnections), 5))
	bus.inject(url, "", announcedPayload(t, &message.Discovery{Connections: []*ua.PubSubConnectionDataType{announcedConn("a")}}, nil))
	require.ErrorIs(t, <-done, ua.StatusBadTimeout)
	require.Zero(t, counters(t, sub).DiscoveryResponsesReceived)

	// A waiter of a connection that was started again counts for nobody.
	w := &connectionWaiter{ch: make(chan connectionAnswer, 1)}
	nm := &message.NetworkMessage{PublisherID: message.NewPublisherID(message.PublisherIDUInt16, 5),
		Discovery: &message.Discovery{Connections: []*ua.PubSubConnectionDataType{announcedConn("a")}}}
	c := sub.conns[0]
	require.True(t, sub.deliverConnections(c, c.gen+1, []*discoveryWaiter{{pub: nm.PublisherID, conns: w}}, nm, ua.MessageSecurityModeNone, ""))
	require.Zero(t, counters(t, sub).DiscoveryResponsesReceived)
	require.Len(t, w.ch, 1)
}

// Announcements of any Publisher are decoded while DiscoverConnections waits. The
// ActionMetaData of another Publisher, or with no other call, is for nobody.
func TestDiscoverConnectionsActionMetaData(t *testing.T) {
	t.Parallel()
	sub := connProber(t, memURL(t))
	md := &ua.DataSetMetaDataType{Name: "md", ConfigurationVersion: &ua.ConfigurationVersionDataType{MajorVersion: 1}}
	payload, err := uadp.Encode(&message.NetworkMessage{
		Type: message.NetworkMessageDiscoveryResponse, UADPMask: ua.UADPNetworkMessageContentMaskPublisherID,
		PublisherID: message.NewPublisherID(message.PublisherIDUInt16, 6),
		Discovery:   &message.Discovery{Type: message.DiscoveryActionMetaData, DataSetWriterID: 1, RequestMetaData: md, MetaData: md},
	}, nil)
	require.NoError(t, err)
	w := &discoveryWaiter{pub: message.NewPublisherID(message.PublisherIDUInt16, 5), mode: ua.MessageSecurityModeNone,
		conns: &connectionWaiter{ch: make(chan connectionAnswer, 1)}}
	sub.lock()
	c := sub.conns[0]
	c.act.waiters = map[*discoveryWaiter]struct{}{w: {}}
	gen := c.gen
	sub.unlock()
	require.False(t, sub.receiveAnnouncement(c, gen, encUADP, &transport.Message{Payload: payload}))
	require.Empty(t, w.conns.ch)
	require.Zero(t, counters(t, sub).DiscoveryResponsesReceived)
}

func TestDiscoverConnectionsErrors(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	url := memURL(t)
	sub := connProber(t, url)
	for name, q := range map[string]ConnectionProbe{
		"no publisher": {Connection: "sub"},
		"bad id":       {Connection: "sub", PublisherID: 1.5},
		"no group":     {Connection: "sub", PublisherID: uint16(5), SecurityMode: ua.MessageSecurityModeSign},
		"bad mode":     {Connection: "sub", PublisherID: uint16(5), SecurityMode: 9, SecurityGroupID: "sg"},
	} {
		_, err := sub.DiscoverConnections(ctx, q)
		require.ErrorIs(t, err, ua.StatusBadInvalidArgument, name)
	}
	_, err := sub.DiscoverConnections(ctx, ConnectionProbe{Connection: "nope", PublisherID: uint16(5)})
	require.ErrorIs(t, err, ua.StatusBadNotFound)

	// Where there is no discovery channel the announcements would arrive on.
	loopback := func() string { return fmt.Sprintf("opc.udp://127.0.0.1:%d", freeUDPPort(t)) }
	for name, tc := range map[string]struct {
		c    *ua.PubSubConnectionDataType
		opts []Option
		want ua.StatusCode
	}{
		"disabled": {c: memConnection("sub", memURL(t), uint16(9)), opts: []Option{WithDiscovery(DiscoveryOptions{Disabled: true})}, want: ua.StatusBadInvalidState},
		"unicast":  {c: UDPConnection("sub", loopback(), uint16(9)), want: ua.StatusBadInvalidState},
		"unicast DiscoveryAddress": {c: withDiscoveryAddress(memConnection("sub", memURL(t), uint16(9)), loopback(), 0, 0),
			want: ua.StatusBadInvalidState},
	} {
		p := newRuntime(t, NewConfiguration(nil, tc.c), tc.opts...)
		waitRunning(t, p, "sub")
		_, err = p.DiscoverConnections(ctx, ConnectionProbe{Connection: "sub", PublisherID: uint16(5)})
		require.ErrorIs(t, err, tc.want, name)
	}
	// A broker has no back channel.
	sub.lock()
	err = sub.checkConnectionProbe(&connection{broker: true})
	sub.unlock()
	require.ErrorIs(t, err, ua.StatusBadInvalidArgument)

	// A connection that cannot receive.
	bad := memURL(t) + "/bad"
	bus.mu.Lock()
	bus.failSub[bad] = true
	bus.mu.Unlock()
	p := connProber(t, bad)
	_, err = p.DiscoverConnections(ctx, ConnectionProbe{Connection: "sub", PublisherID: uint16(5), Timeout: 50 * time.Millisecond})
	require.ErrorIs(t, err, ua.StatusBadTimeout)

	// A connection that stops, a cancelled context, and a closed runtime.
	q := ConnectionProbe{Connection: "sub", PublisherID: uint16(5)}
	p = connProber(t, memURL(t)+"/stop", WithDiscovery(DiscoveryOptions{MinInterval: 50 * time.Millisecond}))
	out := discoverConns(t, p, q)
	id := mustID(t, p, KindConnection, Root, "sub")
	require.NoError(t, p.Disable(id))
	require.ErrorIs(t, (<-out).err, ua.StatusBadNotConnected)
	_, err = p.DiscoverConnections(ctx, q)
	require.ErrorIs(t, err, ua.StatusBadInvalidState)

	cctx, cancel := context.WithCancel(ctx)
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()
	_, err = sub.DiscoverConnections(cctx, q)
	require.ErrorIs(t, err, context.Canceled)
	out = discoverConns(t, sub, q)
	require.NoError(t, sub.Close())
	require.ErrorIs(t, (<-out).err, ErrClosed)
	_, err = sub.DiscoverConnections(ctx, q)
	require.ErrorIs(t, err, ErrClosed)

	// A runtime whose context ends.
	run, stop := context.WithCancel(ctx)
	p, err = New(NewConfiguration(nil, memConnection("sub", memURL(t)+"/run", uint16(9))))
	require.NoError(t, err)
	require.NoError(t, p.Start(run))
	cleanup.Register(t, func() { _ = p.Close() })
	waitRunning(t, p, "sub")
	out = discoverConns(t, p, q)
	stop()
	require.ErrorIs(t, (<-out).err, ua.StatusBadNotConnected)
}
