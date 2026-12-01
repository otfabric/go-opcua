// SPDX-License-Identifier: MIT

package pubsub

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/pubsub/uadp"
	"github.com/otfabric/go-opcua/ua"
)

// cyclicTest runs a test in a synctest bubble, in which time passes at once.
func cyclicTest(t *testing.T, f func(t *testing.T, url string)) {
	t.Helper()
	url := memURL(t)
	synctest.Test(t, func(t *testing.T) { f(t, url) })
}

// cyclicRuntime starts a runtime with connections.
func cyclicRuntime(t *testing.T, conns []*ua.PubSubConnectionDataType, opts ...Option) *PubSub {
	t.Helper()
	p, err := New(NewConfiguration(nil, conns...), append([]Option{WithDefaultPublisherID(77)}, opts...)...)
	require.NoError(t, err)
	require.NoError(t, p.Start(context.Background()))
	synctest.Wait()
	return p
}

// rated is a Publisher connection with a DiscoveryAnnounceRate on the
// DiscoveryAddress url.
func rated(name, url string, rate uint32) *ua.PubSubConnectionDataType {
	return withDiscoveryAddress(memConnection(name, url+"/"+name, uint16(name[0])), url, rate, 0)
}

// cyclicSent are the PubSubConnection announcements sent to url: the second of the
// test and the names of the connections.
func cyclicSent(t *testing.T, p *PubSub, url string) (out []string) {
	t.Helper()
	for _, s := range bus.sentTo(url) {
		if tp, _, err := uadp.PeekType(s.Payload); err != nil || tp != message.NetworkMessageDiscoveryResponse {
			continue
		}
		nm, err := uadp.Decode(s.Payload, nil)
		require.NoError(t, err)
		for _, names := range connNames([]*message.Discovery{nm.Discovery}) {
			out = append(out, fmt.Sprintf("%v %s", s.At.Sub(p.epoch), strings.Join(names, "+")))
		}
	}
	return out
}

func sleep(d time.Duration) {
	time.Sleep(d)
	synctest.Wait()
}

// §6.4.1.2.3: each connection is announced at its own DiscoveryAnnounceRate, one
// with the rate 0 in answer to probes only, and those that are due together once.
func TestCyclicAnnouncements(t *testing.T) {
	t.Parallel()
	cyclicTest(t, func(t *testing.T, url string) {
		p := cyclicRuntime(t, []*ua.PubSubConnectionDataType{rated("a", url, 2), rated("b", url, 5), rated("c", url, 0), rated("d", url, 2), rated("e", url+"/other", 3)})
		defer func() { require.NoError(t, p.Close()) }()
		sleep(10500 * time.Millisecond)
		require.Equal(t, []string{"2s a+d", "4s a+d", "5s b", "6s a+d", "8s a+d", "10s a+b+d"}, cyclicSent(t, p, url))
		require.Equal(t, []string{"3s e", "6s e", "9s e"}, cyclicSent(t, p, url+"/other"))
		require.Equal(t, uint64(9), counters(t, p).DiscoveryResponsesSent)
		// §7.2.4.6.2, Table 168: of the application, whatever the domain.
		seqs := map[uint16]bool{}
		for _, u := range []string{url, url + "/other"} {
			for _, nm := range sentAnnouncements(t, u, nil) {
				require.Equal(t, message.NewPublisherID(message.PublisherIDUInt64, 77), nm.PublisherID)
				require.False(t, signed(nm))
				require.Less(t, nm.Discovery.SequenceNumber, uint16(9))
				require.False(t, seqs[nm.Discovery.SequenceNumber])
				seqs[nm.Discovery.SequenceNumber] = true
			}
		}
		// Two ones of a connection are never closer than its rate.
		p.lock()
		defer p.unlock()
		for _, c := range p.conns {
			require.Equal(t, c.disc.announce > 0, c.cyclic != nil, c.name)
		}
	})
}

// §7.2.4.6.8: no ReaderGroups, no properties, and no WriterGroups without a probe
// that asks for them. Nothing secret is in what is announced.
func TestCyclicAnnouncementContent(t *testing.T) {
	t.Parallel()
	cyclicTest(t, func(t *testing.T, url string) {
		ds, pds := e2eData(t)
		c := rated("a", url, 4)
		c.ConnectionProperties = []*ua.KeyValuePair{{Key: &ua.QualifiedName{Name: "secret"}, Value: ua.MustVariant("secret-value")}}
		addr := c.Address.Value.(*ua.NetworkAddressURLDataType)
		shown := strings.Replace(addr.URL, "://", "://u@", 1)
		addr.URL = strings.Replace(addr.URL, "://", "://u:secret@", 1)
		g := WriterGroup("wg", 1, time.Hour, DataSetWriter("w", 1, "pds"))
		g.GroupProperties = c.ConnectionProperties
		g.SecurityKeyServices = []*ua.EndpointDescription{{EndpointURL: "opc.tcp://sks"}}
		AttachWriterGroups(c, g)
		AttachReaderGroups(c, ReaderGroup("rg", DataSetReader("r", uint16(9), 9, 9, nil)))
		p, err := New(NewConfiguration([]*ua.PublishedDataSetDataType{pds}, c), WithDataSource(ds))
		require.NoError(t, err)
		require.NoError(t, p.Start(context.Background()))
		defer func() { require.NoError(t, p.Close()) }()
		sleep(5 * time.Second)
		require.Equal(t, []string{"4s a"}, cyclicSent(t, p, url))
		got := announcements(t, url)
		require.Len(t, got, 1)
		require.Equal(t, rated("a", url, 4).TransportSettings.Value, got[0].Connections[0].TransportSettings.Value)
		x := got[0].Connections[0]
		require.Empty(t, x.WriterGroups)
		require.Empty(t, x.ReaderGroups)
		require.Empty(t, x.ConnectionProperties)
		require.Equal(t, shown, x.Address.Value.(*ua.NetworkAddressURLDataType).URL)
		require.Contains(t, p.Configuration().Connections[0].Address.Value.(*ua.NetworkAddressURLDataType).URL, "u:secret@")
		for _, s := range bus.sentTo(url) {
			require.NotContains(t, string(s.Payload), "secret")
			require.NotContains(t, string(s.Payload), "sks")
		}
	})
}

// A connection that is disabled or removed is announced no more, one with another
// rate at that, and disabling and enabling does not make it more frequent.
func TestCyclicAnnouncementChanges(t *testing.T) {
	t.Parallel()
	cyclicTest(t, func(t *testing.T, url string) {
		p := cyclicRuntime(t, []*ua.PubSubConnectionDataType{rated("a", url, 2), rated("b", url, 2)})
		defer func() { require.NoError(t, p.Close()) }()
		a, b := mustID(t, p, KindConnection, Root, "a"), mustID(t, p, KindConnection, Root, "b")
		sleep(2500 * time.Millisecond)
		require.NoError(t, p.Disable(a))
		sleep(2 * time.Second) // 4.5 s
		require.NoError(t, p.Enable(a))
		for range 3 {
			sleep(100 * time.Millisecond)
			require.NoError(t, p.Disable(a))
			require.NoError(t, p.Enable(a))
		}
		sleep(1700 * time.Millisecond) // 6.5 s
		require.NoError(t, p.RemoveConnection(a))
		sleep(2 * time.Second) // 8.5 s
		_, err := p.AddConnection(rated("a", url, 3))
		require.NoError(t, err)
		require.NoError(t, p.RemoveConnection(b))
		_, err = p.AddConnection(rated("b", url, 0))
		require.NoError(t, err)
		sleep(4 * time.Second) // 12.5 s
		require.Equal(t, []string{"2s a+b", "4s b", "6s a+b", "8s b", "9s a", "12s a"}, cyclicSent(t, p, url))

		// The runtime disabled: none.
		require.NoError(t, p.Disable(Root))
		sleep(10 * time.Second)
		require.Len(t, cyclicSent(t, p, url), 6)
		require.NoError(t, p.Enable(Root))
		sleep(2 * time.Second) // 24.5 s
		require.Equal(t, []string{"24s a"}, cyclicSent(t, p, url)[6:])
	})
}

// Discovery disabled: none.
func TestCyclicAnnouncementsDisabled(t *testing.T) {
	t.Parallel()
	cyclicTest(t, func(t *testing.T, url string) {
		p := cyclicRuntime(t, []*ua.PubSubConnectionDataType{rated("a", url, 1)}, WithDiscovery(DiscoveryOptions{Disabled: true}))
		sleep(time.Minute)
		require.Empty(t, bus.sentTo(url))
		require.Empty(t, bus.sentTo(url+"/a"))
		require.NoError(t, p.Close())
	})
}

// After Close nothing is sent, and no timer or goroutine is left: the bubble ends.
func TestCyclicAnnouncementsShutdown(t *testing.T) {
	t.Parallel()
	for name, stop := range map[string]func(p *PubSub, cancel func()){
		"close":   func(p *PubSub, _ func()) { _ = p.Close() },
		"context": func(_ *PubSub, cancel func()) { cancel() },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cyclicTest(t, func(t *testing.T, url string) {
				p, err := New(NewConfiguration(nil, rated("a", url, 1), rated("b", url, 2)))
				require.NoError(t, err)
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				require.NoError(t, p.Start(ctx))
				sleep(2500 * time.Millisecond)
				p.lock()
				c, ref := p.conns[0], p.conns[0].cyclic
				p.unlock()
				stop(p, cancel)
				synctest.Wait()
				sleep(time.Minute)
				require.Equal(t, []string{"1s a", "2s a+b"}, cyclicSent(t, p, url))
				p.lock()
				for _, c := range p.conns {
					require.Nil(t, c.cyclic)
				}
				p.unlock()
				// A timer that fired before it was stopped.
				p.cyclicTimer(c, ref)
				require.Len(t, cyclicSent(t, p, url), 2)
				require.NoError(t, p.Close())
			})
		})
	}
}

// Only a Publisher announces: a connection that only subscribes is sent by another
// one of the domain that publishes, and not at all without.
func TestCyclicAnnouncementsSender(t *testing.T) {
	t.Parallel()
	cyclicTest(t, func(t *testing.T, url string) {
		sub := rated("s", url, 1)
		sub.PublisherID = nil
		p := cyclicRuntime(t, []*ua.PubSubConnectionDataType{sub})
		defer func() { require.NoError(t, p.Close()) }()
		sleep(1500 * time.Millisecond)
		require.Empty(t, cyclicSent(t, p, url))
		_, err := p.AddConnection(rated("p", url, 0))
		require.NoError(t, err)
		sleep(time.Second)
		require.Equal(t, []string{"2s s"}, cyclicSent(t, p, url))
		st, err := p.Status(mustID(t, p, KindConnection, Root, "p"))
		require.NoError(t, err)
		require.Equal(t, uint64(1), st.Counters.DiscoveryResponsesSent)
	})
}

// Without a discovery channel there is nothing to announce on.
func TestCyclicAnnouncementsNoChannel(t *testing.T) {
	t.Parallel()
	cyclicTest(t, func(t *testing.T, url string) {
		p := cyclicRuntime(t, []*ua.PubSubConnectionDataType{rated("a", url, 1)})
		defer func() { require.NoError(t, p.Close()) }()
		p.lock()
		c := p.conns[0]
		c.dtc, c.shared = nil, false
		_, out := p.cyclicLocked(c, time.Now())
		p.unlock()
		require.Empty(t, out)
	})
}

// The rate limits are those of the answers to probes (§7.2.4.6.12.2): a cyclic
// announcement waits for the MinInterval after an answer, joins one that waits, and
// an answer waits after it. A delayed one has no more than was asked for.
func TestCyclicAnnouncementsLimited(t *testing.T) {
	t.Parallel()
	probe := func(t *testing.T, url string, r *message.DiscoveryRequest) {
		t.Helper()
		r.ProbeType, r.InformationType = message.ProbePublisherInformation, message.InformationPubSubConnections
		bus.inject(url, "", probeBytes(t, r, 'a'))
		synctest.Wait()
	}
	conns := func(url string) []*ua.PubSubConnectionDataType {
		return []*ua.PubSubConnectionDataType{rated("a", url, 0), rated("b", url, 2)}
	}
	cyclicTest(t, func(t *testing.T, url string) {
		p := cyclicRuntime(t, conns(url))
		defer func() { require.NoError(t, p.Close()) }()
		sleep(1800 * time.Millisecond)
		probe(t, url, &message.DiscoveryRequest{}) // answered at once; b at 2 s waits until 2.3 s
		sleep(2 * time.Second)
		probe(t, url, &message.DiscoveryRequest{}) // 3.8 s
		sleep(100 * time.Millisecond)
		probe(t, url, &message.DiscoveryRequest{}) // 3.9 s, waits until 4.3 s with b
		sleep(2200 * time.Millisecond)             // 6.1 s, the one of 6 s was sent
		probe(t, url, &message.DiscoveryRequest{}) // waits until 6.5 s
		sleep(time.Second)
		require.Equal(t, []string{"1.8s a+b", "2.3s b", "3.8s a+b", "4.3s a+b", "6s b", "6.5s a+b"}, cyclicSent(t, p, url))
	})
	t.Run("merged", func(t *testing.T) {
		t.Parallel()
		cyclicTest(t, func(t *testing.T, url string) {
			cs := conns(url)
			for _, c := range cs {
				AttachWriterGroups(c, WriterGroup("wg", 1, time.Hour))
			}
			p := cyclicRuntime(t, cs)
			defer func() { require.NoError(t, p.Close()) }()
			p.lock()
			p.conns[1].cfg.TransportProfileURI = "uri:other"
			p.unlock()
			sleep(1900 * time.Millisecond)
			a := &message.DiscoveryRequest{TransportProfileURIs: []string{cs[0].TransportProfileURI}, IncludeWriterGroups: true}
			probe(t, url, a)
			probe(t, url, a)               // waits until 2.4 s, b joins it at 2 s
			sleep(1900 * time.Millisecond) // 3.8 s
			probe(t, url, a)
			sleep(210 * time.Millisecond) // b waits from 4 s until 4.3 s, and then the probe joins
			probe(t, url, a)
			sleep(time.Second)
			require.Equal(t, []string{"1.9s a", "2.4s a+b", "3.8s a", "4.3s a+b"}, cyclicSent(t, p, url))
			for _, d := range announcements(t, url) {
				if d.Type != message.DiscoveryPubSubConnection {
					continue
				}
				for _, c := range d.Connections {
					require.Len(t, c.WriterGroups, map[string]int{"a": 1, "b": 0}[c.Name])
				}
			}
		})
	})
	t.Run("stopped", func(t *testing.T) {
		t.Parallel()
		cyclicTest(t, func(t *testing.T, url string) {
			p := cyclicRuntime(t, []*ua.PubSubConnectionDataType{rated("a", url, 2), rated("c", url, 0)})
			defer func() { require.NoError(t, p.Close()) }()
			sleep(1800 * time.Millisecond)
			probe(t, url, &message.DiscoveryRequest{})
			sleep(300 * time.Millisecond) // 2.1 s: a waits
			p.lock()
			require.Len(t, p.conns[0].delayed, 1)
			p.unlock()
			require.NoError(t, p.Disable(mustID(t, p, KindConnection, Root, "a")))
			sleep(5 * time.Second)
			require.Equal(t, []string{"1.8s a+c"}, cyclicSent(t, p, url))
		})
	})
}

// The .NET layout has one PubSubConnection, above the DiscoveryMaxMessageSize an
// announcement is chunked.
func TestCyclicAnnouncementsLayout(t *testing.T) {
	t.Parallel()
	cyclicTest(t, func(t *testing.T, url string) {
		p := cyclicRuntime(t, []*ua.PubSubConnectionDataType{rated("a", url, 2), rated("b", url, 2), rated("c", url, 0)}, WithDiscovery(DiscoveryOptions{Layout: message.DiscoveryLayoutDotNet}))
		sleep(4500 * time.Millisecond)
		require.Equal(t, []string{"2s a", "2s b", "4s a", "4s b"}, cyclicSent(t, p, url))
		require.NoError(t, p.Close())
	})
	t.Run("chunks", func(t *testing.T) {
		t.Parallel()
		cyclicTest(t, func(t *testing.T, url string) {
			p := cyclicRuntime(t, []*ua.PubSubConnectionDataType{withDiscoveryAddress(memConnection("a", url+"/a", uint16(5)), url, 2, 100)})
			sleep(2500 * time.Millisecond)
			require.Greater(t, counters(t, p).ChunksSent, uint64(1))
			require.Len(t, bus.sentTo(url), int(counters(t, p).ChunksSent))
			require.NoError(t, p.Close())
		})
	})
}

// A timer that fires early does not make the next one early, and one that fires late
// does not shift the later ones.
func TestCyclicAnnouncementClock(t *testing.T) {
	t.Parallel()
	cyclicTest(t, func(t *testing.T, url string) {
		p := cyclicRuntime(t, []*ua.PubSubConnectionDataType{rated("a", url, 2), rated("b", url, 3)})
		defer func() { require.NoError(t, p.Close()) }()
		p.lock()
		defer p.unlock()
		a, b := p.conns[0], p.conns[1]
		at := func(d time.Duration) time.Time { return p.epoch.Add(d) }
		_, out := p.cyclicLocked(a, at(1999*time.Millisecond))
		require.Len(t, out, 1)
		require.Equal(t, at(4*time.Second), a.due)
		require.Equal(t, at(3*time.Second), b.due)
		_, out = p.cyclicLocked(a, at(4100*time.Millisecond))
		require.Len(t, out, 1)
		require.Len(t, out[0].nm.Discovery.Connections, 2)
		require.Equal(t, at(6*time.Second), a.due)
		require.Equal(t, at(6*time.Second), b.due)
	})
}

// The longest rate does not overflow.
func TestCyclicAnnouncementLongest(t *testing.T) {
	t.Parallel()
	cyclicTest(t, func(t *testing.T, url string) {
		p := cyclicRuntime(t, []*ua.PubSubConnectionDataType{rated("a", url, 1<<32-1)})
		p.lock()
		require.Equal(t, p.epoch.Add((1<<32-1)*time.Second), p.conns[0].due)
		p.unlock()
		require.NoError(t, p.Close())
	})
}

// A cyclic announcement may have only some of the PubSubConnections: it does not
// take the place of the probe of DiscoverConnections, whose answer comes a
// MinInterval later.
func TestDiscoverConnectionsCyclic(t *testing.T) {
	t.Parallel()
	cyclicTest(t, func(t *testing.T, url string) {
		p := cyclicRuntime(t, []*ua.PubSubConnectionDataType{rated("a", url, 2), rated("b", url, 0)})
		defer func() { require.NoError(t, p.Close()) }()
		sub := cyclicRuntime(t, []*ua.PubSubConnectionDataType{memConnection("sub", url, nil)})
		defer func() { require.NoError(t, sub.Close()) }()
		sleep(1900 * time.Millisecond)
		conns, err := sub.DiscoverConnections(context.Background(), ConnectionProbe{Connection: "sub", PublisherID: uint64(77)})
		require.NoError(t, err)
		require.Len(t, conns, 2)
		require.Len(t, connProbes(url), 1)
	})
	t.Run("after the probe", func(t *testing.T) {
		t.Parallel()
		cyclicTest(t, func(t *testing.T, url string) {
			sub := cyclicRuntime(t, []*ua.PubSubConnectionDataType{memConnection("sub", url, nil)})
			defer func() { require.NoError(t, sub.Close()) }()
			out := discoverConns(t, sub, ConnectionProbe{Connection: "sub", PublisherID: uint16(5)})
			// The first probe comes before 500 ms, the second not before 600 ms.
			sleep(550 * time.Millisecond)
			require.Len(t, connProbes(url), 1)
			bus.inject(url, "", announcedPayload(t, &message.Discovery{Connections: []*ua.PubSubConnectionDataType{{Name: "a"}}}, nil))
			sleep(510 * time.Millisecond)
			bus.inject(url, "", announcedPayload(t, &message.Discovery{Connections: []*ua.PubSubConnectionDataType{{Name: "a"}, {Name: "b"}}}, nil))
			r := <-out
			require.NoError(t, r.err)
			require.Len(t, r.conns, 2)
		})
	})
}
