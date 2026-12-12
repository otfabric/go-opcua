// SPDX-License-Identifier: MIT

package pubsub

import (
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/internal/callback"

	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/pubsub/transport"
	"github.com/otfabric/go-opcua/pubsub/uadp"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// §7.3.2.1: "the default DiscoveryAddress has the following form:
// opc.udp://224.0.2.14", with "the recommended port for discovery" 4840.
func TestDefaultDiscoveryAddress(t *testing.T) {
	t.Parallel()
	for url, want := range map[string]bool{
		"opc.udp://239.0.0.1":       true,
		"opc.udp://localhost:4841":  true,
		"opc.udp://192.0.2.1:4840":  true,
		"opc.udp://host:4840":       true,
		"opc.udp://127.0.0.1:4840":  false,
		"opc.udp://[::1]":           false,
		"opc.udp://224.0.2.14:4840": false,
		"mem://x":                   false,
	} {
		p, err := New(NewConfiguration(nil, memConnection("c", url, uint16(1))))
		require.NoError(t, err)
		d := p.conns[0].disc
		require.Equal(t, want, d.std, url)
		require.Equal(t, want, d.url == "opc.udp://224.0.2.14:4840", url)
	}
	// That of the configuration is not replaced, and a broker has none.
	p, err := New(NewConfiguration(nil, withDiscoveryAddress(UDPConnection("c", "opc.udp://239.0.0.1", uint16(1)), "opc.udp://239.0.0.2", 0, 0)))
	require.NoError(t, err)
	require.Equal(t, "opc.udp://239.0.0.2", p.conns[0].disc.url)
	require.False(t, p.conns[0].disc.std)
}

// startStd starts a runtime whose connection has url as its default
// DiscoveryAddress.
func startStd(t *testing.T, cfg *ua.PubSubConfigurationDataType, url string, opts ...Option) *PubSub {
	t.Helper()
	p, err := New(cfg, opts...)
	require.NoError(t, err)
	p.conns[0].disc.url, p.conns[0].disc.std = url, true
	require.NoError(t, p.Start(context.Background()))
	cleanup.Register(t, func() { _ = p.Close() })
	waitRunning(t, p, p.conns[0].name)
	return p
}

func stdAnnouncer(t *testing.T) (pub *PubSub, url, disc string) {
	t.Helper()
	url, disc = memURL(t), memURL(t)+"/disc"
	ds, pds := e2eData(t)
	pub = startStd(t, NewConfiguration([]*ua.PublishedDataSetDataType{pds},
		AttachWriterGroups(memConnection("pub", url, uint16(5)), WriterGroup("wg", 1, 10*time.Millisecond, DataSetWriter("w", 1, "pds")))),
		disc, WithDataSource(ds))
	require.Eventually(t, func() bool { return bus.subscribers(url) > 0 && bus.subscribers(disc) > 0 }, 5*time.Second, time.Millisecond)
	return pub, url, disc
}

// A publisher answers where it was asked, the connection address or the
// default DiscoveryAddress; the DataSetMetaData go to its subscribers.
func TestDefaultDiscoveryPublisher(t *testing.T) {
	t.Parallel()
	_, url, disc := stdAnnouncer(t)
	find := probeBytes(t, &message.DiscoveryRequest{ProbeType: message.ProbeFindApplications}, 5)
	types := func(url string) (out []message.DiscoveryType) {
		for _, d := range announcements(t, url) {
			out = append(out, d.Type)
		}
		return out
	}
	bus.inject(disc, "", find)
	require.Eventually(t, func() bool { return len(types(disc)) == 1 }, 5*time.Second, time.Millisecond)
	require.Empty(t, types(url))
	bus.inject(url, "", find)
	require.Eventually(t, func() bool { return len(types(url)) == 1 }, 5*time.Second, time.Millisecond)
	bus.inject(disc, "", probeBytes(t, probeOf(message.InformationDataSetMetaData), 5))
	require.Eventually(t, func() bool { return len(types(url)) == 2 }, 5*time.Second, time.Millisecond)
	require.Equal(t, []message.DiscoveryType{message.DiscoveryApplicationInformation}, types(disc))
}

// A subscriber asks on the default DiscoveryAddress, and in turn on a shared
// connection address, where a publisher of another version listens.
func TestDefaultDiscoverySubscriber(t *testing.T) {
	t.Parallel()
	for name, std := range map[string]bool{"publisher on both": true, "publisher on the connection address": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var url, disc string
			if std {
				_, url, disc = stdAnnouncer(t)
			} else {
				url, disc = memURL(t), memURL(t)+"/disc"
				ds, pds := e2eData(t)
				newRuntime(t, NewConfiguration([]*ua.PublishedDataSetDataType{pds},
					AttachWriterGroups(memConnection("pub", url, uint16(5)), WriterGroup("wg", 1, 10*time.Millisecond, DataSetWriter("w", 1, "pds")))),
					WithDataSource(ds))
			}
			rec := &recorder{}
			sub := startStd(t, NewConfiguration(nil, AttachReaderGroups(memConnection("sub", url, nil),
				ReaderGroup("rg", DataSetReader("r", uint16(5), 1, 1, nil)))), disc, WithDataSetHandler(rec.handler),
				WithDiscovery(DiscoveryOptions{MinInterval: 50 * time.Millisecond}))
			waitValue(t, rec, "text")
			probes := func(url string) (n int) {
				for _, s := range bus.sentTo(url) {
					if tp, _, err := uadp.PeekType(s.Payload); err == nil && tp == message.NetworkMessageDiscoveryRequest {
						n++
					}
				}
				return n
			}
			require.NotZero(t, probes(disc))
			if !std {
				require.NotZero(t, probes(url))
			}
			require.Zero(t, counters(t, sub).DecodeErrors)
		})
	}
}

// Only discovery messages are taken from the default DiscoveryAddress, which
// is not that of the configuration: "It shall only be used for OPC UA discovery
// purposes" (§7.3.2.1).
func TestDefaultDiscoveryOnly(t *testing.T) {
	t.Parallel()
	url, disc := memURL(t), memURL(t)+"/disc"
	r := fixedReaders(t, &readerSettings{})[0]
	rec := &recorder{}
	p := startStd(t, NewConfiguration(nil, AttachReaderGroups(memConnection("sub", url, nil), ReaderGroup("rg", r))), disc, WithDataSetHandler(rec.handler))
	require.Eventually(t, func() bool { return bus.subscribers(url) > 0 && bus.subscribers(disc) > 0 }, 5*time.Second, time.Millisecond)
	b, err := uadp.Encode(fixedNM(maskFixed|maskPayloadHeader, 1, rawFrame(1)), &uadp.EncodeOptions{MetaData: fixedMetaData(t)})
	require.NoError(t, err)
	bus.inject(disc, "", b)
	bus.inject(disc, "", []byte{1})
	require.Eventually(t, func() bool { return bus.settled(disc) }, 5*time.Second, time.Millisecond)
	require.Empty(t, rec.dataSets())
	require.Zero(t, counters(t, p).NetworkMessagesReceived)
	bus.inject(url, "", b)
	require.Eventually(t, func() bool { return len(rec.dataSets()) == 1 }, 5*time.Second, time.Millisecond)
}

// A default DiscoveryAddress that cannot be used is no error of the
// connection, which did not ask for it: its readers probe on the connection
// address.
func TestDefaultDiscoveryFails(t *testing.T) {
	t.Parallel()
	url, disc := memURL(t), memURL(t)+"/disc"
	bus.mu.Lock()
	bus.failOpen[disc] = 1
	bus.mu.Unlock()
	p := startStd(t, NewConfiguration(nil, memConnection("sub", url, uint16(1))), disc)
	st, err := p.Status(mustID(t, p, KindConnection, Root, "sub"))
	require.NoError(t, err)
	require.NoError(t, st.LastError)
	p.lock()
	defer p.unlock()
	c := p.conns[0]
	require.Nil(t, c.dtc)
	require.Equal(t, c.tc, p.probeChannel(c, 0))
	require.Equal(t, c.tc, p.discoveryChannel(c))
}

// Nor is one that is not opened because the runtime stops.
func TestDiscoveryOpenStopped(t *testing.T) {
	t.Parallel()
	url := memURL(t) + "/disc"
	p, err := New(NewConfiguration(nil, withDiscoveryAddress(memConnection("c", memURL(t), uint16(1)), url, 0, 0)))
	require.NoError(t, err)
	bus.mu.Lock()
	bus.failOpen[url] = 1
	bus.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	tc, stop := p.openDiscovery(ctx, p.conns[0], p.conns[0].gen, transport.Config{})
	require.Nil(t, tc)
	stop()
	require.NoError(t, p.conns[0].err)
}

// A configured DiscoveryAddress that cannot be opened is an error of the
// connection, not of one that was started again meanwhile.
func TestDiscoveryOpenFails(t *testing.T) {
	t.Parallel()
	for name, stale := range map[string]bool{"current": false, "stale": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			url := memURL(t) + "/disc"
			log := &recordHandler{}
			p, err := New(NewConfiguration(nil, withDiscoveryAddress(memConnection("c", memURL(t), uint16(1)), url, 0, 0)), WithLogger(slog.New(callback.SyncHandler{Handler: log})))
			require.NoError(t, err)
			bus.mu.Lock()
			bus.failOpen[url] = 1
			bus.mu.Unlock()
			c := p.conns[0]
			gen := c.gen
			if stale {
				c.gen++
			}
			tc, stop := p.openDiscovery(context.Background(), c, gen, transport.Config{})
			require.Nil(t, tc)
			stop()
			require.Contains(t, log.records, "WARN pubsub: discovery address failed")
			if stale {
				require.NoError(t, c.err)
			} else {
				require.Error(t, c.err)
			}
		})
	}
}

// Without a shared address the default DiscoveryAddress is the only channel.
func TestDefaultDiscoveryUnicast(t *testing.T) {
	t.Parallel()
	url, disc := memURL(t), memURL(t)+"/disc"
	p := startStd(t, NewConfiguration(nil, memConnection("sub", url, uint16(1))), disc)
	p.lock()
	defer p.unlock()
	c := p.conns[0]
	c.shared = false
	require.Equal(t, c.dtc, p.discoveryChannel(c))
	for n := range 2 {
		require.Equal(t, c.dtc, p.probeChannel(c, n))
	}
	c.shared = true
	require.Equal(t, c.tc, p.discoveryChannel(c))
	require.Equal(t, c.dtc, p.probeChannel(c, 0))
	require.Equal(t, c.tc, p.probeChannel(c, 1))
	c.disc.std = false
	require.Equal(t, c.dtc, p.discoveryChannel(c))
	require.Equal(t, c.dtc, p.probeChannel(c, 1))
}

// Nor is one whose messages cannot be received, which is used for sending.
func TestDefaultDiscoverySubscribeFails(t *testing.T) {
	t.Parallel()
	for std, level := range map[bool]string{true: "DEBUG", false: "WARN"} {
		t.Run(level, func(t *testing.T) {
			t.Parallel()
			url, disc := memURL(t), memURL(t)+"/disc"
			bus.mu.Lock()
			bus.failSub[disc] = true
			bus.mu.Unlock()
			log := &recordHandler{}
			logger := WithLogger(slog.New(callback.SyncHandler{Handler: log}))
			var p *PubSub
			if std {
				p = startStd(t, NewConfiguration(nil, memConnection("sub", url, uint16(1))), disc, logger)
			} else {
				p = newRuntime(t, NewConfiguration(nil, withDiscoveryAddress(memConnection("sub", url, uint16(1)), disc, 0, 0)), logger)
				waitRunning(t, p, "sub")
			}
			p.lock()
			open := p.conns[0].dtc != nil
			p.unlock()
			require.True(t, open)
			log.mu.Lock()
			defer log.mu.Unlock()
			require.Contains(t, log.records, level+" pubsub: discovery address subscribe failed")
		})
	}
}

// recordHandler keeps the levels and messages logged.
type recordHandler struct {
	mu      sync.Mutex
	records []string
}

func (h *recordHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h *recordHandler) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.records = append(h.records, r.Level.String()+" "+r.Message)
	return nil
}

func (h *recordHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *recordHandler) WithGroup(string) slog.Handler      { return h }

// TestDiscoveryGroupOnly: 224.0.2.14 "shall only be used for OPC UA discovery
// purposes" (Part 14 §7.3.2.1), so not by the groups of a connection.
func TestDiscoveryGroupOnly(t *testing.T) {
	t.Parallel()
	groupAt := func(url string) *ua.WriterGroupDataType {
		g := WriterGroup("wg", 7, time.Second)
		if url != "" {
			g.TransportSettings = groupAddress(url)
		}
		return g
	}
	for name, tc := range map[string]struct {
		conn, group, path string
		reader            bool
	}{
		"nothing":              {"opc.udp://224.0.2.14", "", "", false},
		"writer group":         {"opc.udp://224.0.2.14:4841", "", `writer group "wg"`, false},
		"mapped address":       {"opc.udp://[::ffff:224.0.2.14]", "", `writer group "wg"`, false},
		"writer group address": {"opc.udp://localhost", "opc.udp://224.0.2.14", `writer group "wg": TransportSettings.Address`, false},
		"reader group":         {"opc.udp://224.0.2.14", "", `reader group "rg"`, true},
		"another group":        {"opc.udp://239.0.0.1", "", "", true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := UDPConnection("c", tc.conn, uint16(1))
			p, err := New(NewConfiguration(nil, c))
			require.NoError(t, err)
			id := mustID(t, p, KindConnection, Root, "c")
			var added error
			switch {
			case tc.reader:
				_, added = p.AddReaderGroup(id, ReaderGroup("rg"))
				AttachReaderGroups(c, ReaderGroup("rg"))
			case tc.path != "":
				_, added = p.AddWriterGroup(id, groupAt(tc.group))
				AttachWriterGroups(c, groupAt(tc.group))
			}
			for what, err := range map[string]error{"Validate": Validate(NewConfiguration(nil, c)), "add": added} {
				if tc.path == "" {
					require.NoError(t, err, what)
					continue
				}
				var ce *ConfigError
				require.ErrorAs(t, err, &ce, what)
				require.True(t, strings.HasSuffix(ce.Path, tc.path), "%s: %s", what, ce.Path)
			}
		})
	}
}
