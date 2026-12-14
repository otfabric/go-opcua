package pubsub

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/pubsub/transport"
	"github.com/otfabric/go-opcua/ua"
)

// reentrancy proves that the hooks of the transport configuration may call
// the runtime: a call that takes its lock returns.
type reentrancy struct {
	rt     atomic.Pointer[PubSub]
	mu     sync.Mutex
	proven map[string]bool
	stuck  atomic.Int32
}

func (r *reentrancy) check(site string) {
	p := r.rt.Load()
	if p == nil {
		return
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = p.Status(Root)
	}()
	select {
	case <-done:
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.proven == nil {
			r.proven = map[string]bool{}
		}
		r.proven[site] = true
	case <-time.After(5 * time.Second):
		r.stuck.Add(1)
	}
}

// reset forgets the sites proven so far.
func (r *reentrancy) reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.proven = nil
}

func (r *reentrancy) has(site string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.proven[site]
}

// options are a WithTransportConfig hook that checks for its URL and changes
// its copy of the configuration, and a WithKeyCredentials lookup that checks
// for its ResourceUri and leaves the credentials to the next lookup.
func (r *reentrancy) options() []Option {
	return []Option{
		WithTransportConfig(func(conn *ua.PubSubConnectionDataType, cfg *transport.Config) {
			r.check(cfg.URL)
			conn.Name = "changed"
		}),
		WithKeyCredentials(func(res string) []KeyCredential {
			r.check("credentials:" + res)
			return nil
		}),
	}
}

func (r *reentrancy) start(t *testing.T, cfg *ua.PubSubConfigurationDataType, opts ...Option) *PubSub {
	t.Helper()
	p, err := New(cfg, append(append([]Option{withFakeCodec(), WithRetryInterval(10 * time.Millisecond)}, r.options()...), opts...)...)
	require.NoError(t, err)
	r.rt.Store(p)
	require.NoError(t, p.Start(context.Background()))
	cleanup.Register(t, func() { _ = p.Close() })
	return p
}

// The hooks of the transport configuration run without the lock of the
// runtime wherever a transport opens, with a copy of the configuration of the
// connection: what a hook changes in it stays out of the runtime.
func TestTransportConfigOffLock(t *testing.T) {
	t.Parallel()
	t.Run("connection and addresses", func(t *testing.T) {
		t.Parallel()
		url := memURL(t)
		groupURL, readerURL := url+"-group", url+"-reader"
		g := WriterGroup("wg", 7, 20*time.Millisecond, DataSetWriter("w", 1, "pds"))
		g.TransportSettings = groupAddress(groupURL)
		r := &reentrancy{}
		p := r.start(t, NewConfiguration([]*ua.PublishedDataSetDataType{testPDS("pds")},
			AttachReaderGroups(AttachWriterGroups(memConnection("conn", url, uint16(5)), g),
				ReaderGroup("rg", addressReader("r", readerURL, testMD)))),
			WithDataSource(NewMemoryDataSource()))
		require.Eventually(t, func() bool { return r.has(url) && r.has(groupURL) && r.has(readerURL) }, 10*time.Second, time.Millisecond)
		id := mustID(t, p, KindConnection, Root, "conn")
		waitState(t, p, id, ua.PubSubStateOperational)

		// The sender of an Action to another address.
		p.lock()
		c := p.comps[id].(*connection)
		gen := c.gen
		p.unlock()
		tc, err := p.actionTransport(context.Background(), c, gen, brokerAuth{}, url+"-action")
		require.NoError(t, err)
		require.NotNil(t, tc)
		require.True(t, r.has(url+"-action"))
		require.Zero(t, r.stuck.Load())
		p.lock()
		defer p.unlock()
		require.Equal(t, "conn", c.cfg.Name)
	})
	t.Run("queues", func(t *testing.T) {
		t.Parallel()
		b := newAuthBroker(t)
		b.set("wg", "wg", "own")
		group := JSONWriterGroup("group", 2, 10*time.Millisecond, "", DataSetWriter("shared", 2, "pds"))
		group.TransportSettings = groupQueue("group", "wg")
		ds := NewMemoryDataSource()
		r := &reentrancy{}
		p := r.start(t, NewConfiguration([]*ua.PublishedDataSetDataType{testPDS("pds")},
			AttachWriterGroups(b.connection("c", "conn"), group)), WithDataSource(ds), b.credentials())
		eventuallyState(t, p, KindWriterGroup, "group", ua.PubSubStateOperational)
		require.True(t, r.has("credentials:conn"))
		require.True(t, r.has("credentials:wg"))
		require.Zero(t, r.stuck.Load())
	})
}

// A configuration that cannot be copied opens no transport.
func TestTransportConfigNoCopy(t *testing.T) {
	t.Parallel()
	p, err := New(nil)
	require.NoError(t, err)
	_, err = p.transportConfig(nil, "mem://x", "")
	require.ErrorIs(t, err, errNoConnectionConfig)
	_, err = p.linkConfig(nil, "mem://x", "", brokerAuth{resource: "q"})
	require.ErrorIs(t, err, errNoConnectionConfig)
}

// The answer of the transport of a connection about its address is kept while
// the connection runs and forgotten when it stops.
func TestUnicastStops(t *testing.T) {
	t.Parallel()
	p := startReal(t, NewConfiguration(nil, UDPConnection("uni", fmt.Sprintf("opc.udp://127.0.0.1:%d", freeUDPPort(t)), uint16(2))))
	waitRunning(t, p, "uni")
	id := mustID(t, p, KindConnection, Root, "uni")
	p.lock()
	c := p.comps[id].(*connection)
	require.True(t, c.tcUnicastKnown)
	require.True(t, unicast(c))
	p.unlock()
	require.NoError(t, p.Disable(id))
	p.lock()
	defer p.unlock()
	require.False(t, c.tcUnicastKnown)
}

// unicastConn is a transport that tells whether its address is unicast.
type unicastConn struct {
	transport.Connection
	unicast func() bool
}

func (c unicastConn) Unicast() bool { return c.unicast() }

// transportUnicast asks the transport without the lock of the runtime and
// recovers from its panic, which tells nothing.
func TestTransportUnicast(t *testing.T) {
	t.Parallel()
	p, err := New(nil)
	require.NoError(t, err)
	for _, tc := range []struct {
		name         string
		tc           transport.Connection
		uni, known   bool
		panics, held int32
	}{
		{name: "none", tc: idleConn{}},
		{name: "unicast", tc: unicastConn{unicast: func() bool { return true }}, uni: true, known: true},
		{name: "group", tc: &safeConn{p: p, tc: unicastConn{unicast: func() bool { return false }}}, known: true},
		{name: "panic", tc: unicastConn{unicast: func() bool { panic("bug") }}, panics: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := p.panics.Load()
			var held atomic.Int32
			if u, ok := tc.tc.(unicastConn); ok {
				f := u.unicast
				tc.tc = unicastConn{unicast: func() bool {
					if !p.mu.TryLock() {
						held.Add(1)
					} else {
						p.mu.Unlock()
					}
					return f()
				}}
			}
			uni, known := p.transportUnicast(tc.tc)
			require.Equal(t, tc.uni, uni)
			require.Equal(t, tc.known, known)
			require.Equal(t, uint64(tc.panics), p.panics.Load()-before)
			require.Zero(t, held.Load())
		})
	}
}

// unicast takes what the open transport told, and the configuration without
// one.
func TestUnicastOf(t *testing.T) {
	t.Parallel()
	c := &connection{shared: true}
	require.False(t, unicast(c))
	c.tcUnicast, c.tcUnicastKnown = true, true
	require.True(t, unicast(c))
	c.tcUnicast = false
	require.False(t, unicast(c))
	c.tcUnicastKnown, c.shared = false, false
	require.True(t, unicast(c))
}
