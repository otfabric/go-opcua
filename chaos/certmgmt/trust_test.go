// SPDX-License-Identifier: MIT

package certmgmt

import (
	"context"
	"crypto/x509"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testhook"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/chaoskit"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// trustEnv is a server behind a chaos proxy, with a Variable, whose
// certificate and whose clients' certificates are those of a CA.
type trustEnv struct {
	ca, serverID *testpki.Identity
	srv          *server.Server
	ns           *server.NodeNameSpace
	node         *server.Node
	proxy        *testutil.ChaosProxy
	ep           *ua.EndpointDescription
	direct       string
}

func newTrustEnv(t *testing.T, seed int64, opts func(e *trustEnv) []server.Option) *trustEnv {
	t.Helper()
	e := &trustEnv{}
	var err error
	e.ca, err = testpki.NewCA(testpki.CurveP256, "trust CA")
	require.NoError(t, err)
	e.serverID = e.issue(t, "trust server", testpki.ServerAppURI)
	e.proxy = testutil.NewChaosProxy(t, "", seed)
	all := []server.Option{
		server.EndPoint("localhost", e.proxy.Port()),
		server.ListenOn("localhost:0"),
		server.ApplicationIdentity(e.serverID.Cert, e.serverID.Key),
		server.EnableSecurity(ua.SecurityPolicyURIECCNistP256, ua.MessageSecurityModeSignAndEncrypt),
		server.EnableAuthMode(ua.UserTokenTypeAnonymous),
		server.SetLogger(chaoskit.Logger()),
	}
	if opts != nil {
		all = append(all, opts(e)...)
	}
	e.srv, err = server.New(all...)
	require.NoError(t, err)
	e.ns = server.NewNodeNameSpace(e.srv, "urn:chaos:certmgmt:trust")
	e.node = e.ns.AddNewVariableStringNode("value", int64(1))
	require.NoError(t, e.srv.Start(context.Background()))
	cleanup.Register(t, func() { _ = e.srv.Close() })
	e.direct = fmt.Sprintf("opc.tcp://localhost:%d", e.srv.Port())
	e.proxy.SetBackend(fmt.Sprintf("localhost:%d", e.srv.Port()))
	ctx, cancel := chaoskit.OpCtx()
	defer cancel()
	eps, err := opcua.GetEndpoints(ctx, e.direct)
	require.NoError(t, err)
	e.ep, err = opcua.SelectEndpoint(eps, ua.SecurityPolicyURIECCNistP256, ua.MessageSecurityModeSignAndEncrypt, e.serverID.Cert)
	require.NoError(t, err)
	return e
}

func (e *trustEnv) issue(t *testing.T, cn, uri string) *testpki.Identity {
	t.Helper()
	x, err := testpki.NewIdentity(testpki.CurveP256, cn, uri, e.ca.X509, e.ca.Key)
	require.NoError(t, err)
	return x
}

// list is a trust list with the CA, which revokes the certificates.
func (e *trustEnv) list(t *testing.T, revoked ...*testpki.Identity) *ua.TrustListDataType {
	t.Helper()
	l := &ua.TrustListDataType{SpecifiedLists: uint32(ua.TrustListMasksAll), TrustedCertificates: [][]byte{e.ca.Cert}}
	certs := make([]*x509.Certificate, len(revoked))
	for i, r := range revoked {
		certs[i] = r.X509
	}
	crl, err := testpki.NewCRL(e.ca.X509, e.ca.Key, nil, certs...)
	require.NoError(t, err)
	l.TrustedCrls = [][]byte{crl}
	return l
}

func (e *trustEnv) dial(t *testing.T, url string, x *testpki.Identity, opts ...opcua.Option) (*opcua.Client, error) {
	t.Helper()
	c, err := opcua.NewClient(url, append([]opcua.Option{
		opcua.SecurityFromEndpoint(e.ep, ua.UserTokenTypeAnonymous),
		opcua.Certificate(x.Cert), opcua.PrivateKeySigner(x.Key),
		opcua.TrustedCertificates(e.serverID.X509),
		opcua.DialTimeout(30 * time.Second), opcua.RequestTimeout(30 * time.Second),
		opcua.AutoReconnect(false),
	}, opts...)...)
	require.NoError(t, err)
	cleanup.Register(t, func() { chaoskit.CloseClient(c, nil) })
	ctx, cancel := chaoskit.OpCtx()
	defer cancel()
	return c, c.Connect(ctx)
}

func (e *trustEnv) write(v int64) {
	_ = e.ns.SetAttribute(e.node.ID(), ua.AttributeIDValue, server.DataValueFromValue(v))
}

func readValue(c *opcua.Client, n *ua.NodeID) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	dv, err := c.ReadValue(ctx, n)
	if err == nil && dv.Status != ua.StatusOK {
		err = dv.Status
	}
	return err
}

// follower is a subscription on the Variable of e; last is the last value.
type follower struct {
	c    *opcua.Client
	last atomic.Int64
}

func (e *trustEnv) follow(t *testing.T, c *opcua.Client, sink *chaoskit.ErrSink, wg *sync.WaitGroup, stop <-chan struct{}) *follower {
	t.Helper()
	f := &follower{c: c}
	ctx, cancel := chaoskit.OpCtx()
	defer cancel()
	ch := make(chan *opcua.PublishNotificationData, 16)
	sub, err := c.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: 20 * time.Millisecond, LifetimeCount: 3000, MaxKeepAliveCount: 10}, ch)
	require.NoError(t, err)
	wg.Go(func() {
		for {
			select {
			case <-stop:
				return
			case n := <-ch:
				dc, ok := n.Value.(*ua.DataChangeNotification)
				if !ok {
					continue
				}
				for _, mi := range dc.MonitoredItems {
					v, _ := mi.Value.Value.Value().(int64)
					if v < f.last.Load() {
						sink.Addf("notified of %d after %d", v, f.last.Load())
					}
					f.last.Store(v)
				}
			}
		}
	})
	res, err := sub.Monitor(ctx, ua.TimestampsToReturnBoth, opcua.NewMonitoredItemCreateRequestWithDefaults(e.node.ID(), ua.AttributeIDValue, 1))
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, res.Results[0].StatusCode)
	return f
}

// TestServerTrustListChangesUnderLoad revokes one of two kinds of clients with
// Server.SetClientTrustList and trusts it again, over and over, while the
// clients read, have subscriptions and reconnect, and the connections of those
// it revokes are dropped. "When the TrustList changes the Server shall
// re-evaluate the Certificate associated with any open Sessions and
// SecureChannels" (OPC 10000-12 §7.8.2.5): the revoked clients are out, and
// come back with their subscriptions once they are trusted; the others do not
// notice.
func TestServerTrustListChangesUnderLoad(t *testing.T) {
	verifyLeaks := chaoskit.LeakCheck(t)
	seed := chaoskit.Seed(t)
	var good *ua.TrustListDataType
	e := newTrustEnv(t, seed, func(e *trustEnv) []server.Option {
		good = e.list(t)
		return []server.Option{server.WithClientTrustList(good)}
	})
	keptID := e.issue(t, "kept client", testpki.ClientAppURI)
	victimID := e.issue(t, "victim client", testpki.ClientAppURI)
	revoked := e.list(t, victimID)
	wd := chaoskit.NewWatchdog(t)
	var sink chaoskit.ErrSink
	var wg sync.WaitGroup
	stop := make(chan struct{})
	var epoch, reads atomic.Int64 // odd: the victims are out

	var kept, victims []*follower
	for range 2 {
		c, err := e.dial(t, e.direct, keptID)
		require.NoError(t, err)
		kept = append(kept, e.follow(t, c, &sink, &wg, stop))
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				if err := wd.Do("read of a kept client", func() error { return readValue(c, e.node.ID()) }); err != nil {
					sink.Addf("a client the list trusts: %v", err)
					return
				}
				reads.Add(1)
			}
		})
	}
	for range 3 {
		c, err := e.dial(t, e.proxy.EndpointURL(), victimID, opcua.AutoReconnect(true), opcua.ReconnectInterval(20*time.Millisecond), opcua.RequestTimeout(5*time.Second))
		require.NoError(t, err)
		victims = append(victims, e.follow(t, c, &sink, &wg, stop))
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				before := epoch.Load()
				err := wd.Do("read of a victim", func() error { return readValue(c, e.node.ID()) })
				if err == nil && before%2 == 1 && epoch.Load() == before {
					sink.Addf("a revoked client reads")
				}
				if err != nil {
					time.Sleep(5 * time.Millisecond) // not connected
				}
			}
		})
	}
	sessions := map[*follower]*opcua.Session{}
	for _, f := range kept {
		sessions[f] = f.c.Session()
	}
	until := func(what string, cond func() bool) {
		t.Helper()
		ok := chaoskit.Eventually(chaoskit.SettleLimit, func() bool { return cond() || sink.Len() > 0 })
		if !ok || sink.Len() > 0 {
			close(stop)
			wd.Wait("the clients", &wg)
			sink.Report(t)
			t.Fatalf("%s: %t", what, ok)
		}
	}
	all := func(fs []*follower, cond func(f *follower) bool) func() bool {
		return func() bool {
			for _, f := range fs {
				if !cond(f) {
					return false
				}
			}
			return true
		}
	}
	has := func(v int64) func(f *follower) bool { return func(f *follower) bool { return f.last.Load() == v } }

	v := int64(1)
	for r := range 6 {
		until(fmt.Sprintf("round %d: all subscriptions report", r), func() bool { return all(kept, has(v))() && all(victims, has(v))() })
		if r%2 == 1 {
			// The change meets a client that is reconnecting.
			e.proxy.DropAll()
		}
		require.NoError(t, e.srv.SetClientTrustList(revoked))
		until(fmt.Sprintf("round %d: the victims are out", r), all(victims, func(f *follower) bool { return f.c.State() != opcua.Connected }))
		epoch.Add(1)
		// No other way in either, and nothing arrives.
		if c, err := e.dial(t, e.direct, victimID); err == nil {
			t.Errorf("round %d: a new client with the revoked certificate connects", r)
			chaoskit.CloseClient(c, nil)
		} else if !certRejection(err) {
			t.Errorf("round %d: %v", r, err)
		}
		v++
		e.write(v)
		from := reads.Load()
		until(fmt.Sprintf("round %d: the kept clients report", r), func() bool { return all(kept, has(v))() && reads.Load() > from+10 })
		until(fmt.Sprintf("round %d: no channel of a victim", r), func() bool { return testhook.ServerResourcesOf(e.srv).Channels <= len(kept) })
		for _, f := range victims {
			if f.last.Load() == v {
				t.Errorf("round %d: a revoked client is notified", r)
			}
		}
		epoch.Add(1)
		require.NoError(t, e.srv.SetClientTrustList(good))
		until(fmt.Sprintf("round %d: the victims are back", r), all(victims, func(f *follower) bool { return f.c.State() == opcua.Connected }))
	}
	until("the last value", func() bool { return all(kept, has(v))() && all(victims, has(v))() })
	close(stop)
	wd.Wait("the clients", &wg)
	sink.Report(t)
	for f, s := range sessions {
		require.Same(t, s, f.c.Session(), "a kept client had to create a new session")
		chaoskit.CloseClient(f.c, nil)
	}
	for _, f := range victims {
		chaoskit.CloseClient(f.c, nil)
	}
	wd.Close()
	require.True(t, chaoskit.Eventually(chaoskit.SettleLimit, func() bool { return testhook.ServerResourcesOf(e.srv).Channels == 0 }))
	_ = e.srv.Close()
	e.proxy.Close()
	verifyLeaks()
}

// TestClientTrustListChangesUnderFaults replaces the trust list of clients with
// one that revokes the server and back, while they read, subscribe and
// reconnect through a proxy that drops and stalls their connections. Once
// Client.SetTrustList returned, a request succeeds only if the list accepts
// the server ("ApplicationInstanceCertificates verification shall be executed
// every time the SecurityToken is renewed for a SecureChannel", OPC 10000-4
// §6.1.7: the client checks its open channel at once); a list that accepts it
// again brings the client and its subscription back.
func TestClientTrustListChangesUnderFaults(t *testing.T) {
	verifyLeaks := chaoskit.LeakCheck(t)
	seed := chaoskit.Seed(t)
	// The server trusts the CA that issues the clients (OPC 10000-4 §6.1.3);
	// what changes here is the trust list of the clients.
	e := newTrustEnv(t, seed, func(e *trustEnv) []server.Option {
		return []server.Option{server.WithClientTrustList(e.list(t))}
	})
	good, revoked := e.list(t), e.list(t, e.serverID)
	clientID := e.issue(t, "client", testpki.ClientAppURI)
	wd := chaoskit.NewWatchdog(t)
	var sink chaoskit.ErrSink
	var wg sync.WaitGroup
	stop := make(chan struct{})

	type worker struct {
		*follower
		epoch atomic.Int64 // odd: the list revokes the server
		reads atomic.Int64
	}
	var workers []*worker
	for range 4 {
		c, err := e.dial(t, e.proxy.EndpointURL(), clientID, opcua.TrustList(good), opcua.AutoReconnect(true),
			opcua.ReconnectInterval(20*time.Millisecond), opcua.RequestTimeout(5*time.Second))
		require.NoError(t, err)
		w := &worker{follower: e.follow(t, c, &sink, &wg, stop)}
		workers = append(workers, w)
		for range 2 {
			wg.Go(func() {
				for {
					select {
					case <-stop:
						return
					default:
					}
					before := w.epoch.Load()
					err := wd.Do("read", func() error { return readValue(c, ua.NewNumericNodeID(0, id.ServerServerStatusState)) })
					if err != nil {
						time.Sleep(5 * time.Millisecond) // not connected
						continue
					}
					w.reads.Add(1)
					if before%2 == 1 && w.epoch.Load() == before {
						sink.Addf("a client reads from a server that its trust list revokes")
					}
				}
			})
		}
	}
	faults := []func(){
		e.proxy.DropAll,
		func() { e.proxy.HalfClose(testutil.ServerToClient) },
		func() { e.proxy.SetFragment(7) },
		func() { e.proxy.SetStall(testutil.ClientToServer, true); e.proxy.DropAll() },
		func() { e.proxy.SetLatency(5*time.Millisecond, 5*time.Millisecond); e.proxy.DropAll() },
	}
	v := int64(1)
	var changes sync.WaitGroup
	for r := range 2 * len(faults) {
		// The lists change on all clients at once, beside the fault.
		for _, w := range workers {
			changes.Go(func() {
				if err := w.c.SetTrustList(revoked); err != nil {
					sink.Addf("SetTrustList: %v", err)
				}
				w.epoch.Add(1)
			})
		}
		changes.Go(faults[r%len(faults)])
		wd.Wait("the changes", &changes)
		e.proxy.Heal()
		for _, w := range workers {
			if !chaoskit.Eventually(chaoskit.SettleLimit, func() bool { return w.c.State() != opcua.Connected }) {
				sink.Addf("round %d: a client stays connected to a revoked server", r)
			}
		}
		v++
		e.write(v)
		for i, w := range workers {
			changes.Go(func() {
				if i%2 == 0 {
					faults[0]()
				}
				w.epoch.Add(1)
				if err := w.c.SetTrustList(good); err != nil {
					sink.Addf("SetTrustList: %v", err)
				}
			})
		}
		wd.Wait("the changes", &changes)
		for i, w := range workers {
			from := w.reads.Load()
			if !chaoskit.Eventually(chaoskit.SettleLimit, func() bool { return w.last.Load() == v && w.reads.Load() > from }) {
				sink.Addf("round %d: client %d does not recover: state %v, last value %d of %d", r, i, w.c.State(), w.last.Load(), v)
			}
		}
		if sink.Len() > 0 {
			break
		}
	}
	close(stop)
	wd.Wait("the clients", &wg)
	sink.Report(t)
	for _, w := range workers {
		chaoskit.CloseClient(w.c, nil)
	}
	wd.Close()
	_ = e.srv.Close()
	e.proxy.Close()
	verifyLeaks()
}
