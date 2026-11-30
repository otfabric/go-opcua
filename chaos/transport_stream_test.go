// SPDX-License-Identifier: MIT

package chaos

import (
	"fmt"
	"math/rand"
	"sync"
	"testing"
	"time"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// TestChaosTransportStreams runs subscriptions over opc.wss and opc.https, with
// the UA Binary and the UA JSON encoding, through every kind of connection
// fault. The values of a subscription never go backwards, also where the
// Publish requests of a client are on several connections (opc.https), and
// after each fault every subscription reports the last value written.
func TestChaosTransportStreams(t *testing.T) {
	seed := seedFor(t)
	verifyLeaks := leakCheck(t)
	te := newTransportEnv(t, seed, server.EnableUAJSON())
	e := &env{t: t, seed: seed, srv: te.srv}
	e.nsp = e.populate(te.srv)
	w := newWatchdog(t)
	rng := rand.New(rand.NewSource(seed))

	type client struct {
		c      *opcua.Client
		rec    *stateRecorder
		stream *stream
	}
	var clients []*client
	for _, x := range []struct{ scheme, profile string }{
		{"opc.wss", ""},
		{"opc.wss", ua.TransportProfileWSSJSON},
		{"opc.https", ""},
		{"opc.https", ua.TransportProfileHTTPSJSON},
	} {
		name := x.scheme + x.profile
		cl := &client{rec: newStateRecorder(name, true)}
		var err error
		cl.c, err = te.dial(te.url(x.scheme), opcua.TransportProfile(x.profile), opcua.WithConnStateHandler(cl.rec.handle))
		if err != nil {
			t.Fatalf("%s: connect: %v", name, err)
		}
		ctx, cancel := opCtx()
		cl.stream, err = openStreamWith(ctx, e, cl.c, name, 16, faultStreamParams(), 0, 1)
		cancel()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		clients = append(clients, cl)
	}

	// The values change all the time, so that messages are under way when a
	// fault comes.
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		tick := time.NewTicker(2 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-stop:
				return
			case <-tick.C:
				e.bump(0)
			}
		}
	}()

	// marker writes a value of counter 1 and waits until every stream has it.
	marker := func(what string) bool {
		v := e.bump(1)
		for _, cl := range clients {
			if !eventually(settleLimit, func() bool { return cl.stream.lastValue(1) == v }) {
				t.Errorf("%s: stream %s reports %d, want %d (state %v); errors: %s",
					what, cl.stream.name, cl.stream.lastValue(1), v, cl.c.State(), cl.stream.errs.String())
				return false
			}
		}
		return true
	}
	faults := []struct {
		name  string
		apply func(p *testutil.ChaosProxy)
	}{
		{"drop", func(p *testutil.ChaosProxy) { p.DropAll() }},
		{"half-close server", func(p *testutil.ChaosProxy) { p.HalfClose(testutil.ServerToClient) }},
		{"half-close client", func(p *testutil.ChaosProxy) { p.HalfClose(testutil.ClientToServer) }},
		{"truncate a response", func(p *testutil.ChaosProxy) { p.TruncateNext(testutil.ServerToClient, 1+rng.Intn(60)) }},
		{"truncate a request", func(p *testutil.ChaosProxy) { p.TruncateNext(testutil.ClientToServer, 1+rng.Intn(60)) }},
		{"fragment", func(p *testutil.ChaosProxy) { p.SetFragment(5); p.DropAll() }},
		{"stall", func(p *testutil.ChaosProxy) { p.SetStall(dir(rng), true) }},
		{"latency", func(p *testutil.ChaosProxy) { p.SetLatency(5*time.Millisecond, 20*time.Millisecond) }},
		{"refuse", func(p *testutil.ChaosProxy) { p.SetRefuse(true); p.DropAll() }},
		{"swallow", func(p *testutil.ChaosProxy) { p.SetBlackhole(testutil.ServerToClient, true) }},
	}
	ok := marker("before the faults")
	for i := 0; ok && i < len(faults); i++ {
		f := faults[i]
		for _, p := range te.proxy {
			f.apply(p)
		}
		// Values the fault meets.
		for range 20 {
			e.bump(1)
		}
		time.Sleep(time.Duration(50+rng.Intn(200)) * time.Millisecond) // the length of the fault
		for _, p := range te.proxy {
			if f.name == "swallow" || f.name == "stall" {
				// What was swallowed is lost with its connection.
				p.DropAll()
			}
			p.Heal()
		}
		ok = marker(f.name)
	}
	close(stop)
	w.wait("the writer", &wg)
	if ok {
		for i, cl := range clients {
			if err := w.do(fmt.Sprintf("read of client %d", i), func() error { return readCurrentTime(cl.c) }); err != nil {
				t.Errorf("%s: read: %v", cl.stream.name, err)
			}
		}
	}
	for _, cl := range clients {
		closeClient(cl.c, cl.rec)
		cl.stream.close()
		cl.stream.report(t)
		cl.rec.check(t, true)
	}
	w.close()
	_ = te.srv.Close()
	for _, p := range te.proxy {
		p.Close()
	}
	verifyLeaks()
}
