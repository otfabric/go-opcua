// SPDX-License-Identifier: MIT

package session

import (
	"context"
	"errors"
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
	"github.com/otfabric/go-opcua/internal/testutil/conformkit"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// TestSerialMethodsUnderFaults calls serial Methods, Writes and slow parallel
// Methods from many sessions while the connections are dropped with calls
// waiting and running. One call of a serial Method runs at a time
// (Server.RegisterSerialMethod): another one is refused with
// Bad_TooManyOperations while it does. The sessions it does not serve are
// held up neither by the slow Methods nor by the clients that went away.
func TestSerialMethodsUnderFaults(t *testing.T) {
	seed := chaoskit.Seed(t)
	var (
		ns      *server.NodeNameSpace
		counter *server.Node
		sink    chaoskit.ErrSink
		// inside and done are guarded by the reservation of each Method
		// alone: the race detector reports two handlers of one Method at
		// once.
		inside, done [2]int
		handled      atomic.Int64
		refused      atomic.Int64
		blocked      atomic.Int64
	)
	release := make(chan struct{})
	method := func(srv *server.Server, name string, register func(objectID, methodID *ua.NodeID, h server.MethodHandler), h server.MethodHandler) {
		n := server.NewFolderNode(ua.NewStringNodeID(ns.ID(), name), name)
		n.SetNodeClass(ua.NodeClassMethod)
		ns.AddNode(n)
		ns.Objects().AddRef(n, id.HasComponent, true)
		register(ns.Objects().ID(), n.ID(), h)
	}
	srv, url := conformkit.NewServerPrepared(t, func(srv *server.Server) {
		ns = server.NewNodeNameSpace(srv, "urn:chaos:session:serial")
		counter = ns.AddNewVariableStringNode("counter", int64(0))
		serial := func(i int) server.MethodHandler {
			return func(context.Context, *ua.NodeID, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
				if inside[i]++; inside[i] != 1 {
					sink.Addf("%d handlers of serial%d at once", inside[i], i+1)
				}
				for range 50 {
					_ = counter.Value() // the Writes go on meanwhile
				}
				done[i]++
				inside[i]--
				handled.Add(1)
				return nil, ua.StatusOK
			}
		}
		method(srv, "serial1", srv.RegisterSerialMethod, serial(0))
		method(srv, "serial2", srv.RegisterSerialMethod, serial(1))
		method(srv, "slow", srv.RegisterMethod, func(ctx context.Context, _, _ *ua.NodeID, _ []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
			blocked.Add(1)
			defer blocked.Add(-1)
			select {
			case <-release:
			case <-ctx.Done(): // the server closes
			}
			return nil, ua.StatusOK
		})
	})
	proxy := testutil.NewChaosProxy(t, fmt.Sprintf("localhost:%d", srv.Port()), seed)
	wd := chaoskit.NewWatchdog(t)
	defer wd.Close()

	call := func(c *opcua.Client, name string) error {
		ctx, cancel := chaoskit.OpCtx()
		defer cancel()
		res, err := c.CallMethod(ctx, ns.Objects().ID(), ua.NewStringNodeID(ns.ID(), name))
		if err != nil {
			return err
		}
		if res.StatusCode != ua.StatusOK {
			return res.StatusCode
		}
		return nil
	}

	// The sessions that wait for a slow Method all the time, and whose
	// connections are lost while they do.
	const slow = 3
	var slowWG sync.WaitGroup
	for range slow {
		c := conformkit.NewClient(t, url, opcua.RequestTimeout(3*time.Minute))
		slowWG.Go(func() {
			if err := wd.Do("slow", func() error { return call(c, "slow") }); err != nil {
				sink.Addf("the slow Method: %v", err)
			}
		})
	}
	lost := conformkit.NewClient(t, proxy.EndpointURL())
	slowWG.Go(func() { _ = call(lost, "slow") })
	require.True(t, chaoskit.Eventually(chaoskit.SettleLimit, func() bool { return blocked.Load() == slow+1 }), "the slow Methods run")

	// The workers: some through the proxy, whose errors are those of the
	// faults, some beside it, which have none.
	var wg sync.WaitGroup
	stop := make(chan struct{})
	var written atomic.Int64
	direct, proxied := make([]atomic.Int64, 3), make([]atomic.Int64, 3)
	worker := func(c *opcua.Client, faults bool, ok *atomic.Int64, i int) {
		defer wg.Done()
		for n := 0; ; n++ {
			select {
			case <-stop:
				return
			default:
			}
			err := wd.Do("worker", func() error {
				if (n+i)%3 != 0 {
					return call(c, []string{"serial1", "serial2"}[(n+i)%2])
				}
				ctx, cancel := chaoskit.OpCtx()
				defer cancel()
				st, err := c.WriteNodeValue(ctx, counter.ID(), written.Add(1))
				if err == nil && st != ua.StatusOK {
					err = st
				}
				return err
			})
			switch {
			case err == nil:
				ok.Add(1)
			case errors.Is(err, ua.StatusBadTooManyOperations):
				// The other call of the Method runs.
				refused.Add(1)
				ok.Add(1)
			case !faults || !chaoskit.IsConnectionError(err):
				sink.Addf("worker %d (faults: %t): %v", i, faults, err)
				return
			}
		}
	}
	for i := range direct {
		wg.Add(2)
		go worker(conformkit.NewClient(t, url), false, &direct[i], i)
		go worker(conformkit.NewClient(t, proxy.EndpointURL(), opcua.AutoReconnect(true),
			opcua.ReconnectInterval(10*time.Millisecond), opcua.RequestTimeout(10*time.Second)), true, &proxied[i], i)
	}

	// The faults. Each follows on the progress of every worker, those of the
	// proxy after they reconnected.
	progress := func(what string) {
		t.Helper()
		var from [6]int64
		for i := range direct {
			from[i], from[3+i] = direct[i].Load(), proxied[i].Load()
		}
		if !chaoskit.Eventually(chaoskit.SettleLimit, func() bool {
			for i := range direct {
				if direct[i].Load() < from[i]+4 || proxied[i].Load() < from[3+i]+4 {
					return sink.Len() > 0
				}
			}
			return true
		}) {
			t.Errorf("%s: the sessions are not served", what)
		}
	}
	progress("before the faults")
	for i := range 10 {
		if sink.Len() > 0 || t.Failed() {
			break
		}
		proxy.DropAll()
		progress(fmt.Sprintf("fault %d", i))
	}
	close(stop)
	wd.Wait("the workers", &wg)
	close(release)
	wd.Wait("the slow Methods", &slowWG)
	sink.Report(t)

	require.True(t, chaoskit.Eventually(chaoskit.SettleLimit, func() bool { return testhook.ServerRequestsOf(srv) == 0 && blocked.Load() == 0 }), "requests are left")
	// A serial call sees what those before it left.
	require.NoError(t, call(conformkit.NewClient(t, url), "serial1"))
	require.Equal(t, handled.Load(), int64(done[0]+done[1]))
	require.Equal(t, [2]int{}, inside)
	t.Logf("serial calls %d, refused while another ran %d", handled.Load(), refused.Load())
}
