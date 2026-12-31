// SPDX-License-Identifier: MIT

package uafx

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/chaoskit"
	"github.com/otfabric/go-opcua/internal/testutil/fxtest"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
	"github.com/otfabric/go-opcua/uafx/fxserver"
)

// TestConnectionLogUnderFaults reads the AutomationComponentLog in pages while
// clients establish and close connections through a proxy that drops their
// connections. Each call carries a SpanContext, which its record names as the
// parent. A reader sees the records in order and none twice; the only error is
// the continuation point of a record the log has deleted. In the end a log that
// deletes nothing has a record of every answered call, and records of calls
// that were made only.
func TestConnectionLogUnderFaults(t *testing.T) {
	// The records grow with the time, and a reader reads all of them in each pass:
	// a longer run is more rounds, each with a log of its own.
	const round = 3 * time.Second
	for end := time.Now().Add(chaoskit.Duration(t, round)); ; {
		// Run returns once the parallel tests of the round have ended.
		t.Run("Round", func(t *testing.T) {
			t.Run("Complete", func(t *testing.T) {
				connectionLogUnderFaults(t, fxserver.LogOptions{MaxRecords: 1 << 20, MaxReturnRecords: 3}, true, round)
			})
			t.Run("Overflow", func(t *testing.T) {
				connectionLogUnderFaults(t, fxserver.LogOptions{MaxRecords: 4, MaxReturnRecords: 1}, false, round)
			})
		})
		if t.Failed() || !time.Now().Before(end) {
			return
		}
	}
}

func connectionLogUnderFaults(t *testing.T, o fxserver.LogOptions, complete bool, faultTime time.Duration) {
	seed := chaoskit.Seed(t)
	rng := rand.New(rand.NewSource(seed))
	e := newConnEnvWith(t, fxserver.ConnectionOptions{Log: &o})
	l := e.conns.Log(e.id(fxtest.ConnCtl))
	require.NotNil(t, l)
	proxy := testutil.NewChaosProxy(t, fmt.Sprintf("localhost:%d", e.srv.Port()), seed)
	wd := chaoskit.NewWatchdog(t)
	defer wd.Close()

	var (
		sink     chaoskit.ErrSink
		stop     atomic.Bool
		wg       sync.WaitGroup
		calls    sync.Map // span id: whether the call was answered
		answered atomic.Int64
	)
	trace := ua.NewGUID("72962B91-FA75-4AE6-8D28-B404DC7DAF63")
	const workers = 3
	// All connect before the first one calls: they have a short RequestTimeout.
	clients := make([]*opcua.Client, workers)
	for i := range clients {
		url := proxy.EndpointURL()
		if i == 0 {
			url = e.url // calls without faults, so that there are many
		}
		clients[i] = client(t, url,
			opcua.AutoReconnect(true),
			opcua.ReconnectInterval(20*time.Millisecond),
			opcua.RequestTimeout(2*time.Second),
		)
	}
	for i, c := range clients {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// call makes a call with a SpanContext of its own.
			call := func(what string, n int, f func(ctx context.Context) error) bool {
				span := uint64(i+1)<<32 | uint64(n)
				calls.Store(span, false)
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				err := wd.Do(what, func() error {
					return f(opcua.WithSpanContext(ctx, &ua.SpanContextDataType{TraceID: trace, SpanID: span}))
				})
				switch {
				case err == nil:
					calls.Store(span, true)
					answered.Add(1)
				case !isFaultError(err) && !errors.Is(err, context.DeadlineExceeded):
					sink.Addf("%s: error not caused by the faults: %v", what, err)
				}
				return err == nil
			}
			for n := 1; !stop.Load(); n += 2 {
				name := fmt.Sprintf("l%d-%d", i, n)
				var res *uafx.EstablishConnectionsResult
				ok := call("establish "+name, n, func(ctx context.Context) (err error) {
					res, err = uafx.EstablishConnections(ctx, c, e.id(fxtest.ConnCtl), e.request(name, uint16(1+(n*workers+i)%0x7000), false))
					return err
				})
				if ok && res.Status == ua.StatusOK {
					ep := res.ConnectionEndpointConfigurationResults[0].ConnectionEndpointID
					ok = call("close "+name, n+1, func(ctx context.Context) error {
						_, _, err := uafx.CloseConnections(ctx, c, e.id(fxtest.ConnCtl), []*ua.NodeID{ep}, true)
						return err
					})
				}
				if !ok {
					time.Sleep(10 * time.Millisecond)
				}
			}
		}()
	}

	// The readers, on connections of their own.
	var passes, overflows atomic.Int64
	for i := range 2 {
		c := client(t, e.url)
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				var recs []*ua.LogRecord
				ctx, cancel := chaoskit.OpCtx()
				err := wd.Do(fmt.Sprintf("reader %d", i), func() (err error) {
					recs, err = uafx.ReadLog(ctx, c, l.Node(), uafx.GetRecordsRequest{RequestMask: ^ua.LogRecordMask(0)})
					return err
				})
				cancel()
				switch {
				case err == nil:
					passes.Add(1)
				case errors.Is(err, ua.StatusBadContinuationPointInvalid) && !complete:
					overflows.Add(1)
				default:
					sink.Addf("reader %d: %v", i, err)
					return
				}
				if msg := checkRecords(recs); msg != "" {
					sink.Addf("reader %d: %s", i, msg)
					return
				}
			}
		}()
	}

	faults := []func(){
		proxy.DropAll,
		func() { proxy.HalfClose(testutil.Direction(rng.Intn(2))) },
		func() { proxy.TruncateNext(testutil.Direction(rng.Intn(2)), 1+rng.Intn(4096)) },
	}
	end := time.Now().Add(faultTime)
	for time.Now().Before(end) {
		faults[rng.Intn(len(faults))]()
		time.Sleep(time.Duration(150+rng.Intn(300)) * time.Millisecond)
	}
	proxy.Heal()
	stop.Store(true)
	wd.Wait("the clients", &wg)
	t.Logf("%d calls answered, %d passes of the readers, %d overtaken by the log", answered.Load(), passes.Load(), overflows.Load())
	sink.Report(t)
	require.Positive(t, answered.Load())
	require.Positive(t, passes.Load()+overflows.Load())

	ctx, cancel := chaoskit.OpCtx()
	defer cancel()
	recs, err := uafx.ReadLog(ctx, client(t, e.url), l.Node(), uafx.GetRecordsRequest{RequestMask: ^ua.LogRecordMask(0)})
	require.NoError(t, err)
	require.Empty(t, checkRecords(recs))
	if !complete {
		require.LessOrEqual(t, len(recs), int(o.MaxRecords))
		return
	}
	found := map[uint64]int{}
	for _, r := range recs {
		require.NotNil(t, r.TraceContext)
		span := r.TraceContext.ParentSpanID
		_, made := calls.Load(span)
		require.True(t, made, "a record of a call that was not made: %v", r)
		found[span]++
	}
	calls.Range(func(span, ok any) bool {
		n := found[span.(uint64)]
		if ok.(bool) && n == 0 {
			t.Errorf("call %x was answered and has no record", span)
		}
		if n > 1 {
			t.Errorf("call %x has %d records", span, n)
		}
		return true
	})
}

// checkRecords returns what is wrong with the records of a pass: they are in
// chronological order (OPC 10000-26 §5.3), each a span of its own.
func checkRecords(recs []*ua.LogRecord) string {
	spans := map[uint64]bool{}
	for i, r := range recs {
		if i > 0 && r.Time.Before(recs[i-1].Time) {
			return fmt.Sprintf("record %d of %v after one of %v", i, r.Time, recs[i-1].Time)
		}
		if r.TraceContext == nil || r.TraceContext.SpanID == 0 {
			continue
		}
		if spans[r.TraceContext.SpanID] {
			return fmt.Sprintf("record %d returned twice: %s", i, r.Message.Text)
		}
		spans[r.TraceContext.SpanID] = true
	}
	return ""
}
