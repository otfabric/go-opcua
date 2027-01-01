// SPDX-License-Identifier: MIT

package chaos

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/ua"
)

// usage is what the process holds: live heap after a collection, goroutines
// of this module, and open files where the platform lists them (else 0).
type usage struct {
	heap       uint64
	goroutines int
	files      int
}

func measureUsage() usage {
	// The second collection frees what the finalizers and the sync.Pool
	// victims of the first one kept.
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	files, _ := os.ReadDir("/dev/fd")
	return usage{heap: m.HeapAlloc, goroutines: len(moduleGoroutines()), files: len(files)}
}

func (u usage) String() string {
	return fmt.Sprintf("heap %d KiB, %d goroutines, %d files", u.heap>>10, u.goroutines, u.files)
}

// soakRound is the life of one client: it connects, reads, writes, browses,
// calls a Method, subscribes, sees a change and leaves. It uses no helper that
// registers a cleanup: that would keep every client until the test ends.
func soakRound(e *env) (err error) {
	c, err := opcua.NewClient(e.url(), e.clientOptions(nil)...)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), opLimit)
	defer cancel()
	defer func() {
		if cErr := c.Close(ctx); err == nil && cErr != nil {
			err = fmt.Errorf("close: %w", cErr)
		}
	}()
	if err := c.Connect(ctx); err != nil {
		return fmt.Errorf("connect: %w", err)
	}
	if _, err := c.ReadValue(ctx, e.blobID()); err != nil {
		return fmt.Errorf("read: %w", err)
	}
	if refs, err := c.BrowseAll(ctx, e.folderID()); err != nil || countLeaves(refs) != numBrowse {
		return fmt.Errorf("browse: %d leaves, %w", countLeaves(refs), err)
	}
	if res, err := c.CallMethod(ctx, e.objectsID(), e.methodID(), int32(7)); err != nil || res.StatusCode != ua.StatusOK {
		return fmt.Errorf("call: %+v, %w", res, err)
	}
	ch := make(chan *opcua.PublishNotificationData, 16)
	sub, err := c.Subscribe(ctx, streamParams(), ch)
	if err != nil {
		return fmt.Errorf("subscribe: %w", err)
	}
	if res, err := sub.Monitor(ctx, ua.TimestampsToReturnBoth,
		opcua.NewMonitoredItemCreateRequestWithDefaults(e.scratchID(1), ua.AttributeIDValue, 1)); err != nil || res.Results[0].StatusCode != ua.StatusOK {
		return fmt.Errorf("monitor: %+v, %w", res, err)
	}
	if sc, err := c.WriteNodeValue(ctx, e.scratchID(1), int32(time.Now().UnixNano())); err != nil || sc != ua.StatusOK {
		return fmt.Errorf("write: %v, %w", sc, err)
	}
	select {
	case n := <-ch:
		if n.Error != nil {
			return fmt.Errorf("notification: %w", n.Error)
		}
	case <-ctx.Done():
		return fmt.Errorf("no notification: %w", ctx.Err())
	}
	return nil
}

// TestSoakClientTurnover lets clients come and go for CHAOS_DURATION beside
// one that stays subscribed, and compares what the process holds after a
// quarter of the time with what it holds at the end: memory, goroutines and
// files do not grow with the number of clients served. The scheduled soak
// (.github/workflows/soak.yml) runs it for long enough to see a slow leak.
//
// It does not run in parallel with other tests: it measures the process.
func TestSoakClientTurnover(t *testing.T) {
	const (
		// maxGrowth allows for caches and pools that still fill.
		maxGrowth = 4 << 20
		// settled are goroutines and files of the connection that is just
		// going away.
		settled = 8
	)
	d := chaosDuration(t)
	verify := leakCheck(t)
	e := newDirectEnv(t, seedFor(t))

	stay := e.connect(nil)
	st, err := openStream(context.Background(), e, stay, "stay", 16, false, 0)
	if err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	run := func(until time.Duration) (rounds int) {
		for time.Since(start) < until || rounds < 5 {
			if err := soakRound(e); err != nil {
				t.Fatalf("round %d: %v", rounds, err)
			}
			e.bump(0)
			rounds++
		}
		return rounds
	}
	drained := func() bool {
		r := e.resources()
		return r.Channels == 1 && r.Sessions == 1 && r.Subscriptions == 1
	}
	measure := func() usage {
		if !eventually(settleLimit, drained) {
			t.Fatalf("the server did not release the clients: %+v", e.resources())
		}
		var u usage
		best := measureUsage()
		for range 3 { // The least of a few: the stream goes on meanwhile.
			if u = measureUsage(); u.heap < best.heap {
				best.heap = u.heap
			}
			best.goroutines, best.files = min(best.goroutines, u.goroutines), min(best.files, u.files)
		}
		return best
	}

	warm := run(d / 4)
	before := measure()
	rounds := run(d)
	after := measure()
	t.Logf("%d clients: %v; %d more: %v", warm, before, rounds, after)
	if after.heap > before.heap+maxGrowth {
		t.Errorf("the heap grew by %d KiB over %d clients", (after.heap-before.heap)>>10, rounds)
	}
	if after.goroutines > before.goroutines+settled {
		t.Errorf("%d goroutines, %d before", after.goroutines, before.goroutines)
	}
	if after.files > before.files+settled {
		t.Errorf("%d open files, %d before", after.files, before.files)
	}

	st.close()
	st.report(t)
	closeClient(stay, nil)
	e.requireServerDrained(settleLimit)
	e.stopServer()
	verify()
}
