// SPDX-License-Identifier: MIT

package security

import (
	"context"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
)

// TestKeyPusher_DialFails: a Dial that panics or ends its goroutine
// (runtime.Goexit) does not end the pushes to its target: the push is tried
// again after the RetryInterval of the target.
func TestKeyPusher_DialFails(t *testing.T) {
	for _, goexit := range []bool{false, true} {
		r := newPushRig(t, 2)
		var calls atomic.Int32
		r.net.mu.Lock()
		r.net.onDial = func(context.Context) error {
			if calls.Add(1) == 1 {
				if goexit {
					runtime.Goexit()
				}
				panic("dial bug")
			}
			return nil
		}
		r.net.mu.Unlock()
		uri := r.add("a")
		r.connect(uri, "sg")
		// The failed round waits for the RetryInterval.
		r.await("the retry timer", func() bool { return calls.Load() == 1 && r.clk.Pending() == 1 })
		require0(t, len(r.net.pushes()))
		r.clk.Advance(time.Minute)
		got := r.awaitPushes(1, 1)
		if got[0].group != "sg" {
			t.Fatalf("pushed %q", got[0].group)
		}
	}
}

func require0(t *testing.T, n int) {
	t.Helper()
	if n != 0 {
		t.Fatalf("got %d, want 0", n)
	}
}
