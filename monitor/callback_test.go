// SPDX-License-Identifier: MIT

package monitor

import (
	"context"
	"runtime"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/errors"
	"github.com/stretchr/testify/require"
)

// A MsgHandler that panics or ends its goroutine (runtime.Goexit) does not
// stop the delivery: the ErrHandler is told, and the next messages reach the
// handler. Without that the internal channel fills and the publish loop of
// the client waits for it.
func TestPumpHandlerFails(t *testing.T) {
	for _, tt := range []struct {
		name string
		fail func()
		want error
	}{
		{"panic", func() { panic("handler") }, errors.ErrCallbackPanicked},
		{"Goexit", runtime.Goexit, errors.ErrCallbackExited},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s, col := pumpSub(t, 4)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			got := make(chan int32, 8)
			calls := 0
			go s.pump(ctx, nil, func(_ *Subscription, m *DataChangeMessage) {
				calls++ // the handler runs one message after the other
				if calls <= 2 {
					tt.fail()
				}
				got <- m.Value.Value().(int32)
			})
			for range 3 {
				s.internalNotifyCh <- dataChange(7, 1)
			}
			col.wait(t, tt.want)
			select {
			case v := <-got:
				require.Equal(t, int32(1), v)
			case <-time.After(5 * time.Second):
				t.Fatal("no delivery after the handler failed")
			}
			require.EqualValues(t, 1, s.Delivered())
			require.Eventually(t, func() bool {
				col.mu.Lock()
				defer col.mu.Unlock()
				n := 0
				for _, err := range col.errs {
					if errors.Is(err, tt.want) {
						n++
					}
				}
				return n == 2
			}, 5*time.Second, time.Millisecond, "each failure is reported")
		})
	}
}
