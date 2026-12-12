// SPDX-License-Identifier: MIT

package uacp

import (
	"bytes"
	"log/slog"
	"runtime"
	"testing"

	"github.com/otfabric/go-opcua/internal/callback"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// A Filter that panics or ends its goroutine (runtime.Goexit) refuses the
// connection: it is answered with an Error message and closed, counted in
// Rejected, and its handshake place is free for the next server.
func TestReverseListenerFilterFails(t *testing.T) {
	for _, tt := range []struct {
		name string
		fail func()
		want error
	}{
		{"panic", func() { panic("filter") }, errors.ErrCallbackPanicked},
		{"Goexit", runtime.Goexit, errors.ErrCallbackExited},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var logs bytes.Buffer
			l, addr := testReverseListener(t, &ReverseListenerConfig{
				MaxHandshakes: 1,
				HelloTimeout:  testWait,
				Logger:        slog.New(callback.SyncHandler{Handler: slog.NewTextHandler(&logs, nil)}),
				Filter: func(rhe *ReverseHello) error {
					if rhe.ServerURI == "urn:fail" {
						tt.fail()
					}
					return nil
				},
			})
			for range 2 {
				c := announce(t, addr, "urn:fail", "opc.tcp://server:4840")
				require.Equal(t, ua.StatusBadTCPEndpointURLInvalid, readError(t, c))
				requireClosed(t, c)
			}
			require.EqualValues(t, 2, l.Rejected())
			l.mu.Lock()
			require.ErrorIs(t, l.lastReject, tt.want)
			require.Empty(t, l.handshakes)
			l.mu.Unlock()
			require.Contains(t, logs.String(), "level=ERROR")

			announce(t, addr, "urn:welcome", "opc.tcp://server:4840")
			waitFor(t, func() bool { return l.Pending() == 1 }, "the next server is admitted")
		})
	}
}
