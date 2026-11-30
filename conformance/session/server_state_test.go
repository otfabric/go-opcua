// SPDX-License-Identifier: MIT

package session

import (
	"sync"
	"testing"
	"time"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// TestSession_ServerShutdown: a client that monitors the state of the server
// disconnects from one in Shutdown (OPC 10000-5 §12.6) and is back, in a new
// session, when it runs again, not before the EstimatedReturnTime (§6.3.1).
func TestSession_ServerShutdown(t *testing.T) {
	var mu sync.Mutex
	var states []ua.ServerState
	srv, url := testutil.NewTestServer(t)
	c := newClient(t, url,
		opcua.AutoReconnect(true), opcua.ReconnectInterval(20*time.Millisecond),
		opcua.MonitorServerState(10*time.Millisecond, func(ev opcua.ServerStateEvent) {
			mu.Lock()
			states = append(states, ev.Status.State)
			mu.Unlock()
		}),
		opcua.WaitForEstimatedReturnTime(time.Minute),
	)
	first := c.Session()
	back := time.Now().Add(time.Second)
	srv.SetServerState(server.ServerStateChange{State: ua.ServerStateShutdown, EstimatedReturnTime: back})
	require.Eventually(t, func() bool { return c.State() == opcua.Reconnecting }, 30*time.Second, 5*time.Millisecond)
	srv.SetServerState(server.ServerStateChange{State: ua.ServerStateRunning})
	require.Eventually(t, func() bool { return c.State() == opcua.Connected }, 30*time.Second, 5*time.Millisecond)
	require.False(t, time.Now().Before(back))
	require.NotEqual(t, first.SessionID(), c.Session().SessionID())
	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, ua.ServerStateShutdown, states[0])
}
