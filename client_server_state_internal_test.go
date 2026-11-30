// SPDX-License-Identifier: MIT

package opcua

import (
	"context"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

func TestMonitorServerStateOption(t *testing.T) {
	t.Parallel()
	cfg, err := ApplyConfig()
	require.NoError(t, err)
	require.Zero(t, cfg.serverStateInterval, "off by default")

	cfg, err = ApplyConfig(MonitorServerState(0, nil))
	require.NoError(t, err)
	require.Equal(t, DefaultServerStateInterval, cfg.serverStateInterval)

	cfg, err = ApplyConfig(MonitorServerState(time.Minute, func(ServerStateEvent) {}))
	require.NoError(t, err)
	require.Equal(t, time.Minute, cfg.serverStateInterval)
	require.NotNil(t, cfg.serverStateFunc)

	_, err = ApplyConfig(MonitorServerState(-1, nil))
	require.ErrorContains(t, err, "MonitorServerState: negative interval -1ns")
}

func shutdownEvent(seconds uint32) ServerStateEvent {
	return ServerStateEvent{Status: &ua.ServerStatusDataType{State: ua.ServerStateShutdown, SecondsTillShutdown: seconds}}
}

// TestReconnectPause: the reconnect waits for the end of the shutdown and
// then less and less often.
func TestReconnectPause(t *testing.T) {
	t.Parallel()
	var p reconnectPause
	require.False(t, p.active())

	for _, tc := range []struct {
		name           string
		seconds        uint32
		interval, want time.Duration
	}{
		{"at least the reconnect interval", 0, 5 * time.Second, 5 * time.Second},
		{"or the shortest one", 0, 0, minSlowRetry},
		{"until the server has shut down", 60, 5 * time.Second, time.Minute},
		{"bounded", 1 << 31, time.Second, maxShutdownWait},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var p reconnectPause
			start := time.Now()
			p.shutdown(shutdownEvent(tc.seconds), tc.interval)
			require.True(t, p.active())
			require.WithinDuration(t, start.Add(tc.want), p.until, 5*time.Second)
			require.False(t, p.until.Before(start.Add(tc.want)))
		})
	}

	p.shutdown(shutdownEvent(0), 10*time.Second)
	require.Equal(t, 20*time.Second, p.next())
	require.Equal(t, maxFullDelay, p.next())
	require.Equal(t, maxFullDelay, p.next())

	p.shutdown(shutdownEvent(0), time.Hour)
	require.Equal(t, time.Hour, p.next(), "never below the reconnect interval")

	c, err := NewClient("opc.tcp://example.com:4840", InsecureNoSecurity(), ReconnectInterval(time.Minute))
	require.NoError(t, err)
	require.Equal(t, time.Minute, c.retryInterval())
	c.pause.delay = 2 * time.Minute
	require.Equal(t, 2*time.Minute, c.retryInterval())
}

func TestStructureOf(t *testing.T) {
	t.Parallel()
	dv := func(v any) *ua.DataValue { return &ua.DataValue{Value: ua.MustVariant(v)} }
	st := &ua.ServerStatusDataType{State: ua.ServerStateTest}
	got, ok := structureOf[ua.ServerStatusDataType](dv(ua.NewExtensionObject(st)))
	require.True(t, ok)
	require.Equal(t, st, got)

	for name, v := range map[string]*ua.DataValue{
		"no value":          {},
		"nil":               nil,
		"bad":               {Status: ua.StatusBadUserAccessDenied, Value: ua.MustVariant(ua.NewExtensionObject(st))},
		"no structure":      dv(int32(1)),
		"another structure": dv(ua.NewExtensionObject(&ua.BuildInfo{})),
	} {
		_, ok := structureOf[ua.ServerStatusDataType](v)
		require.False(t, ok, name)
	}
}

// TestServerStateOfLeftSession: a state read in a session the client has left
// changes nothing, and neither does leaving a server without a session.
func TestServerStateOfLeftSession(t *testing.T) {
	t.Parallel()
	c, err := NewClient("opc.tcp://example.com:4840", InsecureNoSecurity(), MonitorServerState(time.Second, func(ServerStateEvent) {
		t.Error("the handler was called")
	}))
	require.NoError(t, err)
	ctx := context.Background()
	c.atomicState.Store(Connected)
	c.setSession(keepAliveTestSession(time.Minute))
	c.serverStateChanged(ctx, serverStateRead{session: keepAliveTestSession(time.Minute), event: shutdownEvent(0)})
	require.Equal(t, ua.ServerStateRunning, c.serverState)
	require.False(t, c.pause.active())

	c.leaveServer(ctx, true) // no secure channel
	require.NotNil(t, c.Session())
	c.leaveServerForGood(ctx)
}

// TestServerShutdownWithPendingError: the error that is pending already makes
// the monitor recover.
func TestServerShutdownWithPendingError(t *testing.T) {
	t.Parallel()
	c, err := NewClient("opc.tcp://example.com:4840", InsecureNoSecurity(), MonitorServerState(time.Second, nil))
	require.NoError(t, err)
	s := keepAliveTestSession(time.Minute)
	c.atomicState.Store(Connected)
	c.setSession(s)
	c.secureChannelErrors() <- ua.StatusBadTimeout
	c.serverStateChanged(context.Background(), serverStateRead{session: s, event: shutdownEvent(0)})
	require.True(t, c.pause.active())
	require.ErrorIs(t, <-c.secureChannelErrors(), ua.StatusBadTimeout)
}

// TestServerStateStepStops: a step whose context ends while the connection
// monitor is busy returns, and one whose read fails with it reports nothing.
func TestServerStateStepStops(t *testing.T) {
	t.Parallel()
	c, err := NewClient("opc.tcp://example.com:4840", InsecureNoSecurity(), MonitorServerState(time.Second, nil))
	require.NoError(t, err)
	c.atomicState.Store(Connected)
	c.setSession(keepAliveTestSession(time.Minute))
	ctx, cancel := context.WithCancel(context.Background())
	c.serverStateStep(ctx) // no secure channel: Bad_ServerNotConnected
	cancel()
	c.serverStateStep(ctx)
	require.Empty(t, c.secureChannelErrors())
	c.deliverServerState(ctx, serverStateRead{})
	require.False(t, c.waitPause(ctx))
}
