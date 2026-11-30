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
	c, err := NewClient("opc.tcp://example.com:4840", InsecureNoSecurity(), ReconnectInterval(time.Minute))
	require.NoError(t, err)
	require.False(t, c.pause.active())
	require.Equal(t, time.Minute, c.retryInterval())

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
		c.cfg.sechan.ReconnectInterval = tc.interval
		start := time.Now()
		c.startPause(shutdownEvent(tc.seconds).shutdownWait())
		require.True(t, c.pause.active(), tc.name)
		require.WithinDuration(t, start.Add(tc.want), c.pause.until, 5*time.Second, tc.name)
		require.False(t, c.pause.until.Before(start.Add(tc.want)), tc.name)
	}

	c.cfg.sechan.ReconnectInterval = 10 * time.Second
	c.startPause(0)
	require.Equal(t, 20*time.Second, c.retryInterval())
	require.Equal(t, maxFullDelay, c.retryInterval())
	require.Equal(t, maxFullDelay, c.retryInterval())

	c.cfg.sechan.ReconnectInterval = time.Hour
	c.startPause(0)
	require.Equal(t, time.Hour, c.retryInterval(), "never below the reconnect interval")
}

// TestEstimatedReturnWait: the time to wait is counted from the CurrentTime
// of the server and limited.
func TestEstimatedReturnWait(t *testing.T) {
	t.Parallel()
	_, err := ApplyConfig(WaitForEstimatedReturnTime(0))
	require.ErrorContains(t, err, "WaitForEstimatedReturnTime: limit 0s is not positive")

	cfg, err := ApplyConfig(MonitorServerState(time.Minute, nil), WaitForEstimatedReturnTime(time.Hour))
	require.NoError(t, err)
	require.Equal(t, time.Minute, cfg.serverStateInterval)
	cfg, err = ApplyConfig(WaitForEstimatedReturnTime(time.Hour))
	require.NoError(t, err)
	require.Equal(t, DefaultServerStateInterval, cfg.serverStateInterval)

	clock := time.Date(2001, 2, 3, 4, 5, 6, 0, time.UTC)
	ev := ServerStateEvent{Status: &ua.ServerStatusDataType{CurrentTime: clock}}
	require.Zero(t, cfg.returnWait(ev), "null")
	ev.EstimatedReturnTime = clock.Add(time.Minute)
	require.Equal(t, time.Minute, cfg.returnWait(ev))
	ev.EstimatedReturnTime = clock.Add(2 * time.Hour)
	require.Equal(t, time.Hour, cfg.returnWait(ev), "the limit")
	ev.EstimatedReturnTime = clock.Add(-time.Hour)
	require.Negative(t, cfg.returnWait(ev), "in the past")
	ev.Status.CurrentTime = time.Time{}
	ev.EstimatedReturnTime = time.Now().Add(time.Minute)
	require.InDelta(t, time.Minute, cfg.returnWait(ev), float64(30*time.Second), "a server that tells no time")

	cfg, err = ApplyConfig()
	require.NoError(t, err)
	require.Zero(t, cfg.returnWait(ev), "off by default")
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
