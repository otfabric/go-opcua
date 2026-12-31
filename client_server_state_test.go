// SPDX-License-Identifier: MIT

package opcua_test

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
	"github.com/stretchr/testify/require"
)

// closedSessions records the sessions a server saw closed by their client.
type closedSessions struct {
	server.BaseSessionObserver
	n atomic.Int32
}

func (o *closedSessions) OnSessionClosed(_ server.SessionInfo, why server.SessionCloseReason) {
	if why == server.SessionClosedByClient {
		o.n.Add(1)
	}
}

// stateEvents records what the handler of MonitorServerState got.
type stateEvents struct {
	mu     sync.Mutex
	events []opcua.ServerStateEvent
}

func (e *stateEvents) add(ev opcua.ServerStateEvent) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.events = append(e.events, ev)
}

func (e *stateEvents) wait(t *testing.T, states ...ua.ServerState) []opcua.ServerStateEvent {
	t.Helper()
	var got []opcua.ServerStateEvent
	require.Eventually(t, func() bool {
		e.mu.Lock()
		defer e.mu.Unlock()
		got = append(got[:0], e.events...)
		return len(got) == len(states)
	}, recoveryTimeout, 5*time.Millisecond)
	for i, ev := range got {
		require.Equal(t, states[i], ev.Status.State)
	}
	return got
}

// TestServerShutdownDisconnects: a client that reads SHUTDOWN_4 closes its
// session and disconnects (Part 5 §12.6), stays away while the server is in
// Shutdown and comes back with its subscription.
func TestServerShutdownDisconnects(t *testing.T) {
	t.Parallel()
	ended := &closedSessions{}
	srv, url := newScriptedServer(t, nil, append(testutil.UserServer(), server.WithSessionObserver(ended))...)
	rec, states := &recorder{}, &stateEvents{}
	opts := append(rec.options(), testutil.AsUser("alice")...)
	c := connectCovClient(t, url, append(opts, opcua.MonitorServerState(10*time.Millisecond, states.add))...)
	ch := make(chan *opcua.PublishNotificationData, 64)
	sub, err := c.Subscribe(context.Background(), &opcua.SubscriptionParameters{Interval: time.Second, LifetimeCount: 10000}, ch)
	require.NoError(t, err)
	subID := sub.SubscriptionID
	first := c.Session().SessionID()

	srv.SetServerState(server.ServerStateChange{State: ua.ServerStateShutdown, Reason: ua.NewLocalizedText("update")})
	ev := states.wait(t, ua.ServerStateShutdown)
	require.Equal(t, "update", ev[0].Status.ShutdownReason.Text)

	// It comes back, finds the server still in Shutdown and leaves again.
	require.Eventually(t, func() bool { return ended.n.Load() >= 2 }, recoveryTimeout, 5*time.Millisecond)
	require.NotEqual(t, opcua.Connected, c.State())
	states.wait(t, ua.ServerStateShutdown)

	srv.SetServerState(server.ServerStateChange{State: ua.ServerStateRunning})
	rec.waitRecovered(t, c)
	states.wait(t, ua.ServerStateShutdown, ua.ServerStateRunning)
	require.NotEqual(t, first, c.Session().SessionID(), "a new session")
	require.Contains(t, c.SubscriptionIDs(), subID, "transferred")
	_, events := rec.snapshot()
	require.NotEmpty(t, events)
	require.Equal(t, opcua.SubscriptionRecoveryTransferred, events[0].Outcome)
}

// TestServerShutdownWithoutReconnect: without AutoReconnect the client closes
// its session, its subscriptions with it, and goes to Closed.
func TestServerShutdownWithoutReconnect(t *testing.T) {
	t.Parallel()
	ended := &closedSessions{}
	srv, url := newScriptedServer(t, nil, server.WithSessionObserver(ended))
	c := connectCovClient(t, url, opcua.MonitorServerState(10*time.Millisecond, nil))

	srv.SetServerState(server.ServerStateChange{State: ua.ServerStateShutdown})
	require.Eventually(t, func() bool { return c.State() == opcua.Closed }, recoveryTimeout, 5*time.Millisecond)
	// The SessionObserver is told after the session closed.
	require.Eventually(t, func() bool { return ended.n.Load() >= 1 }, recoveryTimeout, 5*time.Millisecond)
	require.EqualValues(t, 1, ended.n.Load())
	require.Nil(t, c.Session())
	require.Nil(t, c.SecureChannel())
	require.NoError(t, c.Close(context.Background()))
}

// TestServerStateOtherStates: in another state than Shutdown the client stays
// connected; the handler is called once per change.
func TestServerStateOtherStates(t *testing.T) {
	t.Parallel()
	srv, url := newScriptedServer(t, nil)
	rec, states := &recorder{}, &stateEvents{}
	c := connectCovClient(t, url, append(rec.options(), opcua.MonitorServerState(10*time.Millisecond, states.add))...)

	srv.SetServerState(server.ServerStateChange{State: ua.ServerStateFailed})
	states.wait(t, ua.ServerStateFailed)
	time.Sleep(50 * time.Millisecond)
	srv.SetServerState(server.ServerStateChange{State: ua.ServerStateRunning})
	states.wait(t, ua.ServerStateFailed, ua.ServerStateRunning)
	require.Equal(t, opcua.Connected, c.State())
	got, _ := rec.snapshot()
	require.NotContains(t, got, opcua.Disconnected)
}

// TestServerStateHandlerCloses: the handler may close the client, which then
// does not reconnect.
func TestServerStateHandlerCloses(t *testing.T) {
	t.Parallel()
	srv, url := newScriptedServer(t, nil)
	rec := &recorder{}
	closed := make(chan error, 1)
	var c *opcua.Client
	c = newCovClient(t, url, append(rec.options(), opcua.MonitorServerState(10*time.Millisecond, func(opcua.ServerStateEvent) {
		closed <- c.Close(context.Background())
	}))...)
	require.NoError(t, c.Connect(context.Background()))

	srv.SetServerState(server.ServerStateChange{State: ua.ServerStateShutdown})
	require.NoError(t, <-closed)
	require.Eventually(t, func() bool { return c.State() == opcua.Closed }, recoveryTimeout, 5*time.Millisecond)
	got, _ := rec.snapshot()
	require.NotContains(t, got, opcua.Reconnecting)
}

// TestServerShutdownCloseWhileWaiting: Close ends the wait for a server that
// shuts down in a while.
func TestServerShutdownCloseWhileWaiting(t *testing.T) {
	t.Parallel()
	srv, url := newScriptedServer(t, nil)
	rec := &recorder{}
	c := connectCovClient(t, url, append(rec.options(), opcua.MonitorServerState(10*time.Millisecond, nil))...)
	srv.SetServerState(server.ServerStateChange{State: ua.ServerStateShutdown, SecondsTillShutdown: 3600})
	require.Eventually(t, func() bool { return c.State() == opcua.Reconnecting }, recoveryTimeout, 5*time.Millisecond)

	start := time.Now()
	require.NoError(t, c.Close(context.Background()))
	require.Less(t, time.Since(start), 30*time.Second)
	require.Equal(t, opcua.Closed, c.State())
}

// TestServerStateReadLost: a read of the state that gets no response, or
// Bad_SessionClosed, is a lost connection; other failures are not.
func TestServerStateReadLost(t *testing.T) {
	t.Parallel()
	var reads, fault atomic.Uint32
	values := readHandler(func(*ua.ReadValueID) *ua.DataValue { return valueDV(int32(0)) })
	_, url := newScriptedServer(t, map[uint16]server.Handler{
		id.ReadRequestEncodingDefaultBinary: func(ctx context.Context, sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
			if n := r.(*ua.ReadRequest).NodesToRead[0].NodeID; n.Namespace() == 0 && n.IntID() == id.ServerServerStatus {
				reads.Add(1)
				switch f := fault.Swap(0); {
				case f != 0:
					return nil, ua.StatusCode(f)
				case reads.Load() == 1:
					return &ua.ReadResponse{ResponseHeader: okHeader(r)}, nil // no result
				}
			}
			return values(ctx, sc, r, reqID)
		},
	})
	rec, states := &recorder{}, &stateEvents{}
	c := connectCovClient(t, url, append(rec.options(), opcua.MonitorServerState(10*time.Millisecond, states.add))...)
	require.Eventually(t, func() bool { return reads.Load() > 3 }, recoveryTimeout, 5*time.Millisecond)
	got, _ := rec.snapshot()
	require.NotContains(t, got, opcua.Disconnected, "an answer without a ServerStatus")

	rec.reset()
	fault.Store(uint32(ua.StatusBadSessionClosed))
	rec.waitRecovered(t, c)
	states.wait(t)
}

// TestServerStateStillShutDownUnknown: a client that comes back to a server
// that does not tell its state goes on with it.
func TestServerStateStillShutDownUnknown(t *testing.T) {
	t.Parallel()
	var reads atomic.Int32
	values := readHandler(func(*ua.ReadValueID) *ua.DataValue {
		return valueDV(ua.NewExtensionObject(&ua.ServerStatusDataType{
			State: ua.ServerStateShutdown, BuildInfo: &ua.BuildInfo{}, ShutdownReason: &ua.LocalizedText{},
		}))
	})
	_, url := newScriptedServer(t, map[uint16]server.Handler{
		id.ReadRequestEncodingDefaultBinary: func(ctx context.Context, sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
			if n := r.(*ua.ReadRequest).NodesToRead[0].NodeID; n.Namespace() == 0 && n.IntID() == id.ServerServerStatus && reads.Add(1) > 1 {
				return nil, ua.StatusBadInternalError
			}
			return values(ctx, sc, r, reqID)
		},
	})
	rec, states := &recorder{}, &stateEvents{}
	c := connectCovClient(t, url, append(rec.options(), opcua.MonitorServerState(10*time.Millisecond, states.add))...)
	rec.waitRecovered(t, c)
	states.wait(t, ua.ServerStateShutdown)
}

// openings records when connections to a server were opened.
type openings struct {
	server.BaseSessionObserver
	mu    sync.Mutex
	times []time.Time
}

func (o *openings) OnConnectionOpened(net.Addr) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.times = append(o.times, time.Now())
}

// second waits for the second connection and returns when it was opened.
func (o *openings) second(t *testing.T) time.Time {
	t.Helper()
	require.Eventually(t, func() bool {
		o.mu.Lock()
		defer o.mu.Unlock()
		return len(o.times) >= 2
	}, recoveryTimeout, 5*time.Millisecond)
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.times[1]
}

// TestEstimatedReturnTimeShutdown: a client that leaves a server that shuts
// down does not connect before its EstimatedReturnTime (Part 5 §6.3.1).
func TestEstimatedReturnTimeShutdown(t *testing.T) {
	t.Parallel()
	opened := &openings{}
	srv, url := newScriptedServer(t, nil, server.WithSessionObserver(opened))
	rec, states := &recorder{}, &stateEvents{}
	c := connectCovClient(t, url, append(rec.options(),
		opcua.WaitForEstimatedReturnTime(time.Minute), opcua.MonitorServerState(10*time.Millisecond, states.add))...)

	back := time.Now().Add(1500 * time.Millisecond)
	srv.SetServerState(server.ServerStateChange{State: ua.ServerStateShutdown, EstimatedReturnTime: back})
	ev := states.wait(t, ua.ServerStateShutdown)
	require.WithinDuration(t, back, ev[0].EstimatedReturnTime, time.Millisecond)
	require.Eventually(t, func() bool { return c.State() == opcua.Reconnecting }, recoveryTimeout, 5*time.Millisecond)
	srv.SetServerState(server.ServerStateChange{State: ua.ServerStateRunning})
	require.False(t, opened.second(t).Before(back.Add(-time.Millisecond)))
	rec.waitRecovered(t, c)
}

// TestEstimatedReturnTimeLimit: the limit bounds the wait.
func TestEstimatedReturnTimeLimit(t *testing.T) {
	t.Parallel()
	srv, url := newScriptedServer(t, nil)
	rec := &recorder{}
	c := connectCovClient(t, url, append(rec.options(),
		opcua.WaitForEstimatedReturnTime(50*time.Millisecond), opcua.MonitorServerState(10*time.Millisecond, nil))...)
	srv.SetServerState(server.ServerStateChange{State: ua.ServerStateShutdown, EstimatedReturnTime: time.Now().Add(time.Hour)})
	require.Eventually(t, func() bool { return c.State() == opcua.Reconnecting }, recoveryTimeout, 5*time.Millisecond)
	srv.SetServerState(server.ServerStateChange{State: ua.ServerStateRunning})
	rec.waitRecovered(t, c)
}

// TestEstimatedReturnTimeConnectionLost: the connection to a server that is
// expected back later is lost: the client waits for that time too.
func TestEstimatedReturnTimeConnectionLost(t *testing.T) {
	t.Parallel()
	opened := &openings{}
	srv, url := newScriptedServer(t, nil, server.WithSessionObserver(opened))
	rec, states := &recorder{}, &stateEvents{}
	c := connectCovClient(t, url, append(rec.options(),
		opcua.WaitForEstimatedReturnTime(time.Minute), opcua.MonitorServerState(10*time.Millisecond, states.add))...)

	back := time.Now().Add(1500 * time.Millisecond)
	srv.SetServerState(server.ServerStateChange{State: ua.ServerStateSuspended, EstimatedReturnTime: back})
	states.wait(t, ua.ServerStateSuspended)
	require.Equal(t, opcua.Connected, c.State())
	// Once the handler has returned the monitor keeps the time before it
	// takes the error.
	c.TestingInjectChannelError(io.EOF)
	require.False(t, opened.second(t).Before(back.Add(-time.Millisecond)))
	rec.waitRecovered(t, c)
	require.Equal(t, opcua.Connected, c.State())
}

// TestServerStateReadsAfterConnect: the reads of the server state start once
// Connect has read the namespace table, so a state Shutdown cannot leave the
// session while Connect still reads in it.
func TestServerStateReadsAfterConnect(t *testing.T) {
	t.Parallel()
	var stateReads atomic.Int32
	var early atomic.Bool
	reads := &readCounter{} // the Read requests the client has begun to send
	values := readHandler(func(*ua.ReadValueID) *ua.DataValue {
		return valueDV(ua.NewExtensionObject(&ua.ServerStatusDataType{
			State: ua.ServerStateRunning, BuildInfo: &ua.BuildInfo{}, ShutdownReason: &ua.LocalizedText{},
		}))
	})
	_, url := newScriptedServer(t, map[uint16]server.Handler{
		id.ReadRequestEncodingDefaultBinary: func(ctx context.Context, sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
			n := r.(*ua.ReadRequest).NodesToRead[0].NodeID
			switch {
			case n.Namespace() == 0 && n.IntID() == id.ServerServerStatus:
				stateReads.Add(1)
			case n.Namespace() == 0 && n.IntID() == id.ServerNamespaceArray:
				// The server answers one request at a time: a state read sent
				// before this answer shows as a second Read begun by now.
				time.Sleep(50 * time.Millisecond) // time for such a read to be sent
				early.Store(reads.n.Load() > 1)
			}
			return values(ctx, sc, r, reqID)
		},
	})
	_ = connectCovClient(t, url, opcua.WithMetrics(reads), opcua.MonitorServerState(time.Millisecond, nil))
	require.Eventually(t, func() bool { return stateReads.Load() > 0 }, recoveryTimeout, time.Millisecond)
	require.False(t, early.Load(), "the server state was read while Connect read the namespace table")
}

// readCounter counts the Read requests a client begins to send.
type readCounter struct{ n atomic.Int32 }

func (c *readCounter) OnRequest(service string) {
	if service == "Read" {
		c.n.Add(1)
	}
}
func (*readCounter) OnResponse(string, time.Duration)     {}
func (*readCounter) OnError(string, time.Duration, error) {}
func (*readCounter) OnTimeout(string, time.Duration)      {}
