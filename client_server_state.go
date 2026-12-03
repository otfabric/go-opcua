// SPDX-License-Identifier: MIT

package opcua

import (
	"context"
	"fmt"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// The state of the server (MonitorServerState).
//
// "Read or monitor the ServerStatus/State Variable to recognize a potential
// shutdown of the Server and start disconnecting" (ConformanceUnit Session
// Client Detect Shutdown). SHUTDOWN_4 "is intended as an indication to
// Clients connected to the Server to orderly disconnect from the Server
// before the Server completes the shut down" (Part 5 §12.6), and a client
// "that observes a shutdown [...] should either wait until after" the
// EstimatedReturnTime "to attempt to reconnect to this Server or enter into
// slow retry logic" (Part 5 §6.3.1). No clause asks a client to disconnect in
// another state: "The recovery procedure" from FAILED_1 "is vendor-specific"
// (Part 5 §12.6).

// DefaultServerStateInterval is the interval of [MonitorServerState](0, h).
const DefaultServerStateInterval = 5 * time.Second

// minSlowRetry is the first wait of the slow retry logic with a shorter
// ReconnectInterval.
const minSlowRetry = 100 * time.Millisecond

// maxShutdownWait bounds the wait for the end of a shutdown that the server
// announces with SecondsTillShutdown.
const maxShutdownWait = 5 * time.Minute

// errServerShutdown is what the connection monitor hands itself to leave a
// server that shuts down.
var errServerShutdown = fmt.Errorf("opcua: the server is in state Shutdown: %w", ua.StatusBadShutdown)

// ServerStateEvent is a state of the server a client with
// [MonitorServerState] read.
type ServerStateEvent struct {
	// Status is the ServerStatus. SecondsTillShutdown and ShutdownReason
	// are relevant in the state Shutdown only (Part 5 §12.10).
	Status *ua.ServerStatusDataType
	// EstimatedReturnTime "indicates the time at which the Server is
	// expected to have a ServerStatus.State of RUNNING_0" (Part 5 §6.3.1),
	// by the clock of the server (Status.CurrentTime); zero when the server
	// does not tell.
	EstimatedReturnTime time.Time
}

// MonitorServerState has a connected client read the ServerStatus (i=2256)
// and the EstimatedReturnTime (i=12885) every interval, from Connect to Close, and act on its State. An interval of
// 0 is [DefaultServerStateInterval], a negative one is an error. Without the
// option the client does not act on the state of the server.
//
// The handler h, which may be nil, is called when the state differs from the
// one read before, at first from Running. The connection monitor runs it,
// and waits for it: it may call [Client.Close].
//
// A client that reads the state Shutdown disconnects once the handler
// returns: "This ServerState is intended as an indication to Clients
// connected to the Server to orderly disconnect from the Server before the
// Server completes the shut down" (OPC 10000-5 §12.6). It goes to
// Disconnected, closes its session and its secure channel and, without
// [AutoReconnect], goes to Closed. With AutoReconnect it reconnects after
// SecondsTillShutdown (five minutes at most, the [ReconnectInterval] at
// least), then less and less often, up to every 30 s ("slow retry logic",
// OPC 10000-5 §6.3.1), with a new session to which it has its subscriptions
// transferred or in which it creates them again. A server that still is in
// Shutdown then is left again.
//
// In any other state, Failed included, the client stays connected: the
// handler tells the application. A read that gets no response within the
// [RequestTimeout], or Bad_SessionClosed, is handled as a lost connection,
// as that of [SessionKeepAlive].
func MonitorServerState(interval time.Duration, h func(ServerStateEvent)) Option {
	return func(cfg *Config) error {
		if interval < 0 {
			return fmt.Errorf("opcua: MonitorServerState: negative interval %v", interval)
		}
		if interval == 0 {
			interval = DefaultServerStateInterval
		}
		cfg.serverStateInterval, cfg.serverStateFunc = interval, h
		return nil
	}
}

// WaitForEstimatedReturnTime makes the reconnect of a client wait for the
// EstimatedReturnTime of the server: "A Client that observes a shutdown or a
// ServiceLevel of 0 should either wait until after this time to attempt to
// reconnect to this Server or enter into slow retry logic" (OPC 10000-5
// §6.3.1). It includes [MonitorServerState], with
// [DefaultServerStateInterval] unless that option sets another one, and needs
// [AutoReconnect].
//
// A client that leaves a server in the state Shutdown, or loses the
// connection to a server whose EstimatedReturnTime it has read and which is
// still to come, attempts to reconnect after that time, but after limit at
// the latest, then less and less often as with MonitorServerState. The client
// counts the time to wait from the CurrentTime of the server, whose clock may
// differ from its own. A server that still is in Shutdown may have extended
// the time, and is left until the new one.
//
// Without an EstimatedReturnTime, a null one or one in the past, the client
// reconnects as it does without the option. A limit that is not positive is
// an error.
func WaitForEstimatedReturnTime(limit time.Duration) Option {
	return func(cfg *Config) error {
		if limit <= 0 {
			return fmt.Errorf("opcua: WaitForEstimatedReturnTime: limit %v is not positive", limit)
		}
		cfg.returnTimeLimit = limit
		if cfg.serverStateInterval == 0 {
			cfg.serverStateInterval = DefaultServerStateInterval
		}
		return nil
	}
}

// serverStateRead is a state of the server read in a session.
type serverStateRead struct {
	session *Session
	event   ServerStateEvent
}

// startServerStateReads starts the reads of the state of the server and
// returns the function that stops them and waits until they have stopped. The
// connection monitor runs them for as long as it runs itself.
func (c *Client) startServerStateReads(ctx context.Context) (stop func()) {
	if c.cfg.serverStateInterval == 0 {
		return func() {}
	}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	c.goWorker(ctx, "server state reads", done, func(ctx context.Context) {
		t := time.NewTicker(c.cfg.serverStateInterval)
		defer t.Stop()
		for {
			c.serverStateStep(ctx)
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	})
	return func() {
		cancel()
		<-done
	}
}

// serverStateStep reads the state of the server and hands it to the
// connection monitor. Nothing is read while the client is not Connected.
func (c *Client) serverStateStep(ctx context.Context) {
	s, errs := c.Session(), c.secureChannelErrors()
	if s == nil || c.State() != Connected {
		return
	}
	ev, err := c.readServerState(ctx)
	switch {
	case ctx.Err() != nil: // stopped
	case err == nil:
		c.deliverServerState(ctx, serverStateRead{session: s, event: ev})
	case requestLost(err):
		c.connectionLost("read of the server state", s, errs, err)
	default:
		c.cfg.logger.Debug("read of the server state failed", "error", err)
	}
}

// deliverServerState hands r to the connection monitor once it is not busy.
func (c *Client) deliverServerState(ctx context.Context, r serverStateRead) {
	select {
	case c.serverStates <- r:
	case <-ctx.Done():
	}
}

// readServerState reads the state of the server, without retries.
func (c *Client) readServerState(ctx context.Context) (ServerStateEvent, error) {
	req := &ua.ReadRequest{
		TimestampsToReturn: ua.TimestampsToReturnNeither,
		NodesToRead: []*ua.ReadValueID{
			{NodeID: ua.NewNumericNodeID(0, id.ServerServerStatus), AttributeID: ua.AttributeIDValue},
			// optional (Part 5 §6.3.1)
			{NodeID: ua.NewNumericNodeID(0, id.ServerEstimatedReturnTime), AttributeID: ua.AttributeIDValue},
		},
	}
	var res *ua.ReadResponse
	if err := c.doSend(ctx, req, func(r ua.Response) error { return assign(r, &res) }); err != nil {
		return ServerStateEvent{}, err
	}
	if len(res.Results) != len(req.NodesToRead) {
		return ServerStateEvent{}, fmt.Errorf("%w: %d results of %d nodes", ua.StatusBadUnknownResponse, len(res.Results), len(req.NodesToRead))
	}
	status, ok := structureOf[ua.ServerStatusDataType](res.Results[0])
	if !ok {
		return ServerStateEvent{}, fmt.Errorf("%w: no ServerStatus", ua.StatusBadUnknownResponse)
	}
	ev := ServerStateEvent{Status: status}
	if dv := res.Results[1]; dv != nil && dv.Status == ua.StatusOK && dv.Value != nil {
		ev.EstimatedReturnTime, _ = dv.Value.Value().(time.Time)
	}
	return ev, nil
}

// structureOf returns the structure of type T a Good dv has.
func structureOf[T any](dv *ua.DataValue) (*T, bool) {
	if dv == nil || dv.Status != ua.StatusOK || dv.Value == nil {
		return nil, false
	}
	eo, ok := dv.Value.Value().(*ua.ExtensionObject)
	if !ok || eo == nil {
		return nil, false
	}
	v, ok := eo.Value.(*T)
	return v, ok && v != nil
}

// serverStateChanged handles the state r in the connection monitor.
func (c *Client) serverStateChanged(ctx context.Context, r serverStateRead) {
	// A state read in a session the client has left says nothing about the
	// server it is connected to now.
	if c.Session() != r.session || c.State() != Connected {
		return
	}
	state := r.event.Status.State
	if state != c.serverState {
		c.cfg.logger.Info("the state of the server changed", "state", state)
		c.serverState = state
		c.notifyServerState(r.event)
	}
	c.returnAt = time.Time{}
	if wait := c.cfg.returnWait(r.event); wait > 0 {
		c.returnAt = time.Now().Add(wait)
	}
	if state != ua.ServerStateShutdown || ctx.Err() != nil {
		return
	}
	c.startPause(r.event.shutdownWait())
	select {
	case c.secureChannelErrors() <- errServerShutdown:
	default:
		// An error is pending already: the connection is lost.
	}
}

// notifyServerState runs the handler of MonitorServerState, see
// setStateFromMonitor.
func (c *Client) notifyServerState(ev ServerStateEvent) {
	if c.cfg.serverStateFunc == nil {
		return
	}
	c.inMonitorHandler.Store(true)
	defer c.inMonitorHandler.Store(false)
	c.cfg.serverStateFunc(ev)
}

// leaveServer closes the session of the client and waits for the answer.
// Without deleteSubscriptions its subscriptions stay for a transfer to the
// next session (Part 4 §5.7.4). This is best effort: the server goes away
// either way.
func (c *Client) leaveServer(ctx context.Context, deleteSubscriptions bool) {
	s, sc := c.Session(), c.SecureChannel()
	if s == nil || sc == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, c.cfg.sechan.RequestTimeout)
	defer cancel()
	// From here on the faults of its requests are those of a session the
	// client has left.
	c.leaving.Store(s)
	err := sc.SendRequest(ctx, &ua.CloseSessionRequest{DeleteSubscriptions: deleteSubscriptions}, s.resp.AuthenticationToken,
		func(ua.Response) error { return nil })
	c.cfg.logger.Debug("closed the session of a server that shuts down", "error", err)
	c.dropSession(s)
}

// leaveServerForGood leaves the server and closes the secure channel, for a
// client that does not reconnect.
func (c *Client) leaveServerForGood(ctx context.Context) {
	c.leaveServer(ctx, true)
	if sc := c.SecureChannel(); sc != nil {
		_ = sc.Close()
		c.setSecureChannel(nil)
	}
}

// stillShutDown reports, for a client that comes back to a server it saw
// shut down, whether that server still is in Shutdown.
func (c *Client) stillShutDown(ctx context.Context) bool {
	if !c.pause.active() {
		return false
	}
	ev, err := c.readServerState(ctx)
	if err != nil {
		c.cfg.logger.Debug("read of the server state failed", "error", err)
		return false
	}
	if ev.Status.State != ua.ServerStateShutdown {
		return false
	}
	c.pause.extend(max(ev.shutdownWait(), c.cfg.returnWait(ev)))
	return true
}

// shutdownWait is the time until a server with the state ev has shut down.
func (ev ServerStateEvent) shutdownWait() time.Duration {
	return min(time.Duration(ev.Status.SecondsTillShutdown)*time.Second, maxShutdownWait)
}

// returnWait is the time until a server with the state ev is expected back,
// 0 when that is not known or WaitForEstimatedReturnTime is not set.
func (cfg *Config) returnWait(ev ServerStateEvent) time.Duration {
	if ev.EstimatedReturnTime.IsZero() {
		return 0
	}
	now := ev.Status.CurrentTime
	if now.IsZero() {
		now = time.Now()
	}
	return min(ev.EstimatedReturnTime.Sub(now), cfg.returnTimeLimit)
}

// startPause starts the pause before the reconnect to a server that is not
// back before wait, nor before the return time the client knows.
func (c *Client) startPause(wait time.Duration) {
	c.pause.delay = max(c.cfg.sechan.ReconnectInterval, minSlowRetry)
	c.pause.extend(max(wait, time.Until(c.returnAt)))
}

// pauseUntilReturn starts the pause after the loss of the connection to a
// server that is expected back later.
func (c *Client) pauseUntilReturn() {
	if !c.pause.active() && time.Until(c.returnAt) > 0 {
		c.startPause(0)
	}
}

// reconnectPause holds back the reconnect to a server that shuts down or is
// expected back later.
type reconnectPause struct {
	// until is when the client may connect again, delay what it waits
	// between attempts; 0: the ReconnectInterval, no pause.
	until time.Time
	delay time.Duration
}

// active reports whether the reconnect is held back.
func (p *reconnectPause) active() bool { return p.delay > 0 }

// extend moves the end of the pause to the end of wait, and not before the
// next attempt.
func (p *reconnectPause) extend(wait time.Duration) {
	p.until = time.Now().Add(max(wait, p.next()))
}

// next returns the wait before the next attempt and makes the one after it
// longer ("progressively increase the delay between attempts until some
// maximum delay", Part 5 §6.3.1).
func (p *reconnectPause) next() time.Duration {
	d := p.delay
	p.delay = max(d, nextFullDelay(d))
	return d
}

// waitPause waits for the end of the pause. It reports false when ctx ends
// first.
func (c *Client) waitPause(ctx context.Context) bool {
	left := time.Until(c.pause.until)
	if left <= 0 {
		return ctx.Err() == nil
	}
	c.cfg.logger.Info("waiting to reconnect to the server", "wait", left.Round(time.Millisecond))
	t := time.NewTimer(left)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// retryInterval is the wait between two attempts to reconnect.
func (c *Client) retryInterval() time.Duration {
	if c.pause.active() {
		return c.pause.next()
	}
	return c.cfg.sechan.ReconnectInterval
}
