// SPDX-License-Identifier: MIT

package opcua

import (
	"context"
	"fmt"
	"runtime/debug"
	"time"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/internal/stats"
)

// The functions of the application that the client calls (the
// ConnStateHandler, the SubscriptionRecoveryHandler, ClientMetrics, the
// UntrustedCertificateHandler) do not change what the client does when they
// fail. A panic is recovered and logged; a decision that panics is a
// refusal. recover does not see runtime.Goexit: what a goroutine of the
// client holds is released by deferred functions, and a goroutine the client
// needs is started again or, for the connection monitor, the connection is
// closed before the client reports Closed.

// recoverCallback recovers and logs a panic of the function of the
// application name. It must be deferred directly.
func (c *Client) recoverCallback(name string) {
	if r := recover(); r != nil {
		c.logCallbackPanic(name, r)
	}
}

// logCallbackPanic logs the panic r of the function of the application name.
func (c *Client) logCallbackPanic(name string, r any) {
	c.cfg.logger.Error("recovered from a panic of a callback", "callback", name, "panic", fmt.Sprint(r), "stack", string(debug.Stack()))
}

// callStateFunc calls the ConnStateHandler.
func (c *Client) callStateFunc(s ConnState) {
	defer c.recoverCallback("ConnStateHandler")
	c.stateFunc(s)
}

// callRecoveryFunc calls the SubscriptionRecoveryHandler.
func (c *Client) callRecoveryFunc(ev SubscriptionRecoveryEvent) {
	defer c.recoverCallback("SubscriptionRecoveryHandler")
	c.recoveryFunc(ev)
}

// callDeliveryFunc calls the DeliveryHandler.
func (c *Client) callDeliveryFunc(ev DeliveryEvent) {
	defer c.recoverCallback("DeliveryHandler")
	c.cfg.deliveryFunc(ev)
}

// callShouldRetry calls RetryPolicy.ShouldRetry. A policy that panics
// retries nothing: the request fails with its error.
func (c *Client) callShouldRetry(p RetryPolicy, attempt int, err error) (retry bool, delay time.Duration) {
	defer func() {
		if r := recover(); r != nil {
			c.logCallbackPanic("RetryPolicy.ShouldRetry", r)
			retry, delay = false, 0
		}
	}()
	return p.ShouldRetry(attempt, err)
}

// callServerStateFunc calls the handler of MonitorServerState.
func (c *Client) callServerStateFunc(ev ServerStateEvent) {
	defer c.recoverCallback("ServerStateHandler")
	c.cfg.serverStateFunc(ev)
}

// metricRequest calls ClientMetrics.OnRequest.
func (c *Client) metricRequest(m ClientMetrics, svc string) {
	defer c.recoverCallback("ClientMetrics.OnRequest")
	m.OnRequest(svc)
}

// metricResponse calls ClientMetrics.OnResponse.
func (c *Client) metricResponse(m ClientMetrics, svc string, d time.Duration) {
	defer c.recoverCallback("ClientMetrics.OnResponse")
	m.OnResponse(svc, d)
}

// metricError calls ClientMetrics.OnError.
func (c *Client) metricError(m ClientMetrics, svc string, d time.Duration, err error) {
	defer c.recoverCallback("ClientMetrics.OnError")
	m.OnError(svc, d, err)
}

// metricTimeout calls ClientMetrics.OnTimeout.
func (c *Client) metricTimeout(m ClientMetrics, svc string, d time.Duration) {
	defer c.recoverCallback("ClientMetrics.OnTimeout")
	m.OnTimeout(svc, d)
}

// goWorker runs work on a goroutine of its own until it returns or ctx is
// done, and closes done then. A function of the application that ends the
// goroutine of work (runtime.Goexit) does not end work: it runs again on a
// new goroutine, and the event is logged. work must be able to start over.
// The callbacks work calls recover their panics.
func (c *Client) goWorker(ctx context.Context, name string, done chan struct{}, work func(context.Context)) {
	go func() {
		returned := false
		defer func() {
			if returned || ctx.Err() != nil {
				close(done)
				return
			}
			c.cfg.logger.Error("a callback ended a goroutine of the client, starting it again", "worker", name, "error", errors.ErrCallbackExited)
			c.goWorker(ctx, name, done, work)
		}()
		work(ctx)
		returned = true
	}()
}

// monitorExited ends the connection when the connection monitor ended
// without returning: a function of the application it called ended its
// goroutine (runtime.Goexit), or something panicked. The client no longer
// reconnects, so it closes the session and the secure channel before the
// monitor reports Closed: Closed means that nothing is left to use. returned
// tells whether the monitor returned.
func (c *Client) monitorExited(returned *bool) {
	if *returned {
		return
	}
	cause := errors.ErrCallbackExited
	if r := recover(); r != nil {
		c.logCallbackPanic("connection monitor", r)
		cause = errors.ErrCallbackPanicked
	}
	c.cfg.logger.Error("the connection monitor ended, closing the connection", "error", cause)
	stats.RecordError(cause)
	// Each step on its own: a callback that ends the goroutine again in one
	// of them does not skip the others.
	defer c.closeChannelAndConn()
	c.closeSessionAfterExit()
}

// closeSessionAfterExit closes the session of the client, if it has one,
// without waiting longer than a request.
func (c *Client) closeSessionAfterExit() {
	ctx, cancel := context.WithTimeout(context.Background(), c.cfg.sechan.RequestTimeout)
	defer cancel()
	_ = c.CloseSession(ctx)
}

// closeChannelAndConn closes the secure channel and the connection of the
// client.
func (c *Client) closeChannelAndConn() {
	if sc := c.SecureChannel(); sc != nil {
		_ = sc.Close()
		c.setSecureChannel(nil)
	}
	c.connMu.Lock()
	if c.conn != nil {
		_ = c.conn.Close()
	}
	c.connMu.Unlock()
}
