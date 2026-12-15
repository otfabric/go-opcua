// SPDX-License-Identifier: MIT

package opcua

import (
	"bytes"
	"context"
	"crypto/x509"
	"log/slog"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/internal/callback"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
)

// syncBuffer is a bytes.Buffer for a logger used by several goroutines.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// callbackClient returns a client that is not connected, with a logger that
// writes to the returned buffer.
func callbackClient(t *testing.T, opts ...Option) (*Client, *syncBuffer) {
	t.Helper()
	logs := &syncBuffer{}
	c, err := NewClient("opc.tcp://localhost:4840", append([]Option{InsecureNoSecurity(), WithLogger(slog.New(callback.SyncHandler{Handler: slog.NewTextHandler(logs, nil)}))}, opts...)...)
	require.NoError(t, err)
	return c, logs
}

// panicMetrics panics in every method.
type panicMetrics struct{}

func (panicMetrics) OnRequest(string)                     { panic("OnRequest") }
func (panicMetrics) OnResponse(string, time.Duration)     { panic("OnResponse") }
func (panicMetrics) OnError(string, time.Duration, error) { panic("OnError") }
func (panicMetrics) OnTimeout(string, time.Duration)      { panic("OnTimeout") }

// The panics of the ConnStateHandler, the SubscriptionRecoveryHandler and
// ClientMetrics are recovered and logged.
func TestCallbackPanicsRecovered(t *testing.T) {
	c, logs := callbackClient(t,
		WithConnStateHandler(func(ConnState) { panic("state") }),
		WithSubscriptionRecoveryHandler(func(SubscriptionRecoveryEvent) { panic("recovery") }))
	c.setState(Connecting)
	require.Equal(t, Connecting, c.State())
	c.notifyRecovery(SubscriptionRecoveryEvent{})
	c.obs.drain(context.Background())
	m := panicMetrics{}
	c.metricRequest(m, "Read")
	c.metricResponse(m, "Read", time.Second)
	c.metricError(m, "Read", time.Second, errors.ErrNotConnected)
	c.metricTimeout(m, "Read", time.Second)
	for _, name := range []string{"ConnStateHandler", "SubscriptionRecoveryHandler", "ClientMetrics.OnRequest", "ClientMetrics.OnResponse", "ClientMetrics.OnError", "ClientMetrics.OnTimeout"} {
		require.Contains(t, logs.String(), "callback="+name)
	}
}

// Calling ClientMetrics through the wrappers allocates nothing.
func TestMetricWrappersAllocs(t *testing.T) {
	c, _ := callbackClient(t)
	m := nopMetrics{}
	allocs := testing.AllocsPerRun(1000, func() {
		c.metricRequest(m, "Read")
		c.metricResponse(m, "Read", time.Millisecond)
		c.metricError(m, "Read", time.Millisecond, errors.ErrNotConnected)
		c.metricTimeout(m, "Read", time.Millisecond)
	})
	require.Zero(t, allocs)
}

// goWorker runs its work again when a callback ends the goroutine, and
// closes done when the work returns or its context is done.
func TestGoWorker(t *testing.T) {
	c, logs := callbackClient(t)
	t.Run("Goexit", func(t *testing.T) {
		done := make(chan struct{})
		var runs atomic.Int32
		c.goWorker(context.Background(), "test", done, func(context.Context) {
			if runs.Add(1) < 3 {
				runtime.Goexit()
			}
		})
		<-done
		require.EqualValues(t, 3, runs.Load())
		require.Contains(t, logs.String(), "worker=test")
	})
	t.Run("ctx done", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		var runs atomic.Int32
		c.goWorker(ctx, "test", done, func(context.Context) {
			runs.Add(1)
			cancel()
			runtime.Goexit()
		})
		<-done
		require.EqualValues(t, 1, runs.Load())
	})
}

// A connection monitor that did not return closes what the client has open
// before it reports Closed, and says why.
func TestMonitorExited(t *testing.T) {
	t.Run("returned", func(t *testing.T) {
		c, logs := callbackClient(t)
		returned := true
		c.monitorExited(&returned)
		require.Empty(t, logs.String())
	})
	t.Run("Goexit", func(t *testing.T) {
		c, logs := callbackClient(t)
		done := make(chan struct{})
		go func() {
			defer close(done)
			returned := false
			defer c.monitorExited(&returned)
			runtime.Goexit()
		}()
		<-done
		require.Contains(t, logs.String(), errors.ErrCallbackExited.Error())
	})
	t.Run("panic", func(t *testing.T) {
		c, logs := callbackClient(t)
		func() {
			returned := false
			defer c.monitorExited(&returned)
			panic("monitor")
		}()
		require.Contains(t, logs.String(), errors.ErrCallbackPanicked.Error())
		require.Contains(t, logs.String(), "callback=\"connection monitor\"")
	})
}

// A Publish request whose goroutine a callback ends (runtime.Goexit) gives
// its place back: the publish loop goes on sending requests, two at a time
// for one subscription.
func TestMonitorSubscriptions_RequestExits(t *testing.T) {
	c, err := NewClient("opc.tcp://example.com:4840", InsecureNoSecurity(), MaxPublishRequests(3))
	require.NoError(t, err)
	c.setSession(&Session{})
	c.subMux.Lock()
	c.subs[1] = &Subscription{}
	c.subMux.Unlock()
	var calls atomic.Int32
	hook := func(ctx context.Context, cl *Client, _ []*ua.SubscriptionAcknowledgement) (*ua.PublishResponse, error) {
		if cl != c {
			return nil, ua.StatusBadServerNotConnected
		}
		if calls.Add(1) <= 5 {
			runtime.Goexit()
		}
		<-ctx.Done()
		return nil, ctx.Err()
	}
	prev := publishRequestFn.Swap(&hook)
	cleanup.Register(t, func() { publishRequestFn.Store(prev) })

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	c.setPublishPaused(false)
	go func() {
		defer close(done)
		c.monitorSubscriptions(ctx)
	}()
	require.Eventually(t, func() bool { return calls.Load() == 7 }, 10*time.Second, time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("the publish loop did not stop")
	}
}

type panicPolicy struct{}

func (panicPolicy) ShouldRetry(int, error) (bool, time.Duration) { panic("ShouldRetry") }

// A RetryPolicy that panics retries nothing; the panic is logged.
func TestShouldRetryPanicRecovered(t *testing.T) {
	c, logs := callbackClient(t)
	retry, delay := c.callShouldRetry(panicPolicy{}, 0, errors.ErrNotConnected)
	require.False(t, retry)
	require.Zero(t, delay)
	require.Contains(t, logs.String(), "callback=RetryPolicy.ShouldRetry")
}

// At most maxUntrustedDecisions decisions run at a time: another
// certificate is refused at once.
func TestUntrustedDecisionsBounded(t *testing.T) {
	c, _ := callbackClient(t)
	release := make(chan struct{})
	entered := make(chan struct{}, maxUntrustedDecisions)
	c.cfg.certValidator.onUntrusted = func([]*x509.Certificate) error {
		entered <- struct{}{}
		<-release
		return nil
	}
	errs := make(chan error, maxUntrustedDecisions)
	for range maxUntrustedDecisions {
		go func() { errs <- c.askUntrusted(context.Background(), nil) }()
	}
	for range maxUntrustedDecisions {
		<-entered
	}
	require.ErrorIs(t, c.askUntrusted(context.Background(), nil), ua.StatusBadResourceUnavailable)
	close(release)
	for range maxUntrustedDecisions {
		require.NoError(t, <-errs)
	}
	c.closeDecisions(context.Background())
	require.ErrorIs(t, c.askUntrusted(context.Background(), nil), ua.StatusBadCertificateUntrusted)
}

// A caller that stops waiting refuses the certificate.
func TestUntrustedDecisionCancelled(t *testing.T) {
	c, _ := callbackClient(t)
	release := make(chan struct{})
	c.cfg.certValidator.onUntrusted = func([]*x509.Certificate) error {
		<-release
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := c.askUntrusted(ctx, nil)
	require.ErrorIs(t, err, context.Canceled)
	require.ErrorIs(t, err, ua.StatusBadCertificateUntrusted)
	close(release)
	c.closeDecisions(context.Background())
}

// A refused session check drops the session it checked, not one that
// replaced it meanwhile.
func TestApplySessionCheckStale(t *testing.T) {
	c, _ := callbackClient(t)
	now := &Session{}
	c.setSession(now)
	c.applySessionCheck(sessionCheck{s: &Session{}, err: ua.StatusBadCertificateUntrusted}, nil, nil)
	require.Same(t, now, c.Session())
	c.applySessionCheck(sessionCheck{s: now, err: ua.StatusBadCertificateUntrusted}, nil, nil)
	require.Nil(t, c.Session())
}
