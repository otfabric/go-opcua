// SPDX-License-Identifier: MIT

package opcua_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"io"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/ua"
)

// runToEnd runs f on a goroutine of its own and reports whether f returned
// (false: the goroutine was ended by runtime.Goexit).
func runToEnd(f func()) (returned bool) {
	done := make(chan bool, 1)
	go func() {
		ok := false
		defer func() { done <- ok }()
		f()
		ok = true
	}()
	return <-done
}

// goroutinesIn counts the goroutines whose stack has fn.
func goroutinesIn(fn string) int {
	buf := make([]byte, 1<<22)
	buf = buf[:runtime.Stack(buf, true)]
	n := 0
	for _, g := range bytes.Split(buf, []byte("\n\n")) {
		if bytes.Contains(g, []byte(fn)) {
			n++
		}
	}
	return n
}

// untrustedServer starts a server whose certificate the trust list of the
// client does not contain, and returns the options of a client of it with
// the handler h.
func untrustedServer(t *testing.T) (string, func(h opcua.UntrustedCertificateHandler, extra ...opcua.Option) []opcua.Option) {
	url, _, opts := untrustedServerList(t)
	return url, opts
}

// untrustedServerList is untrustedServer that also returns the trust list of
// the client.
func untrustedServerList(t *testing.T) (string, *ua.TrustListDataType, func(h opcua.UntrustedCertificateHandler, extra ...opcua.Option) []opcua.Option) {
	t.Helper()
	p := newRenewalPKI(t, 12*time.Hour, 12*time.Hour, 12*time.Hour, 12*time.Hour)
	_, ep, url := renewalServer(t, p.server)
	none := p.list(t)
	none.TrustedCertificates, none.IssuerCertificates = nil, [][]byte{p.root.Cert, p.inter.Cert}
	return url, none, func(h opcua.UntrustedCertificateHandler, extra ...opcua.Option) []opcua.Option {
		return renewalClientOpts(t, ep, append([]opcua.Option{opcua.TrustList(none), opcua.OnUntrustedCertificate(h)}, extra...)...)
	}
}

// An UntrustedCertificateHandler that panics refuses the certificate. It
// runs on a goroutine of the client: one that ends its goroutine
// (runtime.Goexit) refuses the certificate too, Connect returns, and nothing
// is left open: the client is closed, the secure channel too, and its
// renewal does not run.
func TestUntrustedHandlerFailsAtConnect(t *testing.T) {
	url, opts := untrustedServer(t)
	t.Run("panic", func(t *testing.T) {
		c, err := opcua.NewClient(url, opts(func([]*x509.Certificate) error { panic("handler") })...)
		require.NoError(t, err)
		err = c.Connect(context.Background())
		require.ErrorIs(t, err, errors.ErrCallbackPanicked)
		require.ErrorIs(t, err, ua.StatusBadCertificateUntrusted)
		require.Equal(t, opcua.Closed, c.State())
		require.Nil(t, c.SecureChannel())
	})
	t.Run("Goexit", func(t *testing.T) {
		var states []opcua.ConnState
		c, err := opcua.NewClient(url, opts(func([]*x509.Certificate) error { runtime.Goexit(); return nil },
			opcua.WithConnStateHandler(func(s opcua.ConnState) { states = append(states, s) }))...)
		require.NoError(t, err)
		err = c.Connect(context.Background())
		require.ErrorIs(t, err, errors.ErrCallbackExited)
		require.ErrorIs(t, err, ua.StatusBadCertificateUntrusted)
		require.Equal(t, opcua.Closed, c.State())
		require.Equal(t, []opcua.ConnState{opcua.Connecting, opcua.Closed}, states)
		require.Nil(t, c.SecureChannel())
		require.Eventually(t, func() bool { return goroutinesIn("uasc.(*SecureChannel).scheduleRenewal") == 0 }, recoveryTimeout, 10*time.Millisecond,
			"the renewal of the channel the handler did not accept")
	})
}

// A handler that ends its goroutine at a scheduled renewal refuses the
// renewal: the channel closes and the client reconnects, asking the handler
// again. One that always does refuses every reconnect: the client stays
// without a connection, and the connection monitor goes on.
func TestUntrustedHandlerExitsAtRenewal(t *testing.T) {
	url, opts := untrustedServer(t)
	for _, tt := range []struct {
		name   string
		always bool
	}{{"once", false}, {"always", true}} {
		t.Run(tt.name, func(t *testing.T) {
			var connected atomic.Bool
			var exits atomic.Int32
			c, err := opcua.NewClient(url, opts(func([]*x509.Certificate) error {
				if connected.Load() && (tt.always || exits.Load() == 0) {
					exits.Add(1)
					runtime.Goexit()
				}
				return nil
			}, opcua.AutoReconnect(true), opcua.Lifetime(time.Second))...)
			require.NoError(t, err)
			defer func() { _ = c.Close(context.Background()) }()
			require.NoError(t, c.Connect(context.Background()))
			connected.Store(true)
			if !tt.always {
				require.Eventually(t, func() bool { return exits.Load() == 1 && c.State() == opcua.Connected && readCurrentTime(c) == nil },
					recoveryTimeout, 20*time.Millisecond, "reconnected after the renewal was refused")
				return
			}
			require.Eventually(t, func() bool { return exits.Load() >= 2 }, recoveryTimeout, 20*time.Millisecond, "the renewal and a reconnect")
			require.Error(t, readCurrentTime(c))
			require.NotEqual(t, opcua.Closed, c.State(), "the monitor goes on")
		})
	}
}

// A handler that ends its goroutine in SetTrustList refuses the certificate
// of the connection, which is closed; SetTrustList returns.
func TestUntrustedHandlerExitsInSetTrustList(t *testing.T) {
	url, none, opts := untrustedServerList(t)
	var exit atomic.Bool
	c := connectCovClient(t, url, opts(func([]*x509.Certificate) error {
		if exit.Load() {
			runtime.Goexit()
		}
		return nil
	})...)
	sc := c.SecureChannel()
	require.NotNil(t, sc)
	exit.Store(true)
	require.True(t, runToEnd(func() { _ = c.SetTrustList(none) }))
	select {
	case <-sc.Disconnected():
	case <-time.After(recoveryTimeout):
		t.Fatal("the connection is still open")
	}
	waitState(t, c, opcua.Closed) // without AutoReconnect
}

// Over opc.https a handler that ends its goroutine in Connect leaves nothing
// open, and one that ends the goroutine of the periodic check of the server
// certificate refuses it: the client reconnects.
func TestUntrustedHandlerExitsHTTPS(t *testing.T) {
	p := newRenewalPKI(t, 12*time.Hour, 12*time.Hour, 12*time.Hour, 12*time.Hour)
	ep, url := renewalHTTPS(t, p.server)
	none := p.list(t)
	none.TrustedCertificates, none.IssuerCertificates = nil, [][]byte{p.root.Cert, p.inter.Cert}
	opts := func(h opcua.UntrustedCertificateHandler, extra ...opcua.Option) []opcua.Option {
		return renewalClientOpts(t, ep, append([]opcua.Option{opcua.TLSConfig(testutil.TLS(t).ClientConfig()), opcua.TrustList(none), opcua.OnUntrustedCertificate(h)}, extra...)...)
	}
	t.Run("Connect", func(t *testing.T) {
		c, err := opcua.NewClient(url, opts(func([]*x509.Certificate) error { runtime.Goexit(); return nil })...)
		require.NoError(t, err)
		require.ErrorIs(t, c.Connect(context.Background()), errors.ErrCallbackExited)
		require.Equal(t, opcua.Closed, c.State())
		require.Nil(t, c.SecureChannel())
	})
	t.Run("check", func(t *testing.T) {
		var connected atomic.Bool
		var exits atomic.Int32
		c := connectCovClient(t, url, opts(func([]*x509.Certificate) error {
			if connected.Load() && exits.CompareAndSwap(0, 1) {
				runtime.Goexit()
			}
			return nil
		}, opcua.AutoReconnect(true), opcua.Lifetime(400*time.Millisecond))...)
		connected.Store(true)
		require.Eventually(t, func() bool { return exits.Load() == 1 && c.State() == opcua.Connected && readCurrentTime(c) == nil },
			recoveryTimeout, 20*time.Millisecond, "reconnected after the check")
	})
}

// A ConnStateHandler runs on a goroutine of its own, not on the connection
// monitor: one that ends its goroutine (runtime.Goexit) stops nothing, the
// client reconnects and the handler gets the states that follow.
func TestConnStateHandlerExitsOnMonitor(t *testing.T) {
	_, url := newScriptedServer(t, nil)
	var armed atomic.Bool
	var mu sync.Mutex
	var seen []opcua.ConnState
	exited := -1 // the index of the state whose handler ended its goroutine
	c := newCovClient(t, url, opcua.AutoReconnect(true), opcua.ReconnectInterval(20*time.Millisecond),
		opcua.WithConnStateHandler(func(s opcua.ConnState) {
			mu.Lock()
			seen = append(seen, s)
			exit := armed.Load() && s == opcua.Disconnected && exited < 0
			if exit {
				exited = len(seen) - 1
			}
			mu.Unlock()
			if exit {
				runtime.Goexit()
			}
		}))
	require.NoError(t, c.Connect(context.Background()))
	armed.Store(true)
	// The handler gets the latest state only: a reconnect that is faster than
	// its goroutine hides the Disconnected, so lose the channel until it saw one.
	hasExited := func() bool {
		mu.Lock()
		defer mu.Unlock()
		return exited >= 0
	}
	require.Eventually(t, func() bool {
		if hasExited() {
			return true
		}
		if c.State() == opcua.Connected && readCurrentTime(c) == nil {
			c.TestingInjectChannelError(io.EOF)
		}
		return false
	}, recoveryTimeout, 100*time.Millisecond, "the handler saw the loss")
	require.Eventually(t, func() bool { return c.State() == opcua.Connected && readCurrentTime(c) == nil },
		recoveryTimeout, 20*time.Millisecond, "reconnected")
	armed.Store(false)
	// The handler gets the states on its own goroutine, the latest one
	// winning: wait until it has Connected before Close can supersede it.
	require.Eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return exited >= 0 && slices.Contains(seen[exited+1:], opcua.Connected)
	}, recoveryTimeout, 5*time.Millisecond, "the handler saw the reconnect")
	require.NoError(t, c.Close(context.Background()))
	mu.Lock()
	defer mu.Unlock()
	require.GreaterOrEqual(t, exited, 2, "%v", seen)
	require.Contains(t, seen[:exited], opcua.Connected, "%v", seen)
	require.Contains(t, seen[exited+1:], opcua.Connected, "the states after the Goexit: %v", seen)
	require.Equal(t, opcua.Closed, seen[len(seen)-1], "%v", seen)
}

// failMetrics panics in every method, and ends the goroutine (runtime.Goexit)
// of the first Read in OnRequest.
type failMetrics struct {
	armed atomic.Bool
	reads atomic.Int32
}

func (m *failMetrics) OnRequest(svc string) {
	if svc == "Read" && m.armed.Load() && m.reads.Add(1) == 1 {
		runtime.Goexit()
	}
	panic("OnRequest")
}
func (*failMetrics) OnResponse(string, time.Duration)     { panic("OnResponse") }
func (*failMetrics) OnError(string, time.Duration, error) { panic("OnError") }
func (*failMetrics) OnTimeout(string, time.Duration)      { panic("OnTimeout") }

// ClientMetrics that panic change no result. One that ends the goroutine of
// a request ends that request only.
func TestClientMetricsFail(t *testing.T) {
	_, url := newScriptedServer(t, nil)
	m := &failMetrics{}
	c := connectCovClient(t, url, opcua.WithMetrics(m))
	m.armed.Store(true)
	require.False(t, runToEnd(func() { _ = readCurrentTime(c) }))
	require.NoError(t, readCurrentTime(c))
	_, err := c.WriteValue(context.Background(), ua.NewNumericNodeID(0, 2258), &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(int32(1))})
	require.NoError(t, err, "a Bad result, not an error")
}

// The UntrustedCertificateHandler runs without a lock of the client:
// SetTrustList does not wait for it, and the check made with the replaced
// list runs again. A list replaced at every check fails the connection.
func TestUntrustedHandlerWithoutTrustLock(t *testing.T) {
	url, none, opts := untrustedServerList(t)
	entered, release := make(chan struct{}), make(chan struct{})
	var asked atomic.Int32
	c, err := opcua.NewClient(url, opts(func([]*x509.Certificate) error {
		if asked.Add(1) == 1 {
			close(entered)
			<-release
		}
		return nil
	})...)
	require.NoError(t, err)
	defer func() { _ = c.Close(context.Background()) }()
	connected := make(chan error, 1)
	go func() { connected <- c.Connect(context.Background()) }()
	<-entered
	set := make(chan error, 1)
	go func() { set <- c.SetTrustList(none) }()
	select {
	case err := <-set:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		close(release)
		t.Fatal("SetTrustList waited for the UntrustedCertificateHandler")
	}
	close(release)
	require.NoError(t, <-connected)
	// The channel twice (the first check was made with the replaced list),
	// the certificate of the session once.
	require.Equal(t, int32(3), asked.Load(), "asked again with the new list")

	var c2 *opcua.Client
	var asked2 atomic.Int32
	c2, err = opcua.NewClient(url, opts(func([]*x509.Certificate) error {
		asked2.Add(1)
		return c2.SetTrustList(none)
	})...)
	require.NoError(t, err)
	err = c2.Connect(context.Background())
	require.ErrorIs(t, err, ua.StatusBadCertificateUntrusted)
	require.ErrorContains(t, err, "the trust list changed")
	require.Equal(t, int32(3), asked2.Load())
}

// A handler that does not decide within UntrustedCertificateWait refuses the
// certificate; a wait that is not positive is an error.
func TestUntrustedHandlerWait(t *testing.T) {
	url, opts := untrustedServer(t)
	release := make(chan struct{})
	defer close(release)
	c, err := opcua.NewClient(url, opts(func([]*x509.Certificate) error {
		<-release
		return nil
	}, opcua.UntrustedCertificateWait(50*time.Millisecond))...)
	require.NoError(t, err)
	err = c.Connect(context.Background())
	require.ErrorIs(t, err, ua.StatusBadTimeout)
	require.ErrorIs(t, err, ua.StatusBadCertificateUntrusted)
	_, err = opcua.NewClient(url, opcua.UntrustedCertificateWait(0))
	require.Error(t, err)
}
