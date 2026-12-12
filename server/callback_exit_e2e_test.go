// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"net"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// exitingReads is an AccessController that ends the goroutine (runtime.Goexit)
// when it is asked whether a node in exit may be read.
type exitingReads struct {
	server.DefaultAccessController
	exit *ua.NodeID
}

func (c *exitingReads) CheckRead(_ context.Context, _ *server.Session, nid *ua.NodeID) ua.StatusCode {
	if nid.Equal(c.exit) {
		runtime.Goexit()
	}
	return ua.StatusOK
}

// exitRead reads the Value of nid.
func exitRead(c *opcua.Client, nid *ua.NodeID) (*ua.ReadResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return c.Read(ctx, &ua.ReadRequest{NodesToRead: []*ua.ReadValueID{{NodeID: nid, AttributeID: ua.AttributeIDValue}}})
}

// TestCallbackExitRequest: a request whose AccessController ends the
// goroutine is answered with Bad_InternalError and releases its place; the
// session and the others go on, with requests handled in parallel and one at
// a time.
func TestCallbackExitRequest(t *testing.T) {
	for name, opts := range map[string][]server.Option{
		"parallel": nil,
		"serial":   {server.WithParallelSessions(false)},
	} {
		t.Run(name, func(t *testing.T) {
			ac := &exitingReads{}
			var a, b *server.Node
			f := newEnforcement(t, func(f *enforcement) {
				a = f.ns.AddNewVariableStringNode("exit_a", int32(1))
				b = f.ns.AddNewVariableStringNode("exit_b", int32(2))
			}, append([]server.Option{server.WithAccessController(ac)}, opts...)...)
			ac.exit = a.ID()
			c1, c2 := f.client(t, ""), f.client(t, "")
			for range 2 {
				_, err := exitRead(c1, a.ID())
				require.ErrorIs(t, err, ua.StatusBadInternalError)
			}
			for _, c := range []*opcua.Client{c1, c2} {
				r, err := exitRead(c, b.ID())
				require.NoError(t, err)
				require.Equal(t, int32(2), r.Results[0].Value.Value())
			}
			require.Eventually(t, func() bool { return f.srv.ResourceUsage().RequestsInFlight == 0 }, 10*time.Second, 5*time.Millisecond)
		})
	}
}

// exitingConnections ends the goroutine in OnConnectionOpened while armed.
type exitingConnections struct {
	server.BaseSessionObserver
	armed atomic.Bool
}

func (o *exitingConnections) OnConnectionOpened(net.Addr) {
	if o.armed.Load() {
		runtime.Goexit()
	}
}

// TestCallbackExitConnectionObserver: a SessionObserver that ends the
// goroutine is called on a goroutine of its own, after the connection opened:
// the connection is served, and so are the calls that follow.
func TestCallbackExitConnectionObserver(t *testing.T) {
	obs := &exitingConnections{}
	f := newEnforcement(t, nil, server.WithSessionObserver(obs))
	obs.armed.Store(true)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := opcua.GetEndpoints(ctx, f.url)
	require.NoError(t, err)
	obs.armed.Store(false)
	c := f.client(t, "")
	_, err = exitRead(c, ua.NewNumericNodeID(0, 2259))
	require.NoError(t, err)
}

// TestCallbackExitClientCertificateValidator: a ClientCertificateValidator
// that panics or ends the goroutine refuses the client, which is told
// Bad_SecurityChecksFailed; the channel is gone and the next client is
// validated.
func TestCallbackExitClientCertificateValidator(t *testing.T) {
	p, err := testpki.Get()
	require.NoError(t, err)
	client := p.ECC.Client[testpki.CurveP256]
	for _, how := range []string{"panic", "goexit"} {
		t.Run(how, func(t *testing.T) {
			var armed atomic.Bool
			rec := &eventRecorder{}
			var srv *server.Server
			url := renewalServer(t, func(s *server.Server) { srv = s },
				server.WithClientCertificateValidator(func([]byte) error {
					if armed.Load() {
						if how == "panic" {
							panic("validator")
						}
						runtime.Goexit()
					}
					return nil
				}),
				server.WithSessionObserver(rec),
			)
			armed.Store(true)
			_, err := renewalDial(t, url, client, opcua.DialTimeout(10*time.Second), opcua.RequestTimeout(10*time.Second))
			require.ErrorIs(t, err, ua.StatusBadSecurityChecksFailed)
			rej := rec.wait(t, "rejected", 1)[0].rejected
			require.Equal(t, ua.StatusBadInternalError, rej.Status)
			require.Eventually(t, func() bool { return srv.ResourceUsage().SecureChannels == 0 }, 10*time.Second, 5*time.Millisecond)
			armed.Store(false)
			renewalConnect(t, url, client)
		})
	}
}
