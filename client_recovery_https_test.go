// SPDX-License-Identifier: MIT

package opcua_test

import (
	"fmt"
	"io"
	"net"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/testport"
	"github.com/otfabric/go-opcua/ua"
)

// relay forwards TCP connections to a target, and can be taken away: the
// clients are then refused.
type relay struct {
	target string

	mu    sync.Mutex
	ln    net.Listener
	conns map[net.Conn]struct{}
}

// up starts listening on addr.
func (r *relay) up(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ln, r.conns = ln, map[net.Conn]struct{}{}
	go func() {
		for {
			in, err := ln.Accept()
			if err != nil {
				return
			}
			out, err := net.Dial("tcp", r.target)
			if err != nil {
				_ = in.Close()
				continue
			}
			r.mu.Lock()
			r.conns[in], r.conns[out] = struct{}{}, struct{}{}
			r.mu.Unlock()
			for _, p := range [][2]net.Conn{{in, out}, {out, in}} {
				go func() {
					_, _ = io.Copy(p[0], p[1])
					_ = p[0].Close()
					_ = p[1].Close()
				}()
			}
		}
	}()
	return nil
}

// down stops listening and cuts the connections.
func (r *relay) down() {
	r.mu.Lock()
	defer r.mu.Unlock()
	_ = r.ln.Close()
	for c := range r.conns {
		_ = c.Close()
	}
}

// On opc.https a server that cannot be reached shows in the requests, not in
// Dial. The client keeps its session however often it tries meanwhile, as it
// does on opc.tcp: "The Client shall only create a new Session if
// ActivateSession fails" (OPC 10000-4 §6.7).
//
// Regression: after 10 attempts the session was given up.
func TestRecovery_HTTPSUnreachableKeepsSession(t *testing.T) {
	t.Parallel()
	_, urls := testutil.NewTransportTestServer(t)
	u, err := url.Parse(urls.HTTPS)
	require.NoError(t, err)
	r := &relay{target: "localhost:" + u.Port()}
	addr := ""
	testport.BindTCP(t, func(port int) error {
		addr = fmt.Sprintf("localhost:%d", port)
		return r.up(addr)
	})
	cleanup.Register(t, r.down)
	u.Host = addr

	rec := &recorder{}
	opts := append(rec.options(), opcua.AutoReconnect(true), opcua.ReconnectInterval(5*time.Millisecond))
	c := testutil.NewTransportTestClient(t, u.String(), opts...)
	before := c.Session().SessionID().String()

	r.down()
	c.TestingInjectChannelError(ua.StatusBadConnectionClosed)
	time.Sleep(time.Second) // far more than 10 attempts
	require.NotEqual(t, opcua.Connected, c.State())
	require.NoError(t, r.up(addr))
	rec.waitRecovered(t, c)
	require.Equal(t, before, c.Session().SessionID().String(), "the session is kept")
}
