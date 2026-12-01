// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// TestVirtualChannelClients: the requests one client of a virtual channel has in
// flight are bounded, and do not keep another client waiting.
func TestVirtualChannelClients(t *testing.T) {
	c := newVirtualChannel(nil, nil, 0, 2)
	require.Equal(t, 2*virtualChannelClients, cap(c.w.slots))
	require.Equal(t, defaultMaxPendingResponses, newVirtualChannel(nil, nil, 0, 0).perClient)
	ctx := context.Background()

	require.True(t, c.acquire(ctx, "a", 1))
	require.True(t, c.acquire(ctx, "a", 2))
	ended, cancel := context.WithCancel(ctx)
	cancel()
	require.False(t, c.acquire(ended, "a", 3), "two are in flight")
	require.True(t, c.acquire(ctx, "b", 4), "another client")

	got := make(chan bool, 1)
	go func() { got <- c.acquire(ctx, "a", 5) }()
	select {
	case <-got:
		t.Fatal("three requests of one client are in flight")
	case <-time.After(50 * time.Millisecond):
	}
	// The answer to a request whose client has gone frees its slot too, as
	// a parked Publish request does.
	c.deliver(1, &ua.ReadResponse{})
	require.True(t, <-got)
	c.w.park(2)
	require.True(t, c.acquire(ctx, "a", 6))

	for _, id := range []uint32{4, 5, 6, 6, 99} {
		c.releaseShare(id)
	}
	require.Empty(t, c.shares)
	require.Empty(t, c.held)
}

// TestVirtualChannelClients_channelFull: a request that gets no slot of the
// channel keeps none of its client.
func TestVirtualChannelClients_channelFull(t *testing.T) {
	c := newVirtualChannel(nil, nil, 0, 1)
	for len(c.w.slots) < cap(c.w.slots) {
		require.True(t, c.w.acquire(context.Background()))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	require.False(t, c.acquire(ctx, "a", 1))
	require.Empty(t, c.shares)
	require.Empty(t, c.held)
}

func TestVirtualChannelClientOf(t *testing.T) {
	s := newTestServer()
	s.cfg.enabledSec = []security{{ua.SecurityPolicyURINone, ua.MessageSecurityModeNone}}
	v := newVirtualChannels(s, s.httpsModes())
	cleanup.Register(t, v.close)
	sess := s.sb.NewSession()
	read := func(token *ua.NodeID) ua.Request {
		return &ua.ReadRequest{RequestHeader: &ua.RequestHeader{AuthenticationToken: token}}
	}
	require.Equal(t, "session "+sess.AuthTokenID.String(), v.clientOf(read(sess.AuthTokenID), "192.0.2.1:5"))
	require.Equal(t, "address 192.0.2.1", v.clientOf(read(ua.NewNumericNodeID(0, 9)), "192.0.2.1:5"), "no session of the server")
	require.Equal(t, "address 2001:db8::1", v.clientOf(read(nil), "[2001:db8::1]:5"))
	require.Equal(t, "address pipe", v.clientOf(&ua.ReadRequest{}, "pipe"))
}

// TestHTTPSClientsInFlight: the requests of one address do not keep those of a
// session waiting.
func TestHTTPSClientsInFlight(t *testing.T) {
	s, url, c := startHTTPSServer(t)
	ch := s.hs.vc.channels[ua.SecurityPolicyURINone]
	for i := range ch.perClient {
		require.True(t, ch.acquire(context.Background(), "address 127.0.0.1", 1<<31+uint32(i)))
	}
	encode := func(token *ua.NodeID) []byte {
		b, err := uasc.EncodeServiceMessage(&ua.ReadRequest{RequestHeader: &ua.RequestHeader{Timestamp: time.Now(), AuthenticationToken: token}})
		require.NoError(t, err)
		return b
	}
	require.Equal(t, http.StatusOK, postBody(t, c, url, encode(s.sb.NewSession().AuthTokenID)))

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	require.Nil(t, s.hs.handle(ctx, "", "127.0.0.1:1", encode(nil), false), "the address has all its requests in flight")
	ch.deliver(1<<31, nil)
	require.Equal(t, http.StatusOK, postBody(t, c, url, encode(nil)))

	// A request that ends before the server takes it keeps no slot.
	ch.releaseShare(1<<31 + 1)
	held := len(ch.held)
	gone, stop := context.WithCancel(context.Background())
	stop()
	require.Nil(t, s.hs.handle(gone, "", "127.0.0.1:1", encode(nil), false))
	require.Len(t, ch.held, held)
}

// TestHTTPSRequestGone: a request whose client has gone is neither decoded nor
// handled when its turn comes.
func TestHTTPSRequestGone(t *testing.T) {
	s := newTestServer()
	gone, stop := context.WithCancel(context.Background())
	stop()
	for range cap(jsonDecodes) {
		jsonDecodes <- struct{}{}
	}
	req, fault := s.decodeDirectRequest(gone, []byte(`{}`), true)
	for range cap(jsonDecodes) {
		<-jsonDecodes
	}
	require.Nil(t, req)
	require.Nil(t, fault)

	c := newVirtualChannel(nil, nil, 0, 1)
	c.w.waiting = c.isWaiting
	require.True(t, c.w.acquire(context.Background()))
	s.handleRequest(context.Background(), inbound{w: c.w, reqID: 5})
	require.Empty(t, c.w.slots)
}

// TestHTTPSRefusedBody: the body of a request that is refused is read within
// the read timeout too.
func TestHTTPSRefusedBody(t *testing.T) {
	srv := httptest.NewServer(&httpsServer{srv: newTestServer(), readTimeout: 200 * time.Millisecond})
	cleanup.Register(t, srv.Close)
	for _, tc := range []struct{ head, status string }{
		{"PUT / HTTP/1.1\r\nContent-Type: application/octet-stream\r\n", "405"},
		{"POST / HTTP/1.1\r\nContent-Type: text/plain\r\n", "415"},
	} {
		conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", srv.Listener.Addr().String())
		require.NoError(t, err)
		require.NoError(t, conn.SetDeadline(time.Now().Add(10*time.Second)))
		_, err = io.WriteString(conn, tc.head+"Host: x\r\nContent-Length: 1000\r\n\r\npart")
		require.NoError(t, err)
		b, err := io.ReadAll(conn)
		require.NoError(t, err)
		require.True(t, strings.HasPrefix(string(b), "HTTP/1.1 "+tc.status), "%s", b)
		_ = conn.Close()
	}
}

// TestVirtualChannelsServe_notTaken: a request that ends before the server has
// taken it keeps no slot.
func TestVirtualChannelsServe_notTaken(t *testing.T) {
	for _, stop := range []string{"request", "server"} {
		t.Run(stop, func(t *testing.T) {
			s := newTestServer()
			s.cb.msgChan = make(chan inbound) // nothing takes a request
			s.cfg.enabledSec = []security{{ua.SecurityPolicyURINone, ua.MessageSecurityModeNone}}
			v := newVirtualChannels(s, s.httpsModes())
			cleanup.Register(t, v.close)
			c := v.channels[ua.SecurityPolicyURINone]
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			got := make(chan ua.Response, 1)
			go func() { got <- v.serve(ctx, "", "192.0.2.1:5", &ua.ReadRequest{}) }()
			require.Eventually(t, func() bool { return len(c.w.slots) == 1 }, 5*time.Second, time.Millisecond)
			if stop == "server" {
				v.stop()
			} else {
				cancel()
			}
			require.Nil(t, <-got)
			require.Empty(t, c.w.slots)
			require.Empty(t, c.held)
			require.Empty(t, c.shares)
		})
	}
}
