// SPDX-License-Identifier: MIT

package uasc

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/receipt"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uacp"
)

// withSent returns a context whose request sets sent once it may have reached
// the server.
func withSent(sent *bool) context.Context {
	return receipt.With(context.Background(), receipt.Options{Sent: func() { *sent = true }})
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestSentTCP: a request is sent once its last chunk was written.
func TestSentTCP(t *testing.T) {
	p := newCovPair(t, covNone, covOpts{})
	big := covReadRequest(16000)
	for _, tt := range []struct {
		name string
		ctx  func(context.Context) context.Context
		want bool
	}{
		{"cancelled between the chunks", func(ctx context.Context) context.Context { return &endsAfter{Context: ctx, n: 1} }, false},
		{"complete", func(ctx context.Context) context.Context { return ctx }, true},
	} {
		sent := false
		err := p.client.SendRequest(tt.ctx(withSent(&sent)), big, nil, func(ua.Response) error { return nil })
		require.Equal(t, tt.want, sent, "%s: %v", tt.name, err)
	}

	// The connection is closed: nothing of the request leaves the client.
	require.NoError(t, p.client.c.Close())
	sent := false
	require.Error(t, p.client.SendRequest(withSent(&sent), covReadRequest(1), nil, nil))
	require.False(t, sent)
}

// TestIncompleteWrite: what a failed write tells of the chunk.
func TestIncompleteWrite(t *testing.T) {
	op := func(err error) error { return &net.OpError{Op: "write", Err: err} }
	sc := &SecureChannel{c: &uacp.Conn{}}
	for _, tt := range []struct {
		n    int
		err  error
		want bool
	}{
		{10, nil, false},
		{0, op(net.ErrClosed), true},
		{0, io.ErrClosedPipe, true},
		{0, op(syscall.EPIPE), true},
		{9, op(syscall.ECONNRESET), true},
		{10, op(syscall.ECONNRESET), false},
		{0, op(os.ErrDeadlineExceeded), false},
	} {
		require.Equal(t, tt.want, sc.incomplete(tt.n, 10, tt.err), "%d bytes, %v", tt.n, tt.err)
	}
}

// TestSentHTTPS: a request is sent once it had a connection, or when the
// http.RoundTripper of the application does not tell.
func TestSentHTTPS(t *testing.T) {
	refused, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := refused.Addr().String()
	require.NoError(t, refused.Close())
	cut := newHTTPSPeer(t, func(w http.ResponseWriter, _ *http.Request, _ ua.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			_ = conn.Close()
		}
	})
	for _, tt := range []struct {
		name, url string
		client    *http.Client
		want      bool
	}{
		{"no connection", "opc.https://" + addr, nil, false},
		{"connection lost", cut.endpoint(), cut.Client(), true},
		{"other round tripper", "opc.https://" + addr, &http.Client{Transport: roundTripper(func(*http.Request) (*http.Response, error) { return nil, io.EOF })}, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			sc, err := NewHTTPSChannel(tt.url, tt.client, noneConfig(), make(chan error, 1))
			require.NoError(t, err)
			defer func() { _ = sc.Close() }()
			sent := false
			err = sc.SendRequest(withSent(&sent), &ua.ReadRequest{}, nil, func(ua.Response) error { return nil })
			require.ErrorIs(t, err, io.EOF)
			require.Equal(t, tt.want, sent)
		})
	}
	require.True(t, tellsConn(nil))
	require.True(t, tellsConn(&http.Transport{}))
	require.False(t, tellsConn(roundTripper(nil)))
}

// TestSentWebSocketJSON: a request is sent once it was written.
func TestSentWebSocketJSON(t *testing.T) {
	peer, reqs := newHeldPeer(t)
	sc, _ := peer.channel(t)
	sent := false
	done := make(chan error, 1)
	ctx, cancel := context.WithCancel(withSent(&sent))
	go func() {
		done <- sc.SendRequest(ctx, &ua.ReadRequest{}, nil, func(ua.Response) error { return nil })
	}()
	<-reqs
	cancel()
	require.ErrorIs(t, <-done, context.Canceled)
	require.True(t, sent, "the server has it")

	m := sc.direct.ws
	m.dial = func(context.Context) (uacp.MessageConn, error) { return nil, fmt.Errorf("no route: %w", io.EOF) }
	m.fail(io.EOF)
	sent = false
	require.Error(t, sc.SendRequest(withSent(&sent), &ua.ReadRequest{}, nil, func(ua.Response) error { return nil }))
	require.False(t, sent, "there is no connection")
}
