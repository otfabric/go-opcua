// SPDX-License-Identifier: MIT

package server_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/internal/callback"

	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// lockedBuffer is a bytes.Buffer the server's goroutines may write to.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestServer_UnknownAuthenticationTokenNotLogged sends requests whose
// AuthenticationToken names no session over a live secure channel, with the
// server logging at Debug. The server refuses them, and no encoding of the
// token, a secret (Part 4 §7.35), is in its log.
func TestServer_UnknownAuthenticationTokenNotLogged(t *testing.T) {
	t.Parallel()
	secret := []byte("OTF-TEST-SESSION-TOKEN-7f3a9c")
	tok := ua.NewByteStringNodeID(0, secret)

	logs := &lockedBuffer{}
	srv, err := server.New(
		server.EndPoint("localhost", 0),
		server.InsecureNoSecurity(),
		server.EnableAuthMode(ua.UserTokenTypeAnonymous),
		server.SetLogger(slog.New(callback.SyncHandler{Handler: slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})})),
	)
	require.NoError(t, err)
	require.NoError(t, srv.Start(context.Background()))
	cleanup.Register(t, func() { _ = srv.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c := testutil.NewTestClient(t, srv.Endpoints()[0].EndpointURL)
	cleanup.Register(t, func() { _ = c.Close(context.Background()) })
	sc := c.SecureChannel()
	require.NotNil(t, sc)

	for _, req := range []ua.Request{
		&ua.ReadRequest{NodesToRead: []*ua.ReadValueID{{NodeID: ua.NewNumericNodeID(0, 2258), AttributeID: ua.AttributeIDValue}}},
		&ua.CloseSessionRequest{DeleteSubscriptions: true},
	} {
		var status ua.StatusCode
		err := sc.SendRequest(ctx, req, tok, func(r ua.Response) error {
			status = r.Header().ServiceResult
			return nil
		})
		if err == nil {
			require.Equal(t, ua.StatusBadSessionIDInvalid, status, "%T", req)
		} else {
			require.ErrorIs(t, err, ua.StatusBadSessionIDInvalid, "%T", req)
		}
	}
	// The client's own session still works: the refusals were logged and
	// answered before the next request on the channel.
	_, err = c.Read(ctx, &ua.ReadRequest{NodesToRead: []*ua.ReadValueID{{NodeID: ua.NewNumericNodeID(0, 2258), AttributeID: ua.AttributeIDValue}}})
	require.NoError(t, err)

	out := logs.String()
	j, err := tok.MarshalJSON()
	require.NoError(t, err)
	for _, enc := range []string{
		string(secret),
		base64.StdEncoding.EncodeToString(secret),
		base64.RawStdEncoding.EncodeToString(secret),
		base64.URLEncoding.EncodeToString(secret),
		hex.EncodeToString(secret),
		tok.String(),
		tok.StringID(),
		string(j),
	} {
		require.NotContains(t, out, enc)
	}
}
