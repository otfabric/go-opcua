// SPDX-License-Identifier: MIT

package opcua

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/internal/callback"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// TestClient_SessionTokenNotLogged runs a subscription with the client
// logging at Debug. The AuthenticationToken of the session is a secret (Part 4
// §7.35): no encoding of it is in the client's log, also not in the Publish
// requests, whose headers carry it.
func TestClient_SessionTokenNotLogged(t *testing.T) {
	t.Parallel()
	srv, err := server.New(server.InsecureNoSecurity(), server.EnableAuthMode(ua.UserTokenTypeAnonymous), server.EndPoint("localhost", 0))
	require.NoError(t, err)
	require.NoError(t, srv.Start(context.Background()))
	cleanup.Register(t, func() { _ = srv.Close() })

	logs := &syncBuffer{}
	c := dynClient(t, fmt.Sprintf("opc.tcp://localhost:%d", srv.Port()),
		WithLogger(slog.New(callback.SyncHandler{Handler: slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})})))
	s := c.Session()
	require.NotNil(t, s)
	tok := s.resp.AuthenticationToken
	require.NotNil(t, tok)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sub, err := c.Subscribe(ctx, &SubscriptionParameters{Interval: 20 * time.Millisecond}, make(chan *PublishNotificationData, 16))
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		return strings.Count(logs.String(), "publish: publish request") >= 2
	}, 5*time.Second, 10*time.Millisecond, "the Publish requests are logged")
	require.NoError(t, sub.Cancel(ctx))
	require.NoError(t, c.Close(ctx))

	out := logs.String()
	j, err := tok.MarshalJSON()
	require.NoError(t, err)
	encs := []string{tok.String(), tok.StringID(), string(j)}
	if tok.Type() == ua.NodeIDTypeByteString {
		b, err := base64.StdEncoding.DecodeString(tok.StringID())
		require.NoError(t, err)
		encs = append(encs, base64.RawStdEncoding.EncodeToString(b), base64.URLEncoding.EncodeToString(b), hex.EncodeToString(b))
	}
	for _, enc := range encs {
		require.NotContains(t, out, enc)
	}
}
