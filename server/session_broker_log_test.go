package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"testing"

	"github.com/otfabric/go-opcua/internal/callback"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// TestSessionBrokerLogsNoAuthenticationToken: the authentication token is a
// secret (Part 4 §7.35). A lookup that finds no session, of a token that never
// named one or of the token of a session that was closed, is logged without it.
func TestSessionBrokerLogsNoAuthenticationToken(t *testing.T) {
	var buf bytes.Buffer
	lg := callback.NewLogger(slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	sb := newSessionBroker(lg)

	s := sb.NewSession()
	closed := s.AuthTokenID
	require.NoError(t, sb.Close(closed))
	secret := []byte("OTF-TEST-SESSION-TOKEN-5e1d08")
	unknown := ua.NewByteStringNodeID(0, secret)

	for _, tok := range []*ua.NodeID{closed, unknown} {
		require.Nil(t, sb.Session(tok))
		require.NoError(t, sb.Close(tok))
	}
	require.NoError(t, lg.Flush(context.Background()))

	out := buf.String()
	require.Contains(t, out, "sessionBroker.Session: error looking up session")
	require.Contains(t, out, "sessionBroker.Close: error looking up session")
	for _, tok := range []*ua.NodeID{closed, unknown} {
		require.NotContains(t, out, tok.String())
		require.NotContains(t, out, tok.StringID())
		j, err := tok.MarshalJSON()
		require.NoError(t, err)
		require.NotContains(t, out, string(j))
	}
	for _, enc := range []string{string(secret), base64.StdEncoding.EncodeToString(secret), hex.EncodeToString(secret)} {
		require.NotContains(t, out, enc)
	}
	// Without a request there is no correlation identifier to log.
	require.NotContains(t, out, "secure_channel_id")
}

// TestSessionBrokerLogsRequestCorrelation: a lookup for a request names the
// request by its SecureChannelId and RequestId, not by its token.
func TestSessionBrokerLogsRequestCorrelation(t *testing.T) {
	var buf bytes.Buffer
	lg := callback.NewLogger(slog.New(slog.NewJSONHandler(&buf, nil)))
	sb := newSessionBroker(lg)
	sc := uasc.NewCryptoChannel(&uasc.Config{})
	tok := ua.NewByteStringNodeID(0, []byte("OTF-TEST-SESSION-TOKEN-c41b77"))

	require.Nil(t, sb.lookup(tok, sc, 42))
	require.NoError(t, sb.closeToken(tok, sc, 43))
	require.NoError(t, lg.Flush(context.Background()))

	var recs []map[string]any
	for _, line := range bytes.Split(bytes.TrimSpace(buf.Bytes()), []byte("\n")) {
		var rec map[string]any
		require.NoError(t, json.Unmarshal(line, &rec))
		recs = append(recs, rec)
	}
	require.Len(t, recs, 2)
	for i, want := range []struct {
		msg string
		id  float64
	}{
		{"sessionBroker.Session: error looking up session", 42},
		{"sessionBroker.Close: error looking up session", 43},
	} {
		require.Equal(t, want.msg, recs[i]["msg"])
		require.Equal(t, "WARN", recs[i]["level"])
		require.EqualValues(t, sc.SecureChannelID(), recs[i]["secure_channel_id"])
		require.Equal(t, want.id, recs[i]["request_id"])
	}
	require.NotContains(t, buf.String(), "OTF-TEST-SESSION-TOKEN-c41b77")
	require.NotContains(t, buf.String(), tok.String())
}
