package server

import (
	"bytes"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
)

// TestSessionBrokerLogsNoAuthenticationToken: the authentication token is a
// secret (Part 4 §7.35). A lookup that finds no session, of a token that never
// named one or of the token of a session that was closed, is logged without it.
func TestSessionBrokerLogsNoAuthenticationToken(t *testing.T) {
	var buf bytes.Buffer
	sb := newSessionBroker(slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))

	s := sb.NewSession()
	closed := s.AuthTokenID
	require.NoError(t, sb.Close(closed))
	unknown := newAuthenticationToken()

	for _, tok := range []*ua.NodeID{closed, unknown} {
		require.Nil(t, sb.Session(tok))
		require.NoError(t, sb.Close(tok))
	}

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
}
