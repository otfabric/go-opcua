// SPDX-License-Identifier: MIT

package ua

import (
	"bytes"
	"context"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/callback"
)

// TestLogRedactsIdentityTokens: the identity tokens never reach a log
// handler of the library's loggers.
func TestLogRedactsIdentityTokens(t *testing.T) {
	var buf bytes.Buffer
	l := callback.NewLogger(slog.New(slog.NewTextHandler(&buf, nil)))
	l.Info("t", "u", &UserNameIdentityToken{Password: []byte("pw-secret")}, "i", IssuedIdentityToken{TokenData: []byte("tok-secret")}, "n", 1)
	require.NoError(t, l.Flush(context.Background()))
	require.NotContains(t, buf.String(), "secret")
	require.Contains(t, buf.String(), "u="+callback.Redacted)
	require.Contains(t, buf.String(), "n=1")
}
