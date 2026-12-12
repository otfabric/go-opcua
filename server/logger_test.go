// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDefaultServerLoggerIsSilent(t *testing.T) {
	s, err := New(InsecureNoSecurity())
	require.NoError(t, err)
	require.Nil(t, s.cfg.logger, "the default discards")
	require.False(t, s.cfg.logger.Enabled(context.Background(), slog.LevelError))
}

func TestSetLoggerNilRestoresSilent(t *testing.T) {
	s, err := New(InsecureNoSecurity(), SetLogger(slog.Default()), SetLogger(nil))
	require.NoError(t, err)
	require.False(t, s.cfg.logger.Enabled(context.Background(), slog.LevelInfo))
}

func TestWithSlogLoggerNilRestoresSilent(t *testing.T) {
	s, err := New(InsecureNoSecurity(), WithSlogLogger(slog.Default()), WithSlogLogger(nil))
	require.NoError(t, err)
	require.False(t, s.cfg.logger.Enabled(context.Background(), slog.LevelInfo))
}
