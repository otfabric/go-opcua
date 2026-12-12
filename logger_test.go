// SPDX-License-Identifier: MIT

package opcua

import (
	"context"
	"log/slog"
	"testing"
)

func TestDefaultLoggerIsSilent(t *testing.T) {
	t.Parallel()
	cfg, err := ApplyConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.logger != nil {
		t.Fatal("the default logger discards: nil")
	}
	if cfg.logger.Enabled(context.Background(), slog.LevelDebug) {
		t.Fatal("default logger should be disabled at Debug")
	}
	if cfg.logger.Enabled(context.Background(), slog.LevelError) {
		t.Fatal("default logger should be disabled at Error")
	}
}

func TestWithLoggerNilRestoresSilent(t *testing.T) {
	t.Parallel()
	cfg, err := ApplyConfig(WithLogger(slog.Default()), WithLogger(nil))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.logger.Enabled(context.Background(), slog.LevelInfo) {
		t.Fatal("WithLogger(nil) should restore silent default")
	}
}
