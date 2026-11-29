// SPDX-License-Identifier: MIT

package server

import (
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
)

// TestRestartVersion: the version a restart has is that of the configuration, and
// the next one where the restart brings back a part of it (Part 4 §7.43).
func TestRestartVersion(t *testing.T) {
	for _, tc := range []struct {
		v     uint32
		whole bool
		want  uint32
	}{{0, true, 0}, {0, false, 0}, {7, true, 7}, {7, false, 8}, {math.MaxUint32, true, math.MaxUint32}, {math.MaxUint32 - 1, false, math.MaxUint32}} {
		got, err := restartVersion(tc.v, tc.whole)
		require.NoError(t, err)
		require.Equal(t, tc.want, got)
	}
	_, err := restartVersion(math.MaxUint32, false)
	require.ErrorIs(t, err, ErrPubSubVersionExhausted)
	require.ErrorIs(t, err, ua.StatusBadConfigurationError)
}

func TestVersionTime(t *testing.T) {
	epoch := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	require.Equal(t, uint32(1), versionTime(epoch))
	require.Equal(t, uint32(1), versionTime(epoch.Add(-time.Hour)))
	require.Equal(t, uint32(60), versionTime(epoch.Add(time.Minute)))
	require.Equal(t, uint32(math.MaxUint32), versionTime(time.Date(3000, 1, 1, 0, 0, 0, 0, time.UTC)))
}
