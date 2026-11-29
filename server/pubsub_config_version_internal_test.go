// SPDX-License-Identifier: MIT

package server

import (
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestVersionTime(t *testing.T) {
	epoch := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	require.Equal(t, uint32(1), versionTime(epoch))
	require.Equal(t, uint32(1), versionTime(epoch.Add(-time.Hour)))
	require.Equal(t, uint32(60), versionTime(epoch.Add(time.Minute)))
	require.Equal(t, uint32(math.MaxUint32), versionTime(time.Date(3000, 1, 1, 0, 0, 0, 0, time.UTC)))
}
