// SPDX-License-Identifier: MIT

package opcua

import (
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestDurationOf: a Duration out of the range of a time.Duration is the
// nearest one on every processor.
func TestDurationOf(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		ms   float64
		want time.Duration
	}{
		{0, 0},
		{1.5, 1500 * time.Microsecond},
		{-2, -2 * time.Millisecond},
		{math.NaN(), 0},
		{1e300, math.MaxInt64},
		{math.Inf(1), math.MaxInt64},
		{-1e300, math.MinInt64},
		{math.Inf(-1), math.MinInt64},
	} {
		require.Equal(t, tc.want, durationOf(tc.ms), "%v", tc.ms)
	}
}
