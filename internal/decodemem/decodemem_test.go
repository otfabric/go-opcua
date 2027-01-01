// SPDX-License-Identifier: MIT

package decodemem

import (
	"math"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestBound(t *testing.T) {
	require.Zero(t, Bound(0))
	require.Equal(t, 256*100, Bound(100))
	require.Equal(t, 1<<20, Bound(4096))
	require.Equal(t, 17*(2<<20)+16<<20, Bound(2<<20))
	require.LessOrEqual(t, Bound(math.MaxInt32), math.MaxInt)
	require.Positive(t, Bound(math.MaxInt32))
}
