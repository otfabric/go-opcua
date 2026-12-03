// SPDX-License-Identifier: MIT

package secobs_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/secobs"
)

// TestTally: counts by key up to the most keys, the rest apart; Take starts
// again from zero.
func TestTally(t *testing.T) {
	tl := secobs.NewTally[string](2)
	counts, overflow := tl.Take()
	require.Nil(t, counts)
	require.Zero(t, overflow)
	for _, k := range []string{"a", "b", "a", "c", "c", "b"} {
		tl.Add(k)
	}
	counts, overflow = tl.Take()
	require.Equal(t, map[string]uint64{"a": 2, "b": 2}, counts)
	require.Equal(t, uint64(2), overflow)
	tl.Add("c")
	counts, overflow = tl.Take()
	require.Equal(t, map[string]uint64{"c": 1}, counts)
	require.Zero(t, overflow)

	// A key it counted already costs no allocation.
	tl.Add("a")
	require.Zero(t, testing.AllocsPerRun(100, func() { tl.Add("a") }))
}

// TestTallyNil: a nil Tally, that of nothing configured, does nothing.
func TestTallyNil(t *testing.T) {
	var tl *secobs.Tally[int]
	tl.Add(1)
	counts, overflow := tl.Take()
	require.Nil(t, counts)
	require.Zero(t, overflow)
	require.Zero(t, testing.AllocsPerRun(100, func() { tl.Add(1) }))
	require.NotNil(t, secobs.NewTally[int](0))
}
