// SPDX-License-Identifier: MIT

package server

import (
	"os"
	"regexp"
	"testing"

	"github.com/stretchr/testify/require"
)

// The table of OBSERVABILITY.md "has every kind".
func TestLimitKindsAreDocumented(t *testing.T) {
	b, err := os.ReadFile("../OBSERVABILITY.md")
	require.NoError(t, err)
	table := regexp.MustCompile("(?ms)^\\| `LimitKind` \\|.*?\n\n").Find(b)
	require.NotNil(t, table)
	var documented []LimitKind
	for _, m := range regexp.MustCompile("(?m)^\\| `([a-z_]+)` \\|").FindAllSubmatch(table, -1) {
		documented = append(documented, LimitKind(m[1]))
	}
	require.ElementsMatch(t, limitKinds[:], documented)
}
