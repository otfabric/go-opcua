// SPDX-License-Identifier: MIT

package interop_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/stretchr/testify/require"
)

// The table of the README has a row for each ledger, with its totals.
func TestReadmeLedgerTotals(t *testing.T) {
	readme, err := os.ReadFile("../README.md")
	require.NoError(t, err)
	got := map[string]string{}
	for _, m := range regexp.MustCompile("(?m)^\\| [^|]+ \\| \\[`([^`]+\\.json)`\\]\\([^)]*\\) (\\|[ 0-9|]+\\|)$").FindAllSubmatch(readme, -1) {
		got[path.Base(string(m[1]))] = string(m[2])
	}

	files, err := filepath.Glob("testdata/ledger-*.json")
	require.NoError(t, err)
	want := map[string]string{}
	for _, file := range append(files, "coverage.json") {
		b, err := os.ReadFile(file)
		require.NoError(t, err)
		var ledger struct {
			Entries []struct {
				Status string `json:"status"`
			} `json:"entries"`
		}
		require.NoError(t, json.Unmarshal(b, &ledger))
		require.NotEmpty(t, ledger.Entries, file)
		n := map[string]int{}
		for _, e := range ledger.Entries {
			n[e.Status]++
		}
		want[filepath.Base(file)] = fmt.Sprintf("| %d | %d | %d | %d | %d |", n["verified"], n["unverified"], n["unsupported"], n["deferred"], n["not-applicable"])
	}
	require.Equal(t, want, got)
}
