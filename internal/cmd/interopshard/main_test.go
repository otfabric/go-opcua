// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAssignEveryTestOnce(t *testing.T) {
	tests := []string{"TestA", "TestB", "TestC", "TestD", "TestE", "TestNew", "TestA"}
	known := map[string]float64{"TestA": 10, "TestB": 6, "TestC": 5, "TestD": 4, "TestE": 1}
	got := assign(tests, known, 3)
	require.Len(t, got, 3)
	seen := map[string]int{}
	for _, s := range got {
		for _, n := range s {
			seen[n]++
		}
	}
	require.Equal(t, map[string]int{"TestA": 1, "TestB": 1, "TestC": 1, "TestD": 1, "TestE": 1, "TestNew": 1}, seen)
	// Longest first, each to the least loaded shard; TestNew counts as the
	// median (5); TestE goes to the lowest of three equal loads.
	require.Equal(t, [][]string{{"TestA", "TestE"}, {"TestB", "TestD"}, {"TestC", "TestNew"}}, got)
	require.Equal(t, assign(tests, known, 3), got, "deterministic")
	require.Len(t, assign(tests, nil, 20), 20, "more shards than tests")
}

func TestPrintShard(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "d.txt")
	require.NoError(t, os.WriteFile(p, []byte("# c\n\nTestA 3\nTestB 2\nTestC 1\n"), 0o600))
	list := "TestA\nTestB\nTestC\nExampleX\nok  \tpkg\t0.1s\n"
	var all []string
	for i := 1; i <= 2; i++ {
		var b bytes.Buffer
		require.NoError(t, printShard(strings.NewReader(list), &b, p, i, 2))
		all = append(all, strings.Split(strings.TrimSpace(b.String()), "|")...)
	}
	require.ElementsMatch(t, []string{"TestA", "TestB", "TestC"}, all)

	var b bytes.Buffer
	require.Error(t, printShard(strings.NewReader(list), &b, p, 3, 2))
	require.Error(t, printShard(strings.NewReader(list), &b, p, 0, 2))
	require.Error(t, printShard(strings.NewReader(list), &b, filepath.Join(dir, "none"), 1, 2))
	require.NoError(t, os.WriteFile(p, []byte("TestA x\n"), 0o600))
	require.Error(t, printShard(strings.NewReader(list), &b, p, 1, 2))
	require.NoError(t, os.WriteFile(p, []byte("TestA 1 2\n"), 0o600))
	require.Error(t, printShard(strings.NewReader(list), &b, p, 1, 2))
}

func TestRecordDurations(t *testing.T) {
	in := "2026-12-16T07:40:00Z --- PASS: TestB (2.50s)\n" +
		"    --- PASS: TestB/sub (1.00s)\n" +
		"--- SKIP: TestA (0.00s)\n--- FAIL: TestB (3.25s)\nnoise\n"
	var b bytes.Buffer
	require.NoError(t, recordDurations(strings.NewReader(in), &b))
	d, err := readDurations(&b)
	require.NoError(t, err)
	require.Equal(t, map[string]float64{"TestA": 0, "TestB": 3.25}, d)
	require.Error(t, recordDurations(strings.NewReader("nothing"), &b))
}

func TestCommittedDurations(t *testing.T) {
	f, err := os.Open("../../../interop/durations.txt")
	require.NoError(t, err)
	defer func() { _ = f.Close() }()
	d, err := readDurations(f)
	require.NoError(t, err)
	require.NotEmpty(t, d)
}
