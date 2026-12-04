// SPDX-License-Identifier: MIT

package main

import (
	"bufio"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// fixtureWorker is the function of testdata/fixture that the test
// classifies as an essential worker, as kinds.go does for the library.
const fixtureWorker = "(*lib.Server).loop"

// TestAnalyzerFixtures runs the analysis on testdata/fixture, a synthetic
// library with known answers: positive cases (outer locks, deferred
// unlocks, returned unlock functions, interface dispatch, function values,
// nested lock scopes, TryLock, an essential worker) and negative ones
// (released locks, goroutines started under a lock, outside-style helpers,
// and the formatting blind spot). The expected result is the comment on
// the line of each call: see the package comment of the fixture.
//
// It runs under the race detector too: it is the race coverage of the
// analysis, whose run over the whole module the plain test run checks.
func TestAnalyzerFixtures(t *testing.T) {
	root := filepath.Join("testdata", "fixture")
	want := fixtureWants(t, root)

	essentialWorkers[fixtureWorker] = "fixture worker"
	defer delete(essentialWorkers, fixtureWorker)
	p, err := load(root)
	if err != nil {
		t.Fatal(err)
	}
	inv := analyse(p)

	got := map[string]string{}
	for _, s := range inv.Sites {
		got[s.File+":"+itoa(s.Line)] = describeSite(s)
	}
	for at, w := range want {
		g, ok := got[at]
		switch {
		case w == "nosite" && ok:
			t.Errorf("%s: site %q, want none (blind spot changed: update docs/design/callback-isolation.md §2.1)", at, g)
		case w != "nosite" && !ok:
			t.Errorf("%s: no site, want %q", at, w)
		case w != "nosite" && g != w:
			t.Errorf("%s: got %q, want %q", at, g, w)
		}
	}
	for at, g := range got {
		if _, ok := want[at]; !ok {
			t.Errorf("%s: unexpected site %q", at, g)
		}
	}
	if len(inv.Sites) == 0 {
		t.Fatal("no sites")
	}
}

// describeSite is the form of the fixture comments: the violations, then
// the locks held (static or dispatch, then value paths).
func describeSite(s Site) string {
	var locks []string
	for _, l := range s.Locks {
		locks = append(locks, l.Lock)
	}
	locks = append(locks, s.PossibleLocks...)
	slices.Sort(locks)
	locks = slices.Compact(locks)
	parts := append([]string(nil), s.Violates...)
	if len(locks) > 0 {
		parts = append(parts, "locks="+strings.Join(locks, ","))
	}
	if len(parts) == 0 {
		return "clean"
	}
	return strings.Join(parts, " ")
}

var wantComment = regexp.MustCompile(`//\s*(site:\s*(.*)|nosite)\s*$`)

func fixtureWants(t *testing.T, root string) map[string]string {
	t.Helper()
	want := map[string]string{}
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") {
			return err
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		rel, _ := filepath.Rel(root, path)
		sc := bufio.NewScanner(f)
		for n := 1; sc.Scan(); n++ {
			m := wantComment.FindStringSubmatch(sc.Text())
			if m == nil || strings.HasPrefix(strings.TrimSpace(sc.Text()), "//") {
				continue
			}
			w := "nosite"
			if m[2] != "" {
				w = strings.TrimSpace(m[2])
			}
			want[filepath.ToSlash(rel)+":"+itoa(n)] = w
		}
		return sc.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(want) == 0 {
		t.Fatal("no expectations in the fixture")
	}
	return want
}

func itoa(n int) string { return strconv.Itoa(n) }
