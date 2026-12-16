// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// inventory is generated once for the tests of this package.
var inventory struct {
	files map[string][]byte
	err   error
	done  bool
}

// requireEnv names the variable that turns every skip of the whole-module
// analysis into a failure: the Inventory job of .github/workflows/ci.yml
// sets it, so that the check cannot pass by skipping.
const requireEnv = "CALLBACKINVENTORY_REQUIRE"

// skip skips the test, or fails it when requireEnv is set.
func skip(t *testing.T, format string, args ...any) {
	t.Helper()
	if os.Getenv(requireEnv) != "" {
		t.Fatalf(format+" ("+requireEnv+" is set: the inventory must be checked here)", args...)
	}
	t.Skipf(format, args...)
}

func generated(t *testing.T) map[string][]byte {
	t.Helper()
	if raceEnabled {
		skip(t, "the whole-module analysis is checked by the plain test run (the Inventory job)")
	}
	if v := recordedRelease(t); v != goRelease() {
		skip(t, "%s was generated with %s; the analysis includes the standard library of %s", outFile, v, goRelease())
	}
	if !inventory.done {
		inventory.files, inventory.err = generate(filepath.Join("..", "..", ".."))
		inventory.done = true
	}
	if inventory.err != nil {
		t.Fatal(inventory.err)
	}
	return inventory.files
}

// recordedRelease is the Go release that generated the checked-in
// inventory.
func recordedRelease(t *testing.T) string {
	t.Helper()
	old, err := os.ReadFile(filepath.Join("..", "..", "..", filepath.FromSlash(outFile)))
	if err != nil {
		t.Fatal(err)
	}
	var head struct {
		GoVersion string `json:"go_version"`
	}
	if err := json.Unmarshal(old, &head); err != nil {
		t.Fatal(err)
	}
	return head.GoVersion
}

// TestInventoryJobPinned fails when the Inventory job of
// .github/workflows/ci.yml does not run on the Go release that generated
// the inventory, or does not set requireEnv: the one job that must check
// the inventory would then skip it, or check it against another standard
// library.
func TestInventoryJobPinned(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "..", ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	job := jobBlock(string(data), "inventory")
	if job == "" {
		t.Fatal("ci.yml has no inventory job")
	}
	release := strings.TrimPrefix(recordedRelease(t), "go")
	if !strings.Contains(job, "go-version: '"+release+"'") {
		t.Errorf("the inventory job does not pin go-version: '%s' (the release of %s)", release, outFile)
	}
	if !strings.Contains(job, requireEnv+`: "1"`) {
		t.Errorf("the inventory job does not set %s", requireEnv)
	}
	if strings.Contains(job, "-race") {
		t.Error("the inventory job runs under the race detector, where the analysis is skipped")
	}
}

// jobBlock returns the lines of the job name of a workflow: from its key
// at two spaces of indentation to the next key there.
func jobBlock(workflow, name string) string {
	var b strings.Builder
	in := false
	for _, line := range strings.Split(workflow, "\n") {
		if strings.HasPrefix(line, "  ") && !strings.HasPrefix(line, "   ") && !strings.HasPrefix(line, "  #") && strings.HasSuffix(line, ":") {
			in = line == "  "+name+":"
		}
		if in {
			b.WriteString(line + "\n")
		}
	}
	return b.String()
}

// TestInventoryInSync fails when docs/design/callback-inventory.json,
// callback-inventory.md or the summary section of callback-isolation.md
// differs from a fresh run: a change of the library
// that adds, moves or removes an application execution point, or changes
// what is held there, regenerates them (go run
// ./internal/cmd/callbackinventory) in the same change.
func TestInventoryInSync(t *testing.T) {
	for name, want := range generated(t) {
		got, err := os.ReadFile(filepath.Join("..", "..", "..", filepath.FromSlash(name)))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s is out of date: run go run ./internal/cmd/callbackinventory and commit it", name)
		}
	}
}

// TestKindsClassified fails when the tool finds application code that no
// rule of kinds.go classifies.
func TestKindsClassified(t *testing.T) {
	data := string(generated(t)[outFile])
	if strings.Contains(data, `"unclassified"`) {
		for _, line := range strings.Split(data, "\n") {
			if strings.Contains(line, `"unclassified"`) {
				t.Errorf("unclassified: %s", strings.TrimSpace(line))
			}
		}
	}
}

func TestClassifyKind(t *testing.T) {
	for kind, want := range map[string]string{
		"server.AccessController.CheckRead":                      catAuthorization,
		"server.HistoryProvider.ReadRaw":                         catData,
		"log/slog.Handler.Handle":                                catObservational,
		"pubsub/security.SecurityGroupStore.StoreSecurityGroups": catPersistence,
		"net.Conn.Write":                                         catTransport,
		"server.EventHistoryProvider.RecordEvent":                catNotification,
	} {
		r, ok := classifyKind(kind)
		if !ok || r.category != want {
			t.Errorf("classifyKind(%q) = %q, %v; want %q", kind, r.category, ok, want)
		}
	}
	if _, ok := classifyKind("example.Unknown.Method"); ok {
		t.Error("an unknown kind is classified")
	}
}

func TestReplaceSection(t *testing.T) {
	doc := []byte("a\n" + beginMark + "old\n" + endMark + "b\n")
	got, err := replaceSection(doc, []byte("new\n"))
	if err != nil {
		t.Fatal(err)
	}
	if want := "a\n" + beginMark + "\nnew\n\n" + endMark + "b\n"; string(got) != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if _, err := replaceSection([]byte("no marks"), nil); err == nil {
		t.Error("a document without the marks is accepted")
	}
}

// The review ratchet (design callback-isolation §15 items 1 and 2): every
// violating site has a recorded review; the sites still to be done (open
// and unreviewed) and the confirmed violations not yet resolved (open) only
// go down. WS8 ends with both at zero.
const (
	maxPending = 131
	maxOpen    = 131
)

func TestViolationsReviewed(t *testing.T) {
	var inv struct {
		Sites []Site `json:"sites"`
	}
	if err := json.Unmarshal(generated(t)[outFile], &inv); err != nil {
		t.Fatal(err)
	}
	n := map[string]int{}
	for _, s := range inv.Sites {
		if len(s.Violates) == 0 {
			if s.Review != nil {
				t.Errorf("%s: a review without a violation", s.ID)
			}
			continue
		}
		if s.Review == nil {
			t.Errorf("%s: a violation without a review", s.ID)
			continue
		}
		if s.Review.Verdict != verdictUnreviewed && s.Review.Reason == "" {
			t.Errorf("%s: a %s review without a reason", s.ID, s.Review.Verdict)
		}
		n[s.Review.Verdict]++
	}
	if n[verdictUnreviewed] > 0 {
		t.Errorf("%d sites unreviewed: every violation has a verdict since WS8", n[verdictUnreviewed])
	}
	pending := n[verdictUnreviewed] + n[verdictOpen]
	if pending > maxPending {
		t.Errorf("%d sites open or unreviewed, at most %d", pending, maxPending)
	}
	if n[verdictOpen] > maxOpen {
		t.Errorf("%d confirmed violations open, at most %d", n[verdictOpen], maxOpen)
	}
	if pending < maxPending || n[verdictOpen] < maxOpen {
		t.Logf("lower the ratchet: pending %d, open %d", pending, n[verdictOpen])
	}
}
