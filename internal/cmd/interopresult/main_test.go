// SPDX-License-Identifier: MIT

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var finished = time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)

func environment(name string) string {
	return map[string]string{
		"GITHUB_SHA":      "f4af86ec00000000000000000000000000000000",
		"GITHUB_REF_NAME": "main",
		"OPEN62541_IMAGE": "ghcr.io/otfabric/opcua-interop-open62541@sha256:" + strings.Repeat("b7", 32),
		"ASYNCUA_IMAGE":   "opcua-interop-asyncua:local",
	}[name]
}

// ledgersCopy copies the ledgers, which -promote writes.
func ledgersCopy(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS("testdata/interop")); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestRun(t *testing.T) {
	dir, out := ledgersCopy(t), t.TempDir()
	jsonFile, summary := filepath.Join(out, "result.json"), filepath.Join(out, "summary.md")
	var stdout strings.Builder
	err := run([]string{
		"-dir", dir, "-json", jsonFile, "-summary", summary, "-promote", "-started", "2026-12-31T11:50:00Z",
		"testdata/shard-1.txt", "testdata/shard-2.txt", "testdata/ethernet.txt",
	}, nil, &stdout, environment, finished)
	if err != nil {
		t.Fatalf("%v\n%s", err, stdout.String())
	}
	for _, want := range []string{
		"11 passed, 1 skipped, 0 failed",
		"### Rows that the run contradicts: 0",
		"-promote): 1",
		"- `subscription.server.transfer/node-opcua-client-to-go-server` (ledger-node-opcua.json, unverified)",
	} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("the report lacks %q:\n%s", want, stdout.String())
		}
	}
	if b, err := os.ReadFile(summary); err != nil || string(b) != stdout.String() {
		t.Errorf("summary: %v\n%s", err, b)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "testdata", "ledger-node-opcua.json")); err != nil || !strings.Contains(string(b), `"status": "verified"`) {
		t.Errorf("the row was not promoted: %v\n%s", err, b)
	}

	b, err := os.ReadFile(jsonFile)
	if err != nil {
		t.Fatal(err)
	}
	var doc resultDocument
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.InteropVersion != "v0.29.0" || doc.StartedAt != "2026-12-31T11:50:00Z" || doc.FinishedAt != "2026-12-31T12:00:00Z" || doc.GitSHA != environment("GITHUB_SHA") {
		t.Errorf("document: %s", b)
	}
	if doc.Summary["pass"] != 4 || doc.Summary["unsupported"] != 2 || doc.Summary["fail"] != 0 {
		t.Errorf("summary: %v, want 4 passed and 2 unsupported", doc.Summary)
	}
	images := map[string]string{}
	for _, i := range doc.Implementations {
		images[i.Name] = i.Image
		if i.Independent == (i.Name == self) {
			t.Errorf("%s: independent %v", i.Name, i.Independent)
		}
	}
	if len(images) != 4 || images["open62541"] != environment("OPEN62541_IMAGE") || images["asyncua"] != "" {
		t.Errorf("implementations: %+v", doc.Implementations)
	}
	first := doc.Results[0]
	if first.ID != "security.ecc-nistp256-aesgcm.write.go-client-to-open62541-server" || first.DurationMS != 870 ||
		first.Roles["client"] != self || first.Roles["server"] != "open62541" || first.Evidence[0] != "TestOpen62541Server_ECC_Write" {
		t.Errorf("first result: %+v", first)
	}
	for _, r := range doc.Results {
		if (r.Outcome == "pass") != (r.Reason == "") {
			t.Errorf("%s: %s with reason %q", r.ID, r.Outcome, r.Reason)
		}
	}
}

// A verified row that was skipped and a failed test fail the run, and their
// result says so.
func TestRunFails(t *testing.T) {
	jsonFile := filepath.Join(t.TempDir(), "result.json")
	logs, err := os.ReadFile("testdata/shard-1.txt")
	if err != nil {
		t.Fatal(err)
	}
	in := string(logs) + "\n--- FAIL: TestAsyncuaServer_WriteEncodingMask (0.01s)\n"
	var stdout strings.Builder
	err = run([]string{"-dir", "testdata/interop", "-json", jsonFile}, strings.NewReader(in), &stdout, environment, finished)
	if err == nil || err.Error() != "the run contradicts 2 rows of the ledgers; 1 tests failed" {
		t.Fatalf("error %v\n%s", err, stdout.String())
	}
	b, err := os.ReadFile(jsonFile)
	if err != nil {
		t.Fatal(err)
	}
	var doc resultDocument
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Summary["fail"] != 2 || doc.Summary["not-tested"] != 1 || doc.Summary["unsupported"] != 1 || doc.StartedAt != doc.FinishedAt {
		t.Errorf("document: %s", b)
	}
}

func TestRunErrors(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "no", "file")
	const good = "testdata/shard-1.txt"
	for name, args := range map[string][]string{
		"flag":            {"-nonsense"},
		"ledgers":         {"-dir", missing, good},
		"log":             {"-dir", "testdata/interop", missing},
		"log, no results": {"-dir", "testdata/interop", "testdata/interop/coverage.json"},
		"started":         {"-dir", "testdata/interop", "-json", missing, "-started", "yesterday", good},
		"json":            {"-dir", "testdata/interop", "-json", missing, good},
		"summary":         {"-dir", "testdata/interop", "-summary", missing, good},
	} {
		if err := run(args, nil, &strings.Builder{}, environment, finished); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestRoles(t *testing.T) {
	for dir, want := range map[string][3]string{
		"go-client-to-milo-server":           {self, "milo", "milo"},
		"node-opcua-client-to-go-server":     {"node-opcua", self, "node-opcua"},
		"open62541-publisher-to-go-listener": {"", "", "open62541-publisher-to-go-listener"},
	} {
		got, peer := roles(dir)
		if got["client"] != want[0] || got["server"] != want[1] || peer != want[2] {
			t.Errorf("roles(%q) = %v, %q", dir, got, peer)
		}
	}
}
