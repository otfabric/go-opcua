// SPDX-License-Identifier: MIT

package interop_test

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// o6PythonLedgerDirections are the row directions of testdata/ledger-o6-python.json.
// As in coverage.json, LDS evidence sits in the →S row of its capability and
// its case names the finer direction (o6-python-server-to-go-lds,
// o6-python-client-to-go-lds; see o6python_harness_test.go).
var o6PythonLedgerDirections = map[string]bool{
	"go-client-to-o6-python-server": true,
	"o6-python-client-to-go-server": true,
}

// o6PythonDirectionConst names the constants (o6python_harness_test.go) that
// shared peer assertions turn into coverage/<capability>/<direction> subtests.
var o6PythonDirectionConst = map[string]string{
	"go-client-to-o6-python-server": "dirGoClientToO6PythonServer",
	"o6-python-client-to-go-server": "dirO6PythonClientToGoServer",
}

// o6PythonUnverifiedReasons are the controlled reasons of an unverified row
// (as in TestCoverageManifestValid).
var o6PythonUnverifiedReasons = map[string]bool{
	"test-missing":            true,
	"test-not-run":            true,
	"adapter-command-missing": true,
	"adapter-unreleased":      true,
	"adapter-fixture-missing": true,
	"fault-harness-missing":   true,
	"consumer-demand-missing": true,
	"peer-capability-unknown": true,
}

// TestO6PythonLedgerValid checks testdata/ledger-o6-python.json without Docker:
// the release it is written against, known capabilities and directions, one
// row per capability and direction (for every capability), evidence tests
// that exist, subtest cases that the evidence test declares, and a row for
// every coverage/<capability>/<direction> subtest of the o6-python test files.
func TestO6PythonLedgerValid(t *testing.T) {
	root := findModuleRoot(t)
	dir := filepath.Join(root, "interop")

	caps := mustReadJSON[struct {
		Capabilities []struct {
			ID string `json:"id"`
		} `json:"capabilities"`
	}](t, filepath.Join(dir, "capabilities.json"))
	capIDs := map[string]bool{}
	for _, c := range caps.Capabilities {
		capIDs[c.ID] = true
	}

	ledger := mustReadJSON[struct {
		InteropVersion string `json:"interopVersion"`
		Peer           struct {
			Stack   string `json:"stack"`
			Version string `json:"version"`
		} `json:"peer"`
		Entries []struct {
			Capability string `json:"capability"`
			Direction  string `json:"direction"`
			Status     string `json:"status"`
			Test       string `json:"test"`
			Case       string `json:"case"`
			Reason     string `json:"reason"`
			Issue      string `json:"issue"`
			NextAction string `json:"nextAction"`
		} `json:"entries"`
	}](t, filepath.Join(dir, "testdata", "ledger-o6-python.json"))

	// Keep in step with interopVersion (harness_test.go).
	if ledger.InteropVersion != "v0.25.0" {
		t.Errorf("interopVersion = %q, want v0.25.0", ledger.InteropVersion)
	}
	if ledger.Peer.Stack != "o6-python" || ledger.Peer.Version == "" {
		t.Errorf("peer = %+v, want stack o6-python with a version", ledger.Peer)
	}
	if len(ledger.Entries) == 0 {
		t.Fatal("no entries")
	}

	tests := listInteropTestFuncs(t, dir)
	sources := testSources(t, dir, "o6python_*_test.go")
	allSources := testSources(t, dir, "*_test.go")

	seen := map[string]bool{}
	cased := map[string]bool{}
	for _, e := range ledger.Entries {
		key := e.Capability + "/" + e.Direction
		if seen[key] {
			t.Errorf("%s: duplicate row", key)
		}
		seen[key] = true
		if !capIDs[e.Capability] {
			t.Errorf("%s: unknown capability", key)
		}
		if !o6PythonLedgerDirections[e.Direction] {
			t.Errorf("%s: unknown direction %q", key, e.Direction)
		}
		// The status rules of coverage.json (TestCoverageManifestValid); an
		// unsupported row explains itself in nextAction, its test (if any)
		// pins the refusal.
		if e.Test != "" && !tests[e.Test] {
			t.Errorf("%s: test %q not found in the interop package", key, e.Test)
		}
		switch e.Status {
		case "verified", "blocked":
			if e.Test == "" {
				t.Errorf("%s: %s without a test", key, e.Status)
			}
			if e.Status == "blocked" && (e.Issue == "" || e.Reason == "") {
				t.Errorf("%s: blocked requires issue and reason", key)
			}
		case "unsupported":
			if e.NextAction == "" {
				t.Errorf("%s: unsupported requires nextAction", key)
			}
		case "unverified":
			if !o6PythonUnverifiedReasons[e.Reason] {
				t.Errorf("%s: unverified needs a controlled reason, not %q", key, e.Reason)
			}
		case "deferred", "not-applicable":
		default:
			t.Errorf("%s: invalid status %q", key, e.Status)
		}
		if strings.HasPrefix(e.Case, "coverage/") {
			cased[e.Case] = true
			// The case is a literal of the test, a shared assertion builds it
			// from the direction constant the test passes, or a shared test
			// builds it from the name of each peer it runs, o6-python among them
			// (TestMulticast_GoAndPeers).
			body := allSources[e.Test]
			dirConst, built := o6PythonDirectionConst[e.Direction]
			literal := strings.Contains(body, `"`+e.Case+`"`)
			fromConst := built && e.Case == "coverage/"+key && strings.Contains(body, dirConst)
			fromPeer := strings.HasPrefix(e.Case, "coverage/"+e.Capability+"/o6-python-") &&
				strings.Contains(body, `"coverage/`+e.Capability+`/"+`) && strings.Contains(body, `{"o6-python", o6PythonEnv, defaultO6PythonImage}`)
			if !literal && !fromConst && !fromPeer {
				t.Errorf("%s: test %s has no subtest %q", key, e.Test, e.Case)
			}
		}
	}

	for id := range capIDs {
		for d := range o6PythonLedgerDirections {
			if !seen[id+"/"+d] {
				t.Errorf("%s/%s: no row", id, d)
			}
		}
	}

	// Every coverage subtest of the o6-python files is the case of a row, or
	// names a row by capability and direction.
	re := regexp.MustCompile(`"(coverage/([a-z0-9.-]+)/([a-z0-9-]*o6-python[a-z0-9-]*))"`)
	for name, body := range sources {
		for _, m := range re.FindAllStringSubmatch(body, -1) {
			if !cased[m[1]] && !seen[m[2]+"/"+m[3]] {
				t.Errorf("%s: subtest %s is no ledger row or case", name, m[1])
			}
		}
	}
}
