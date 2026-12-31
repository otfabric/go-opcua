// SPDX-License-Identifier: MIT

// Package ledger reads the interoperability ledgers (interop/coverage.json
// and interop/testdata/ledger-*.json) and compares them with the output of a run
// of the interop suite.
package ledger

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
)

// Statuses of a row.
const (
	Verified      = "verified"
	Unverified    = "unverified"
	Unsupported   = "unsupported"
	NotApplicable = "not-applicable"
	Deferred      = "deferred"
	Blocked       = "blocked"
)

// TestNotRun is the reason of an unverified row whose test has not passed in a
// recorded run yet; the next run decides it.
const TestNotRun = "test-not-run"

// Reasons is the controlled vocabulary of Row.Reason with what each one means.
// The three statuses it covers differ in who has to act: the peer
// (unsupported), this repository or opcua-interop (unverified), nobody for now
// (deferred).
var Reasons = map[string]map[string]string{
	Unsupported: {
		"peer-not-implemented": "the peer stack does not implement it",
		"peer-deviation":       "the peer stack implements it in a way that does not conform",
	},
	Unverified: {
		"test-missing":            "there is no test, although the adapter has what it takes",
		TestNotRun:                "the test has not passed in a recorded run yet",
		"adapter-command-missing": "the opcua-interop adapter has no command or option for it, although the peer stack implements it",
		"adapter-unreleased":      "the opcua-interop adapter has it, but not in the pinned release",
		"adapter-fixture-missing": "the opcua-interop adapter does not serve or enable it, although the peer stack implements it",
		"test-pki-limit":          "the test PKI has no certificates that the peer stack accepts for it",
		"peer-experimental":       "the peer stack has it as an experimental feature only",
		"self-test-only":          "only go-opcua itself has exercised it, which is no independent evidence",
		"fault-harness-missing":   "it needs a fault that the harness cannot provoke",
		"consumer-demand-missing": "nobody has asked for it",
		"peer-capability-unknown": "it is not known whether the peer stack implements it",
	},
	Deferred: {
		"adapter-command-missing": "the peer stack implements it, the opcua-interop adapter has no command, option or fixture for it",
		"test-missing":            "there is no test, although the adapter has what it takes",
		"test-pki-limit":          "the test PKI has no such certificates or lists",
		"peer-not-examined":       "it has not been examined what the peer stack implements",
		"peer-not-implemented":    "the peer stack does not implement it",
		"library-scope":           "a feature of this library's API with nothing for a peer to answer",
	},
}

// Peer names the peer stack of a row or ledger.
type Peer struct {
	Stack   string `json:"stack,omitempty"`
	Version string `json:"version,omitempty"`
}

// Row is one capability in one direction.
type Row struct {
	Capability string `json:"capability"`
	Direction  string `json:"direction"`
	Status     string `json:"status"`
	Test       string `json:"test,omitempty"`
	// Case names the subtests of Test that are the evidence, separated by
	// "/": "*" stands for a part of a name between two slashes, "{a,b}" for a and
	// b, each of which has to be there. Without it, the subtest
	// coverage/<capability>/<direction> is meant if there is one, else Test.
	Case string `json:"case,omitempty"`
	// Skips names, in the same way, the subtests that skip in every run,
	// because the peer deviates or lacks it ("." is Test itself).
	Skips          []string `json:"skips,omitempty"`
	Reason         string   `json:"reason,omitempty"`
	Note           string   `json:"note,omitempty"`
	NextAction     string   `json:"nextAction,omitempty"`
	Issue          string   `json:"issue,omitempty"`
	Fixture        string   `json:"fixture,omitempty"`
	InteropVersion string   `json:"interopVersion,omitempty"`
	Peer           *Peer    `json:"peer,omitempty"`
}

// Key identifies the row in its ledger.
func (r *Row) Key() string { return r.Capability + "/" + r.Direction }

// Ledger is one ledger file.
type Ledger struct {
	Path           string `json:"-"`
	InteropVersion string `json:"interopVersion"`
	Peer           *Peer  `json:"peer,omitempty"`
	Entries        []*Row `json:"entries"`
}

// Load reads one ledger; a field it does not know is an error.
func Load(path string) (*Ledger, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	l := &Ledger{Path: path}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(l); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return l, nil
}

// LoadAll reads coverage.json and every ledger of a peer below dir (interop/).
func LoadAll(dir string) ([]*Ledger, error) {
	paths, err := filepath.Glob(filepath.Join(dir, "testdata", "ledger-*.json"))
	if err != nil {
		return nil, err
	}
	sort.Strings(paths)
	var out []*Ledger
	for _, p := range append([]string{filepath.Join(dir, "coverage.json")}, paths...) {
		l, err := Load(p)
		if err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, nil
}

// Save writes the ledger back in the layout of the committed files.
func (l *Ledger) Save() error {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(l); err != nil {
		return err
	}
	return os.WriteFile(l.Path, b.Bytes(), 0o644)
}

// Validate checks what holds for a row of every ledger: a controlled reason for
// each status that needs one, what a verified and a blocked row need, and a Case
// and Skips that can be matched.
func (r *Row) Validate() error {
	switch r.Status {
	case Verified:
		if r.Test == "" {
			return fmt.Errorf("%s: verified without a test", r.Key())
		}
		if r.Reason != "" {
			return fmt.Errorf("%s: verified with a reason (%s); use note", r.Key(), r.Reason)
		}
	case Blocked:
		if r.Test == "" || r.Issue == "" || r.Reason == "" {
			return fmt.Errorf("%s: blocked requires test, issue and reason", r.Key())
		}
	case NotApplicable:
	case Unverified, Unsupported, Deferred:
		if _, ok := Reasons[r.Status][r.Reason]; !ok {
			return fmt.Errorf("%s: %s needs a controlled reason, not %q", r.Key(), r.Status, r.Reason)
		}
		if r.Status == Unsupported && r.NextAction == "" {
			return fmt.Errorf("%s: unsupported requires nextAction", r.Key())
		}
	default:
		return fmt.Errorf("%s: invalid status %q", r.Key(), r.Status)
	}
	if r.Test == "" && (r.Case != "" || len(r.Skips) > 0) {
		return fmt.Errorf("%s: case or skips without a test", r.Key())
	}
	for _, p := range append([]string{r.Case}, r.Skips...) {
		if err := checkPattern(p); err != nil {
			return fmt.Errorf("%s: %w", r.Key(), err)
		}
	}
	return nil
}
