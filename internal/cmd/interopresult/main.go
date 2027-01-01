// SPDX-License-Identifier: MIT

// Command interopresult compares the output of a run of the interop suite with
// the ledgers and keeps the result of every row:
//
//	go run ./internal/cmd/interopresult -json interop-result.json -summary summary.md shard-*.log
//
// It fails when a verified row was skipped or did not run, when something that
// the ledgers record as a deviation of a peer no longer happens, and when a test
// failed. Rows that wait for a run (unverified, test-not-run) do not fail it; it
// lists them with what the run says. -promote makes the ones that passed verified
// in the ledgers:
//
//	go run ./internal/cmd/interopresult -promote shard-*.log && make coverage-ledger
//
// The JSON output has the layout of interop-result-v1
// (https://github.com/otfabric/opcua-interop/blob/main/schemas/interop-result-v1.schema.json).
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/otfabric/go-opcua/internal/cmd/interopresult/ledger"
)

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout, os.Getenv, time.Now()); err != nil {
		fmt.Fprintln(os.Stderr, "interopresult:", err)
		os.Exit(1)
	}
}

func run(args []string, stdin io.Reader, stdout io.Writer, getenv func(string) string, now time.Time) error {
	fs := flag.NewFlagSet("interopresult", flag.ContinueOnError)
	var (
		dir     = fs.String("dir", "interop", "directory of the ledgers")
		jsonOut = fs.String("json", "", "write the result of every row to this file")
		summary = fs.String("summary", "", "append the report to this file (GITHUB_STEP_SUMMARY), besides standard output")
		promote = fs.Bool("promote", false, "make the rows that waited for this run and passed verified, in the ledgers")
		started = fs.String("started", "", "start of the run, RFC 3339 (default: now)")
	)
	if err := fs.Parse(args); err != nil {
		return err
	}
	ledgers, err := ledger.LoadAll(*dir)
	if err != nil {
		return err
	}
	in := stdin
	if fs.NArg() > 0 {
		var readers []io.Reader
		for _, p := range fs.Args() {
			f, err := os.Open(p)
			if err != nil {
				return err
			}
			defer func() { _ = f.Close() }()
			// A log need not end with a newline.
			readers = append(readers, f, strings.NewReader("\n"))
		}
		in = io.MultiReader(readers...)
	}
	results, err := ledger.ReadRun(in)
	if err != nil {
		return err
	}
	rep := ledger.Compare(ledgers, results)

	if *jsonOut != "" {
		start := now
		if *started != "" {
			if start, err = time.Parse(time.RFC3339, *started); err != nil {
				return err
			}
		}
		b, err := json.MarshalIndent(document(ledgers, results, rep, getenv, start, now), "", " ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(*jsonOut, append(b, '\n'), 0o644); err != nil {
			return err
		}
	}
	text := markdown(results, rep)
	if _, err := io.WriteString(stdout, text); err != nil {
		return err
	}
	if *summary != "" {
		f, err := os.OpenFile(*summary, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			return err
		}
		_, werr := f.WriteString(text)
		if err := errors.Join(werr, f.Close()); err != nil {
			return err
		}
	}
	if *promote {
		for _, l := range rep.Promote() {
			if err := l.Save(); err != nil {
				return err
			}
		}
	}
	failed := 0
	for _, r := range results {
		if r.Outcome == ledger.Fail {
			failed++
		}
	}
	if len(rep.Contradicted) > 0 || failed > 0 {
		return fmt.Errorf("the run contradicts %d rows of the ledgers; %d tests failed", len(rep.Contradicted), failed)
	}
	return nil
}

// markdown is the report for people.
func markdown(results ledger.Run, rep *ledger.Report) string {
	var b strings.Builder
	count := map[string]int{}
	for _, r := range results {
		count[r.Outcome]++
	}
	fmt.Fprintf(&b, "## Interop run against the ledgers\n\n%d passed, %d skipped, %d failed (tests and subtests).\n",
		count[ledger.Pass], count[ledger.Skip], count[ledger.Fail])
	section := func(title string, fs []ledger.Finding) {
		fmt.Fprintf(&b, "\n### %s: %d\n\n", title, len(fs))
		for _, f := range fs {
			fmt.Fprintf(&b, "- `%s` (%s, %s)", f.Row.Key(), filepath.Base(f.Ledger.Path), f.Row.Status)
			if len(f.Problems) > 0 {
				b.WriteString(": " + strings.Join(f.Problems, "; "))
			}
			b.WriteString("\n")
		}
	}
	section("Rows that the run contradicts", rep.Contradicted)
	section("Rows that waited for a run and passed (promote them with -promote)", rep.Confirmed)
	section("Unverified rows whose test did not pass", rep.Open)
	fmt.Fprintf(&b, "\n### Skipped tests that no row records: %d\n\n", len(rep.UnrecordedSkips))
	for _, n := range rep.UnrecordedSkips {
		fmt.Fprintf(&b, "- `%s`\n", n)
	}
	return b.String()
}

// The document is an interop-result-v1.
type (
	resultDocument struct {
		SchemaVersion   string           `json:"schemaVersion"`
		Repository      string           `json:"repository"`
		InteropVersion  string           `json:"interopVersion"`
		GitSHA          string           `json:"gitSha"`
		StartedAt       string           `json:"startedAt"`
		FinishedAt      string           `json:"finishedAt"`
		Gate            string           `json:"gate"`
		Host            host             `json:"host"`
		Implementations []implementation `json:"implementations"`
		Summary         map[string]int   `json:"summary"`
		Reproduce       string           `json:"reproduce"`
		Results         []rowResult      `json:"results"`
	}
	host struct {
		OS     string `json:"os"`
		Arch   string `json:"arch"`
		Runner string `json:"runner,omitempty"`
	}
	implementation struct {
		Name        string `json:"name"`
		Version     string `json:"version"`
		Image       string `json:"image,omitempty"`
		Independent bool   `json:"independent"`
	}
	rowResult struct {
		ID         string            `json:"id"`
		Suite      string            `json:"suite"`
		Feature    string            `json:"feature"`
		Roles      map[string]string `json:"roles"`
		Outcome    string            `json:"outcome"`
		DurationMS int64             `json:"durationMs"`
		Reason     string            `json:"reason,omitempty"`
		Evidence   []string          `json:"evidence,omitempty"`
	}
)

const self = "go-opcua"

var (
	direction = regexp.MustCompile(`^(?:go-client-to-(.+)-server|(.+)-client-to-go-server)$`)
	digest    = regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)
)

// roles returns the roles of a direction and the name of the peer in it.
func roles(dir string) (map[string]string, string) {
	m := direction.FindStringSubmatch(dir)
	switch {
	case m == nil:
		return map[string]string{"peer": dir}, dir
	case m[1] != "":
		return map[string]string{"client": self, "server": m[1]}, m[1]
	default:
		return map[string]string{"client": m[2], "server": self}, m[2]
	}
}

func document(ledgers []*ledger.Ledger, results ledger.Run, rep *ledger.Report, getenv func(string) string, started, finished time.Time) *resultDocument {
	env := func(name, unset string) string {
		if v := getenv(name); v != "" {
			return v
		}
		return unset
	}
	sha := env("GITHUB_SHA", "0000000")
	doc := &resultDocument{
		SchemaVersion:  "1.0",
		Repository:     "otfabric/go-opcua",
		InteropVersion: ledgers[0].InteropVersion,
		GitSHA:         sha,
		StartedAt:      started.UTC().Format(time.RFC3339),
		FinishedAt:     finished.UTC().Format(time.RFC3339),
		Gate:           self,
		Host:           host{OS: runtime.GOOS, Arch: runtime.GOARCH, Runner: getenv("ImageOS")},
		Reproduce:      "make interop",
		Summary: map[string]int{
			"pass": 0, "fail": 0, "unsupported": 0, "not-tested": 0, "known-difference": 0, "infra-error": 0,
		},
	}
	problems := map[*ledger.Row][]string{}
	for _, fs := range [][]ledger.Finding{rep.Contradicted, rep.Open} {
		for _, f := range fs {
			problems[f.Row] = f.Problems
		}
	}
	versions := map[string]string{}
	for _, l := range ledgers {
		for _, r := range l.Entries {
			if r.Status == ledger.NotApplicable {
				continue
			}
			who, peer := roles(r.Direction)
			for _, p := range []*ledger.Peer{l.Peer, r.Peer} {
				if p != nil && p.Version != "" {
					versions[peer] = p.Version
				}
			}
			res := rowResult{
				ID:         r.Capability + "." + r.Direction,
				Suite:      "interop",
				Feature:    r.Capability,
				Roles:      who,
				DurationMS: r.Duration(results).Milliseconds(),
			}
			if r.Test != "" {
				res.Evidence = []string{r.Test}
			}
			wrong := problems[r]
			switch {
			case len(wrong) > 0:
				res.Outcome, res.Reason = "fail", strings.Join(wrong, "; ")
				if r.Status == ledger.Unverified {
					res.Outcome = "not-tested"
				}
			case r.Status == ledger.Verified, r.Reason == ledger.TestNotRun && r.Test != "":
				res.Outcome = "pass"
			case r.Status == ledger.Unsupported:
				res.Outcome, res.Reason = "unsupported", r.Reason
			default:
				res.Outcome, res.Reason = "not-tested", r.Reason
			}
			doc.Summary[res.Outcome]++
			doc.Results = append(doc.Results, res)
		}
	}
	doc.Implementations = []implementation{{Name: self, Version: env("GITHUB_REF_NAME", sha)}}
	names := make([]string, 0, len(versions))
	for n := range versions {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		impl := implementation{Name: n, Version: versions[n], Independent: true}
		if image := getenv(strings.ToUpper(strings.ReplaceAll(n, "-", "_")) + "_IMAGE"); digest.MatchString(image) {
			impl.Image = image
		}
		doc.Implementations = append(doc.Implementations, impl)
	}
	return doc
}
