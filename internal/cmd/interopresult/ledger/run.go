// SPDX-License-Identifier: MIT

package ledger

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Outcomes of a test.
const (
	Pass = "PASS"
	Skip = "SKIP"
	Fail = "FAIL"
)

// Result is the outcome of one test or subtest.
type Result struct {
	Outcome  string
	Duration time.Duration
}

// Run has the results of a run by the full name of the test.
type Run map[string]Result

var resultLine = regexp.MustCompile(`--- (PASS|FAIL|SKIP): (Test\S+) \(([0-9.]+)s\)`)

// ReadRun reads the output of go test -v, of one process or of several one after
// the other. A test that several of them ran has the worst result, but one that
// skipped in one and ran in another has run: the tests that need root skip in
// the shards and run in a job of their own.
func ReadRun(r io.Reader) (Run, error) {
	run := Run{}
	rank := map[string]int{Skip: 0, Pass: 1, Fail: 2}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<16), 1<<26)
	for sc.Scan() {
		m := resultLine.FindStringSubmatch(sc.Text())
		if m == nil {
			continue
		}
		s, err := strconv.ParseFloat(m[3], 64)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", m[0], err)
		}
		if old, ok := run[m[2]]; ok && rank[old.Outcome] >= rank[m[1]] {
			continue
		}
		run[m[2]] = Result{Outcome: m[1], Duration: time.Duration(s * float64(time.Second))}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(run) == 0 {
		return nil, errors.New("no test results in the input")
	}
	return run, nil
}

// checkPattern reports whether p can be matched (see Row.Case).
func checkPattern(p string) error {
	if strings.ContainsAny(p, " ;") {
		return fmt.Errorf("pattern %q: a name of a subtest has no space or semicolon; use note for text", p)
	}
	for _, alt := range expand(p) {
		if strings.ContainsAny(alt, "{}") {
			return fmt.Errorf("pattern %q: unbalanced braces", p)
		}
		if _, err := path.Match(alt, ""); err != nil {
			return fmt.Errorf("pattern %q: %w", p, err)
		}
	}
	return nil
}

// expand returns the alternatives of the {a,b} groups of p.
func expand(p string) []string {
	head, rest, ok := strings.Cut(p, "{")
	if !ok {
		return []string{p}
	}
	group, tail, ok := strings.Cut(rest, "}")
	if !ok {
		return []string{p}
	}
	var out []string
	for _, alt := range strings.Split(group, ",") {
		for _, t := range expand(tail) {
			out = append(out, head+alt+t)
		}
	}
	return out
}

// matches reports whether the subtest sub (without the name of the test) is
// named by p.
func matches(p, sub string) bool {
	if p == "." {
		return sub == ""
	}
	ok, err := path.Match(p, sub)
	return err == nil && ok
}

// evidence returns the results that decide the row, by the name below the test,
// and the alternatives of Case that name none.
func (r *Row) evidence(run Run) (found map[string]Result, missing []string) {
	found = map[string]Result{}
	subs := map[string]Result{}
	for name, res := range run {
		if name == r.Test {
			subs[""] = res
		} else if sub, ok := strings.CutPrefix(name, r.Test+"/"); ok {
			subs[sub] = res
		}
	}
	below := func(root string) {
		for sub, res := range subs {
			if sub == root || strings.HasPrefix(sub, root+"/") {
				found[sub] = res
			}
		}
	}
	if r.Case != "" {
		for _, alt := range expand(r.Case) {
			n := 0
			for sub := range subs {
				if matches(alt, sub) {
					below(sub)
					n++
				}
			}
			if n == 0 {
				missing = append(missing, r.Test+"/"+alt)
			}
		}
		return found, missing
	}
	n := 0
	for sub := range subs {
		if own := "coverage/" + r.Key(); sub == own || strings.HasSuffix(sub, "/"+own) {
			below(sub)
			n++
		}
	}
	if n > 0 {
		return found, nil
	}
	if _, ok := subs[""]; !ok {
		return found, []string{r.Test}
	}
	// The subtests of other capabilities say nothing about this one.
	for sub, res := range subs {
		if !strings.Contains("/"+sub, "/coverage/") {
			found[sub] = res
		}
	}
	return found, nil
}

// Check compares the row with a run and returns what the run shows otherwise,
// in a stable order. A row without a test has nothing to compare.
func (r *Row) Check(run Run) []string {
	if r.Test == "" {
		return nil
	}
	found, missing := r.evidence(run)
	var out []string
	for _, m := range missing {
		out = append(out, m+" did not run")
	}
	skips := map[string]bool{}
	for _, p := range r.Skips {
		for _, alt := range expand(p) {
			n := 0
			for sub := range found {
				if matches(alt, sub) {
					skips[sub] = true
					n++
				}
			}
			if n == 0 {
				out = append(out, fmt.Sprintf("%s has no subtest %q, which the ledger records as skipped", r.Test, alt))
			}
		}
	}
	for sub, res := range found {
		name := r.Test
		if sub != "" {
			name += "/" + sub
		}
		switch {
		case res.Outcome == Fail:
			out = append(out, name+" failed")
		case skips[sub] && res.Outcome == Pass:
			out = append(out, name+" passed: what the ledger records as skipped is gone")
		case !skips[sub] && res.Outcome == Skip:
			out = append(out, name+" skipped")
		}
	}
	sort.Strings(out)
	return out
}

// Duration is the time the evidence of the row took.
func (r *Row) Duration(run Run) time.Duration {
	if r.Test == "" {
		return 0
	}
	found, _ := r.evidence(run)
	var d time.Duration
	for _, res := range found {
		d = max(d, res.Duration)
	}
	return d
}

// Finding is a row that a run shows otherwise.
type Finding struct {
	Ledger   *Ledger
	Row      *Row
	Problems []string
}

// Report is what a run says about the ledgers.
type Report struct {
	// Contradicted rows claim something that the run does not show.
	Contradicted []Finding
	// Confirmed rows wait for a run, and this one shows them.
	Confirmed []Finding
	// Open rows wait for a run, and this one does not show them.
	Open []Finding
	// UnrecordedSkips are skipped tests that no row records.
	UnrecordedSkips []string
}

// Compare compares every row that has a test with the run.
func Compare(ledgers []*Ledger, run Run) *Report {
	rep := &Report{}
	recorded := map[string]bool{}
	for _, l := range ledgers {
		for _, r := range l.Entries {
			if r.Test == "" {
				continue
			}
			found, _ := r.evidence(run)
			for sub := range found {
				recorded[strings.TrimSuffix(r.Test+"/"+sub, "/")] = true
			}
			f := Finding{Ledger: l, Row: r, Problems: r.Check(run)}
			switch {
			case r.Status == Unverified && r.Reason == TestNotRun && len(f.Problems) == 0:
				rep.Confirmed = append(rep.Confirmed, f)
			case r.Status == Unverified && len(f.Problems) > 0:
				rep.Open = append(rep.Open, f)
			case len(f.Problems) > 0:
				rep.Contradicted = append(rep.Contradicted, f)
			}
		}
	}
	for name, res := range run {
		if res.Outcome == Skip && !recorded[name] {
			rep.UnrecordedSkips = append(rep.UnrecordedSkips, name)
		}
	}
	sort.Strings(rep.UnrecordedSkips)
	return rep
}

// Promote makes the confirmed rows verified and returns the ledgers it changed.
func (rep *Report) Promote() []*Ledger {
	var changed []*Ledger
	seen := map[*Ledger]bool{}
	for _, f := range rep.Confirmed {
		f.Row.Status, f.Row.Reason, f.Row.NextAction = Verified, "", ""
		if !seen[f.Ledger] {
			seen[f.Ledger] = true
			changed = append(changed, f.Ledger)
		}
	}
	return changed
}
