// SPDX-License-Identifier: MIT

// Command render-interop-coverage validates interop/capabilities.json,
// interop/coverage.json and the ledgers of the other peers
// (interop/testdata/ledger-*.json), then writes interop/COVERAGE.md.
//
//	go run ./internal/cmd/render-interop-coverage
//	go run ./internal/cmd/render-interop-coverage -summary
//	go run ./internal/cmd/render-interop-coverage -summary -group-by=status,reason
//	go run ./internal/cmd/render-interop-coverage -write-status=docs/FEATURE-STATUS.md
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/otfabric/go-opcua/internal/cmd/interopresult/ledger"
)

const (
	interopVersionPin = "v0.28.0"
)

var allowedStatuses = map[string]string{
	"verified":       "✅",
	"unverified":     "⬜",
	"unsupported":    "N/A",
	"not-applicable": "N/A",
	"deferred":       "Deferred",
	"blocked":        "Blocked",
}

var allDirections = []string{
	"go-client-to-open62541-server",
	"go-client-to-milo-server",
	"open62541-client-to-go-server",
	"milo-client-to-go-server",
}

var directionHeaders = map[string]string{
	"go-client-to-open62541-server": "C→O",
	"go-client-to-milo-server":      "C→M",
	"open62541-client-to-go-server": "O→S",
	"milo-client-to-go-server":      "M→S",
}

type capability struct {
	ID                   string   `json:"id"`
	Title                string   `json:"title"`
	Profile              string   `json:"profile"`
	ApplicableDirections []string `json:"applicableDirections"`
}

type catalogFile struct {
	Capabilities []capability `json:"capabilities"`
}

func main() {
	summary := flag.Bool("summary", false, "print gap summary grouped by status/reason and exit")
	groupBy := flag.String("group-by", "status,reason", "comma-separated grouping keys for -summary (status,reason,capability,profile)")
	writeGaps := flag.String("write-gaps", "", "with -summary, also write markdown report to this path")
	writeStatus := flag.String("write-status", "", "write the counts of the ledgers between the markers of this markdown file and exit")
	flag.Parse()

	root := findRepoRoot()
	capPath := filepath.Join(root, "interop", "capabilities.json")
	outPath := filepath.Join(root, "interop", "COVERAGE.md")

	caps, err := loadCatalog(capPath)
	must(err)
	ledgers, err := ledger.LoadAll(filepath.Join(root, "interop"))
	must(err)
	cov := ledgers[0]

	must(validate(caps, cov))
	must(validateRows(ledgers))

	if *summary {
		must(printSummary(os.Stdout, caps, cov, strings.Split(*groupBy, ",")))
		if *writeGaps != "" {
			path := *writeGaps
			if !filepath.IsAbs(path) {
				path = filepath.Join(root, path)
			}
			var b strings.Builder
			must(writeGapsMarkdown(&b, ledgers))
			must(os.WriteFile(path, []byte(b.String()), 0o644))
			fmt.Printf("wrote %s\n", path)
		}
		return
	}

	if *writeStatus != "" {
		path := *writeStatus
		if !filepath.IsAbs(path) {
			path = filepath.Join(root, path)
		}
		doc, err := os.ReadFile(path)
		must(err)
		out, err := replaceStatus(string(doc), statusTables(caps, ledgers))
		must(err)
		must(os.WriteFile(path, []byte(out), 0o644))
		fmt.Printf("wrote the counts of %s\n", path)
		return
	}

	must(writeMarkdown(outPath, caps, cov))
	fmt.Printf("wrote %s (%d capabilities, %d coverage rows)\n", outPath, len(caps), len(cov.Entries))
}

func findRepoRoot() string {
	wd, err := os.Getwd()
	must(err)
	dir := wd
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			must(fmt.Errorf("go.mod not found from %s", wd))
		}
		dir = parent
	}
}

func loadCatalog(path string) ([]capability, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f catalogFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, err
	}
	if len(f.Capabilities) == 0 {
		return nil, fmt.Errorf("%s: empty capabilities", path)
	}
	return f.Capabilities, nil
}

// validateRows checks the rows of every ledger, whatever its directions, and
// that the ledgers are written against the same release of opcua-interop.
func validateRows(ledgers []*ledger.Ledger) error {
	for _, l := range ledgers {
		if l.InteropVersion != interopVersionPin {
			return fmt.Errorf("%s: interopVersion %q != pinned %q", l.Path, l.InteropVersion, interopVersionPin)
		}
		for _, r := range l.Entries {
			if err := r.Validate(); err != nil {
				return fmt.Errorf("%s: %w", l.Path, err)
			}
		}
	}
	return nil
}

func validate(caps []capability, cov *ledger.Ledger) error {
	byID := map[string]capability{}
	for _, c := range caps {
		if c.ID == "" || c.Title == "" || c.Profile == "" {
			return fmt.Errorf("capability missing id/title/profile: %+v", c)
		}
		if _, dup := byID[c.ID]; dup {
			return fmt.Errorf("duplicate capability id %q", c.ID)
		}
		if len(c.ApplicableDirections) == 0 {
			return fmt.Errorf("capability %q has no applicableDirections", c.ID)
		}
		for _, d := range c.ApplicableDirections {
			if !validDirection(d) {
				return fmt.Errorf("capability %q: unknown direction %q", c.ID, d)
			}
		}
		byID[c.ID] = c
	}

	if cov.InteropVersion != interopVersionPin {
		return fmt.Errorf("coverage interopVersion %q != pinned %q", cov.InteropVersion, interopVersionPin)
	}

	seen := map[string]bool{}
	for i, e := range cov.Entries {
		key := e.Capability + "|" + e.Direction
		if seen[key] {
			return fmt.Errorf("duplicate coverage row %s", key)
		}
		seen[key] = true

		cap, ok := byID[e.Capability]
		if !ok {
			return fmt.Errorf("entry[%d]: unknown capability %q", i, e.Capability)
		}
		if !validDirection(e.Direction) {
			return fmt.Errorf("entry[%d]: unknown direction %q", i, e.Direction)
		}
		if _, ok := allowedStatuses[e.Status]; !ok {
			return fmt.Errorf("entry[%d]: invalid status %q", i, e.Status)
		}

		applicable := contains(cap.ApplicableDirections, e.Direction)
		switch {
		case e.Status == "not-applicable" && applicable:
			return fmt.Errorf("entry[%d]: %s/%s marked not-applicable but direction is applicable", i, e.Capability, e.Direction)
		case e.Status != "not-applicable" && !applicable:
			return fmt.Errorf("entry[%d]: %s/%s not in applicableDirections (use not-applicable)", i, e.Capability, e.Direction)
		}

		if e.InteropVersion != "" && e.InteropVersion != cov.InteropVersion {
			return fmt.Errorf("entry[%d]: interopVersion %q != file %q", i, e.InteropVersion, cov.InteropVersion)
		}
	}

	// Every applicable direction for every capability must have a row.
	for _, cap := range caps {
		for _, d := range allDirections {
			key := cap.ID + "|" + d
			if seen[key] {
				continue
			}
			if contains(cap.ApplicableDirections, d) {
				return fmt.Errorf("missing coverage row for applicable %s / %s", cap.ID, d)
			}
			return fmt.Errorf("missing not-applicable coverage row for %s / %s", cap.ID, d)
		}
	}
	return nil
}

func printSummary(w *os.File, caps []capability, cov *ledger.Ledger, groups []string) error {
	profileOf := map[string]string{}
	for _, c := range caps {
		profileOf[c.ID] = c.Profile
	}

	type row struct {
		status, reason, capability, profile, direction string
	}
	var rows []row
	for _, e := range cov.Entries {
		rows = append(rows, row{
			status:     e.Status,
			reason:     e.Reason,
			capability: e.Capability,
			profile:    profileOf[e.Capability],
			direction:  directionHeaders[e.Direction],
		})
	}

	// Status totals
	statusCounts := map[string]int{}
	for _, r := range rows {
		statusCounts[r.status]++
	}
	write := func(format string, args ...any) error {
		_, err := fmt.Fprintf(w, format, args...)
		return err
	}
	if err := write("# Interop coverage summary\n\n"); err != nil {
		return err
	}
	if err := write("interopVersion: %s\n", cov.InteropVersion); err != nil {
		return err
	}
	if err := write("total rows: %d\n\n", len(rows)); err != nil {
		return err
	}
	if err := write("## By status\n"); err != nil {
		return err
	}
	var statuses []string
	for s := range statusCounts {
		statuses = append(statuses, s)
	}
	sort.Strings(statuses)
	for _, s := range statuses {
		if err := write("- %s: %d\n", s, statusCounts[s]); err != nil {
			return err
		}
	}

	// Grouping
	keys := normalizeGroups(groups)
	if err := write("\n## Grouped by %s\n", strings.Join(keys, ", ")); err != nil {
		return err
	}
	counts := map[string]int{}
	for _, r := range rows {
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			switch k {
			case "status":
				parts = append(parts, r.status)
			case "reason":
				if r.reason == "" {
					parts = append(parts, "-")
				} else {
					parts = append(parts, r.reason)
				}
			case "capability":
				parts = append(parts, r.capability)
			case "profile":
				parts = append(parts, r.profile)
			case "direction":
				parts = append(parts, r.direction)
			}
		}
		counts[strings.Join(parts, " | ")]++
	}
	var groupKeys []string
	for k := range counts {
		groupKeys = append(groupKeys, k)
	}
	sort.Strings(groupKeys)
	for _, k := range groupKeys {
		if err := write("- %s: %d\n", k, counts[k]); err != nil {
			return err
		}
	}

	// Unverified detail
	if err := write("\n## Unverified rows\n"); err != nil {
		return err
	}
	var unverified []*ledger.Row
	for _, e := range cov.Entries {
		if e.Status == "unverified" {
			unverified = append(unverified, e)
		}
	}
	sort.Slice(unverified, func(i, j int) bool {
		if unverified[i].Reason != unverified[j].Reason {
			return unverified[i].Reason < unverified[j].Reason
		}
		if unverified[i].Capability != unverified[j].Capability {
			return unverified[i].Capability < unverified[j].Capability
		}
		return unverified[i].Direction < unverified[j].Direction
	})
	for _, e := range unverified {
		next := e.NextAction
		if next == "" {
			next = "—"
		}
		if err := write("- %s %s [%s] next=%s\n",
			e.Capability, directionHeaders[e.Direction], e.Reason, next); err != nil {
			return err
		}
	}
	return nil
}

func writeGapsMarkdown(b *strings.Builder, ledgers []*ledger.Ledger) error {
	cov := ledgers[0]
	b.WriteString("# Interop coverage gaps\n\n")
	b.WriteString("<!-- Generated by render-interop-coverage -summary -write-gaps. DO NOT EDIT. -->\n\n")
	fmt.Fprintf(b, "Pinned opcua-interop version: **%s**\n\n", cov.InteropVersion)

	statusCounts := map[string]int{}
	for _, e := range cov.Entries {
		statusCounts[e.Status]++
	}
	b.WriteString("## Status totals of coverage.json (open62541 and Eclipse Milo)\n\n")
	var statuses []string
	for s := range statusCounts {
		statuses = append(statuses, s)
	}
	sort.Strings(statuses)
	for _, s := range statuses {
		fmt.Fprintf(b, "- `%s`: %d\n", s, statusCounts[s])
	}
	writeReasons(b, ledgers)
	b.WriteString("\n## Unverified rows of coverage.json\n\n")
	b.WriteString("| Capability | Dir | Reason | Next action |\n|---|:---:|---|---|\n")
	var unverified []*ledger.Row
	for _, e := range cov.Entries {
		if e.Status == "unverified" {
			unverified = append(unverified, e)
		}
	}
	sort.Slice(unverified, func(i, j int) bool {
		if unverified[i].Reason != unverified[j].Reason {
			return unverified[i].Reason < unverified[j].Reason
		}
		if unverified[i].Capability != unverified[j].Capability {
			return unverified[i].Capability < unverified[j].Capability
		}
		return unverified[i].Direction < unverified[j].Direction
	})
	for _, e := range unverified {
		next := e.NextAction
		if next == "" {
			next = "—"
		}
		fmt.Fprintf(b, "| `%s` | %s | `%s` | %s |\n",
			e.Capability, directionHeaders[e.Direction], e.Reason, next)
	}
	b.WriteString("\n")
	return nil
}

// ledgerName is the short name of a ledger: that of the peer, or of the two
// peers of coverage.json.
func ledgerName(l *ledger.Ledger) string {
	name := strings.TrimSuffix(filepath.Base(l.Path), ".json")
	if name == "coverage" {
		return "open62541 + Milo"
	}
	return strings.TrimPrefix(name, "ledger-")
}

// writeReasons writes how many rows of each ledger have each status and reason:
// a limit of the peer stack, of the adapter or test PKI, and what nobody tried
// are three different things.
func writeReasons(b *strings.Builder, ledgers []*ledger.Ledger) {
	type key struct{ status, reason string }
	counts := map[key][]int{}
	for i, l := range ledgers {
		for _, r := range l.Entries {
			k := key{r.Status, r.Reason}
			if counts[k] == nil {
				counts[k] = make([]int, len(ledgers))
			}
			counts[k][i]++
		}
	}
	order := map[string]int{ledger.Verified: 0, ledger.Unverified: 1, ledger.Unsupported: 2, ledger.Deferred: 3, ledger.Blocked: 4, ledger.NotApplicable: 5}
	keys := make([]key, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].status != keys[j].status {
			return order[keys[i].status] < order[keys[j].status]
		}
		return keys[i].reason < keys[j].reason
	})
	fmt.Fprintf(b, "\n## Rows by status and reason, all %d ledgers\n\n", len(ledgers))
	b.WriteString("| Status | Reason | Meaning |")
	for _, l := range ledgers {
		b.WriteString(" " + ledgerName(l) + " |")
	}
	b.WriteString(" Total |\n|---|---|---|" + strings.Repeat("---:|", len(ledgers)+1) + "\n")
	for _, k := range keys {
		reason, meaning := "—", "—"
		if k.reason != "" {
			reason = "`" + k.reason + "`"
			if m := ledger.Reasons[k.status][k.reason]; m != "" {
				meaning = m
			}
		}
		fmt.Fprintf(b, "| %s | %s | %s |", k.status, reason, meaning)
		total := 0
		for _, n := range counts[k] {
			total += n
			fmt.Fprintf(b, " %d |", n)
		}
		fmt.Fprintf(b, " %d |\n", total)
	}
}

func normalizeGroups(groups []string) []string {
	allowed := map[string]bool{
		"status": true, "reason": true, "capability": true, "profile": true, "direction": true,
	}
	var out []string
	for _, g := range groups {
		g = strings.TrimSpace(g)
		if g == "" {
			continue
		}
		if !allowed[g] {
			must(fmt.Errorf("unknown -group-by key %q", g))
		}
		out = append(out, g)
	}
	if len(out) == 0 {
		return []string{"status", "reason"}
	}
	return out
}

func writeMarkdown(path string, caps []capability, cov *ledger.Ledger) error {
	byCapDir := map[string]*ledger.Row{}
	for _, e := range cov.Entries {
		byCapDir[e.Capability+"|"+e.Direction] = e
	}

	profiles := map[string][]capability{}
	var profileOrder []string
	for _, c := range caps {
		if _, ok := profiles[c.Profile]; !ok {
			profileOrder = append(profileOrder, c.Profile)
		}
		profiles[c.Profile] = append(profiles[c.Profile], c)
	}
	sort.Strings(profileOrder)

	var b strings.Builder
	b.WriteString("# go-opcua Interoperability Coverage\n\n")
	b.WriteString("<!-- Code generated by internal/cmd/render-interop-coverage. DO NOT EDIT. -->\n\n")
	b.WriteString("Source of truth: [`capabilities.json`](capabilities.json) + [`coverage.json`](coverage.json).\n")
	b.WriteString("Regenerate with `go generate ./interop`.\n")
	b.WriteString("Gap summary: `go run ./internal/cmd/render-interop-coverage -summary`.\n\n")
	fmt.Fprintf(&b, "Pinned opcua-interop version: **%s**\n\n", cov.InteropVersion)
	b.WriteString("| Status | Meaning |\n|---|---|\n")
	b.WriteString("| ✅ verified | Peer direction proven by named non-skipping interop test |\n")
	b.WriteString("| ⬜ unverified | No evidence, but not because of the peer stack: no test yet, or a limit of the opcua-interop adapter or test PKI (the `reason` says which, [GAPS.md](GAPS.md)) |\n")
	b.WriteString("| N/A unsupported | The peer stack does not implement it, or not in a way that conforms (`reason`) |\n")
	b.WriteString("| N/A not-applicable | Direction is nonsensical for this capability |\n")
	b.WriteString("| Deferred | Excluded from the current parity claim, with a `reason` |\n")
	b.WriteString("| Blocked | Temporary; requires linked issue |\n\n")
	b.WriteString("Directions: **C→O** Go client→open62541, **C→M** Go client→Milo, **O→S** open62541→Go server, **M→S** Milo→Go server.\n")
	b.WriteString("Go↔Go tests never earn ✅.\n\n")

	for _, profile := range profileOrder {
		b.WriteString("## " + profile + "\n\n")
		b.WriteString("| Capability | C→O | C→M | O→S | M→S | Evidence |\n")
		b.WriteString("|---|:---:|:---:|:---:|:---:|---|\n")
		for _, cap := range profiles[profile] {
			cells := make([]string, 0, 4)
			var evidence []string
			for _, d := range allDirections {
				e := byCapDir[cap.ID+"|"+d]
				render := allowedStatuses[e.Status]
				if e.Status == "unsupported" || e.Status == "not-applicable" {
					render = "N/A"
				}
				cells = append(cells, render)
				if e.Status == "verified" && e.Test != "" {
					ev := e.Test
					if e.Case != "" {
						ev += " / " + e.Case
					}
					evidence = append(evidence, directionHeaders[d]+": `"+ev+"`")
				}
			}
			evCol := "—"
			if len(evidence) > 0 {
				evCol = strings.Join(evidence, "; ")
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s |\n",
				cap.Title, cells[0], cells[1], cells[2], cells[3], evCol)
		}
		b.WriteString("\n")
	}

	return os.WriteFile(path, []byte(b.String()), 0o644)
}

func validDirection(d string) bool {
	return contains(allDirections, d)
}

func contains(ss []string, want string) bool {
	for _, s := range ss {
		if s == want {
			return true
		}
	}
	return false
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
