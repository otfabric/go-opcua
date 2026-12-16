// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/types"
	"hash/fnv"
	"runtime"
	"sort"
	"strings"

	"golang.org/x/tools/go/ssa"
)

// Inventory is the content of docs/design/callback-inventory.json.
type Inventory struct {
	Comment  string   `json:"comment"`
	Schema   string   `json:"schema"`
	BuildEnv []string `json:"build_env"`
	// GoVersion is the Go release whose standard library was analysed:
	// calls through it differ between releases.
	GoVersion  string              `json:"go_version"`
	Method     []string            `json:"method"`
	Exclusions []string            `json:"exclusions"`
	Gaps       []string            `json:"gaps"`
	Kinds      []KindEntry         `json:"kinds"`
	LockPaths  map[string]LockPath `json:"lock_paths"`
	Summary    Summary             `json:"summary"`
	Sites      []Site              `json:"sites"`
}

// Summary counts the sites.
type Summary struct {
	Sites          int            `json:"sites"`
	ByCategory     map[string]int `json:"by_category"`
	ByRemediation  map[string]int `json:"by_remediation"`
	ByWorkstream   map[string]int `json:"by_workstream"`
	UnderLock      int            `json:"under_internal_lock"`
	OnWorker       int            `json:"on_essential_worker"`
	Requirement1   int            `json:"violates_requirement_1"`
	Requirement2   int            `json:"violates_requirement_2"`
	HandClassified int            `json:"hand_classified_sites"`
	ByReview       map[string]int `json:"by_review"`
}

// KindEntry is the classification of one kind of application code.
type KindEntry struct {
	Kind       string `json:"kind"`
	Sites      int    `json:"sites"`
	Category   string `json:"category"`
	Model      string `json:"execution_model"`
	Workstream int    `json:"workstream"`
	Ordering   string `json:"ordering,omitempty"`
	Notes      string `json:"notes,omitempty"`
}

// Site is one application execution point.
type Site struct {
	ID       string   `json:"id"`
	File     string   `json:"file"`
	Line     int      `json:"line"`
	Function string   `json:"function"`
	Call     string   `json:"call"`
	Via      []string `json:"via_external,omitempty"`
	// Reach is "direct" when the site calls application code itself or
	// through static calls inside external code, "possible" when only
	// through an interface or function-value call inside external code
	// (resolved field-based: may be infeasible).
	Reach       string     `json:"reach"`
	Kinds       []string   `json:"application_code"`
	Category    string     `json:"category"`
	Workstream  int        `json:"workstream"`
	Remediation string     `json:"remediation"`
	MoveOutOf   []string   `json:"move_out_of,omitempty"`
	Locks       []HeldLock `json:"locks_held,omitempty"`
	// PossibleLocks are reached only through calls of function values or
	// external code resolved field-based (path_confidence value): the
	// path may be infeasible.
	PossibleLockCount int        `json:"possible_lock_count,omitempty"`
	PossibleLocks     []string   `json:"possible_lock_examples,omitempty"`
	Goroutines        Goroutines `json:"goroutines"`
	Cancel            string     `json:"cancellation"`
	Panic             string     `json:"panic"`
	Goexit            string     `json:"goexit"`
	Block             string     `json:"block"`
	Reentry           Reentry    `json:"reentrancy"`
	Violates          []string   `json:"violates,omitempty"`
	Resources         []string   `json:"resources_held,omitempty"`
	// EssentialConfidence is the path confidence of the best path from an
	// essential worker.
	EssentialConfidence string  `json:"essential_worker_path,omitempty"`
	Hand                string  `json:"hand_classification,omitempty"`
	Review              *Review `json:"review,omitempty"`
}

// HeldLock is a lock that may be held at a site.
type HeldLock struct {
	Lock     string `json:"lock"`
	Mode     string `json:"mode"`
	Deferred bool   `json:"released_by_defer"`
	// Confidence is that of the best path from the acquisition to the
	// site: static (static calls only) or dispatch (through an interface
	// method call).
	Confidence string `json:"path_confidence"`
	// Path names an entry of lock_paths: where the lock is taken and the
	// calls from there to the site.
	Path string `json:"path"`
}

// LockPath is where a lock is taken and the calls that lead from there to
// a site (outermost first; long paths are shortened in the middle).
type LockPath struct {
	Acquired string   `json:"acquired"`
	Calls    []string `json:"calls,omitempty"`
}

// Goroutines says where a site runs.
type Goroutines struct {
	RootCount  int      `json:"goroutine_root_count"`
	Roots      []string `json:"goroutine_root_examples,omitempty"`
	APICount   int      `json:"application_api_count"`
	APIExample []string `json:"application_api_examples,omitempty"`
	Essential  []string `json:"essential_workers,omitempty"`
	// PossibleEssential counts the essential workers reached only through
	// calls of function values (path_confidence value).
	PossibleEssential int `json:"possible_essential_worker_count,omitempty"`
}

// Reentry lists the exported API that acquires a lock held at the site.
type Reentry struct {
	CycleAPICount int      `json:"lock_cycle_api_count"`
	CycleExamples []string `json:"lock_cycle_api_examples,omitempty"`
	Notes         string   `json:"notes,omitempty"`
}

func analyse(p *program) *Inventory {
	a := newAnalyser(p)
	logTime("analyser")
	raw := a.collectSites()
	logTime("sites")

	// Exported API acquiring each lock.
	apiByLock := map[string][]string{}
	for _, api := range a.apis {
		for k := range a.acqAll[api] {
			apiByLock[k] = append(apiByLock[k], p.funcName(api))
		}
	}

	inv := &Inventory{
		Comment:   "Generated by go run ./internal/cmd/callbackinventory; do not edit. Hand classification lives in internal/cmd/callbackinventory/kinds.go. See docs/design/callback-isolation.md.",
		Schema:    "callback-inventory-v1",
		BuildEnv:  buildEnv[:3],
		GoVersion: goRelease(),
		Method:    methodText,
		Gaps:      append([]string(nil), p.synth.Gaps...),
	}
	for k, why := range excludedIfaces {
		inv.Exclusions = append(inv.Exclusions, k+": "+why)
	}
	sort.Strings(inv.Exclusions)
	sort.Strings(inv.Gaps)

	rootCache := map[*ssa.Function]rootInfo{}
	kindSites := map[string]int{}
	ids := map[string]int{}
	for _, rs := range raw {
		file, line, col := p.position(rs.site.Pos())
		if file == "" {
			file, line, col = p.position(rs.fn.Pos())
		}
		s := Site{
			File:     file,
			Line:     line,
			Function: p.funcName(rs.fn),
			Call:     a.describeCall(rs),
			Via:      sortedKeys(rs.via),
			Reach:    reach(rs.direct),
			Kinds:    a.appKinds(rs),
		}
		id := fmt.Sprintf("%s:%d:%d", file, line, col)
		ids[id]++
		if n := ids[id]; n > 1 {
			id = fmt.Sprintf("%s#%d", id, n)
		}
		s.ID = id
		for _, k := range s.Kinds {
			kindSites[kindOf(k)]++
		}

		held := a.heldAt(rs.fn, rs.site)
		var possible []string
		for _, k := range sortedKeys(held) {
			st := held[k].st
			mode := "write"
			switch {
			case st.once:
				mode = "once"
			case st.read && !st.write:
				mode = "read"
			}
			hl := HeldLock{Lock: k, Mode: mode, Deferred: st.deferred || st.once, Confidence: levelNames[held[k].level]}
			if hl.Confidence != levelNames[levelValue] {
				ch := a.chain(rs.fn, rs.site, k)
				var lp LockPath
				if len(ch) > 0 {
					lp.Acquired, lp.Calls = ch[0], ch[1:]
				}
				if len(lp.Calls) > 4 {
					lp.Calls = append(lp.Calls[:2:2], append([]string{fmt.Sprintf("... %d calls ...", len(lp.Calls)-4)}, lp.Calls[len(lp.Calls)-2:]...)...)
				}
				hl.Path = inv.lockPath(lp)
			}
			if hl.Confidence == levelNames[levelValue] {
				// Field-based paths: listed by name only, for review.
				possible = append(possible, k)
				continue
			}
			s.Locks = append(s.Locks, hl)
		}

		s.PossibleLockCount = len(possible)
		s.PossibleLocks = examples(possible, "", 4)

		ri, ok := rootCache[rs.fn]
		if !ok {
			ri = a.roots(rs.fn)
			rootCache[rs.fn] = ri
		}
		roots := sortedKeys(ri.goroutines)
		s.Goroutines.RootCount = len(roots)
		eslevel := -1
		possibleWorkers := map[string]bool{}
		for _, r := range roots {
			w := essentialWorker(r)
			if w == "" {
				continue
			}
			l := ri.goroutines[r]
			if l == levelValue {
				possibleWorkers[w] = true
				continue
			}
			s.Goroutines.Essential = append(s.Goroutines.Essential, w)
			if eslevel < 0 || l < eslevel {
				eslevel = l
			}
		}
		for _, w := range s.Goroutines.Essential {
			delete(possibleWorkers, w)
		}
		s.Goroutines.PossibleEssential = len(possibleWorkers)
		if eslevel >= 0 {
			s.EssentialConfidence = levelNames[eslevel]
		}
		var short []string
		for _, r := range roots {
			short = append(short, strings.SplitN(r, " (go statement", 2)[0])
		}
		s.Goroutines.Roots = examples(uniq(short), pkgOf(s.Function), 3)
		apis := sortedKeys(ri.apis)
		s.Goroutines.APICount = len(apis)
		s.Goroutines.APIExample = examples(apis, pkgOf(s.Function), 2)
		s.Goroutines.Essential = uniq(s.Goroutines.Essential)
		for _, f := range sortedKeys(ri.frames) {
			if ri.frames[f] < levelValue {
				s.Resources = append(s.Resources, frames[f])
			}
		}

		// Reentrancy: exported API that acquires a held lock.
		cyc := map[string]bool{}
		for _, l := range s.Locks {
			for _, api := range apiByLock[l.Lock] {
				cyc[api] = true
			}
		}
		capis := sortedKeys(cyc)
		s.Reentry.CycleAPICount = len(capis)
		s.Reentry.CycleExamples = examples(capis, pkgOf(s.Function), 3)

		s.Cancel = a.cancellation(rs)
		s.Panic = panicText(ri, rs, a)
		s.Goexit = goexitText(s)
		s.Block = blockText(s)
		classify(&s)
		inv.Sites = append(inv.Sites, s)
	}
	inv.Kinds = kindTable(kindSites)
	inv.Summary = summarise(inv.Sites)
	return inv
}

func uniq(s []string) []string {
	sort.Strings(s)
	var out []string
	for i, v := range s {
		if i == 0 || v != s[i-1] {
			out = append(out, v)
		}
	}
	return out
}

func pkgOf(fn string) string {
	fn = strings.TrimPrefix(strings.TrimPrefix(fn, "("), "*")
	if i := strings.LastIndex(fn, "/"); i >= 0 {
		if j := strings.Index(fn[i:], "."); j >= 0 {
			return fn[:i+j]
		}
	}
	if j := strings.Index(fn, "."); j >= 0 {
		return fn[:j]
	}
	return fn
}

// examples picks up to n names, those of package pkg first.
func examples(names []string, pkg string, n int) []string {
	var same, other []string
	for _, x := range names {
		if pkgOf(x) == pkg {
			same = append(same, x)
		} else {
			other = append(other, x)
		}
	}
	all := append(same, other...)
	if len(all) > n {
		all = all[:n]
	}
	return all
}

func (a *analyser) describeCall(rs *rawSite) string {
	c := rs.site.Common()
	prefix := ""
	switch rs.site.(type) {
	case *ssa.Go:
		prefix = "go "
	case *ssa.Defer:
		prefix = "defer "
	}
	if c.IsInvoke() {
		return prefix + types.TypeString(c.Value.Type(), a.p.qualifier) + "." + c.Method.Name()
	}
	if callee := c.StaticCallee(); callee != nil {
		return prefix + a.p.funcName(callee)
	}
	return prefix + "func value " + a.valueName(c.Value)
}

func (a *analyser) valueName(v ssa.Value) string {
	switch v := v.(type) {
	case *ssa.UnOp:
		if fa, ok := v.X.(*ssa.FieldAddr); ok {
			pt := fa.X.Type().Underlying().(*types.Pointer)
			st := pt.Elem().Underlying().(*types.Struct)
			return types.TypeString(pt.Elem(), a.p.qualifier) + "." + st.Field(fa.Field).Name()
		}
		if g, ok := v.X.(*ssa.Global); ok {
			return a.p.short(g.Pkg.Pkg.Path()) + "." + g.Name()
		}
	case *ssa.Field:
		st := v.X.Type().Underlying().(*types.Struct)
		return types.TypeString(v.X.Type(), a.p.qualifier) + "." + st.Field(v.Field).Name()
	case *ssa.Parameter:
		return "parameter " + v.Name()
	case *ssa.FreeVar:
		return "captured " + v.Name()
	}
	return v.Name() + " (" + types.TypeString(v.Type(), a.p.qualifier) + ")"
}

func (a *analyser) cancellation(rs *rawSite) string {
	sig := rs.site.Common().Signature()
	if len(rs.via) > 0 {
		return "none: reached through external code"
	}
	for i := 0; i < sig.Params().Len(); i++ {
		if types.TypeString(sig.Params().At(i).Type(), nil) == "context.Context" {
			return "context.Context passed"
		}
	}
	return "none: no context parameter"
}

func panicText(ri rootInfo, rs *rawSite, a *analyser) string {
	var parts []string
	if len(ri.unrecovered) > 0 {
		parts = append(parts, fmt.Sprintf("unrecovered on %d goroutine root(s): process exits", len(ri.unrecovered)))
	}
	if ri.apiPanics {
		parts = append(parts, "propagates to the application's call")
	}
	if len(parts) == 0 {
		return "recovered on every path"
	}
	return strings.Join(parts, "; ")
}

func goexitText(s Site) string {
	var parts []string
	for _, l := range s.Locks {
		if !l.Deferred {
			parts = append(parts, l.Lock)
		}
	}
	out := "ends the calling goroutine; deferred unlocks run"
	if len(parts) > 0 {
		out = "leaves held: " + strings.Join(parts, ", ")
	}
	if len(s.Goroutines.Essential) > 0 {
		out += "; ends an essential worker unless it restarts"
	}
	return out
}

func blockText(s Site) string {
	var parts []string
	if len(s.Locks) > 0 {
		parts = append(parts, "operations needing a held lock wait")
	}
	if len(s.Resources) > 0 {
		parts = append(parts, "held resources stay occupied")
	}
	if len(s.Goroutines.Essential) > 0 {
		parts = append(parts, "essential workers stall")
	}
	if len(parts) == 0 {
		return "blocks only its own operation"
	}
	return strings.Join(parts, "; ")
}

func summarise(sites []Site) Summary {
	sum := Summary{
		Sites:         len(sites),
		ByCategory:    map[string]int{},
		ByRemediation: map[string]int{},
		ByWorkstream:  map[string]int{},
		ByReview:      map[string]int{},
	}
	for _, s := range sites {
		sum.ByCategory[s.Category]++
		sum.ByRemediation[s.Remediation]++
		sum.ByWorkstream[fmt.Sprint(s.Workstream)]++
		if len(s.Locks) > 0 {
			sum.UnderLock++
		}
		if len(s.Goroutines.Essential) > 0 {
			sum.OnWorker++
		}
		for _, v := range s.Violates {
			switch v {
			case "R1":
				sum.Requirement1++
			case "R2":
				sum.Requirement2++
			}
		}
		if s.Hand != "" {
			sum.HandClassified++
		}
		if s.Review != nil {
			sum.ByReview[s.Review.Verdict]++
		}
	}
	return sum
}

// marshal writes the inventory as indented JSON with one site per line,
// so that a change of the library shows as a change of its sites' lines.
func (inv *Inventory) marshal() ([]byte, error) {
	sites := inv.Sites
	head := *inv
	head.Sites = nil
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(&head); err != nil {
		return nil, err
	}
	out := bytes.TrimSuffix(bytes.TrimSpace(b.Bytes()), []byte("}"))
	out = bytes.TrimSuffix(bytes.TrimSpace(out), []byte("\"sites\": null"))
	var buf bytes.Buffer
	buf.Write(out)
	buf.WriteString("\"sites\": [\n")
	for i, s := range sites {
		var line bytes.Buffer
		e := json.NewEncoder(&line)
		e.SetEscapeHTML(false)
		if err := e.Encode(s); err != nil {
			return nil, err
		}
		buf.WriteString("    ")
		buf.Write(bytes.TrimSpace(line.Bytes()))
		if i < len(sites)-1 {
			buf.WriteString(",")
		}
		buf.WriteString("\n")
	}
	buf.WriteString("  ]\n}\n")
	return buf.Bytes(), nil
}

func (inv *Inventory) lockPath(lp LockPath) string {
	h := fnv.New32a()
	h.Write([]byte(lp.Acquired))
	for _, c := range lp.Calls {
		h.Write([]byte{0})
		h.Write([]byte(c))
	}
	id := fmt.Sprintf("P%08x", h.Sum32())
	if inv.LockPaths == nil {
		inv.LockPaths = map[string]LockPath{}
	}
	inv.LockPaths[id] = lp
	return id
}

// goRelease returns the Go release of the toolchain, go1.N.P: the
// analysis includes the standard library, whose call graph changes between
// patch releases too.
func goRelease() string {
	v, _, _ := strings.Cut(runtime.Version(), " ")
	return v
}

func reach(direct bool) string {
	if direct {
		return "direct"
	}
	return "possible"
}
