// SPDX-License-Identifier: MIT

package main

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/tools/go/callgraph"
	"golang.org/x/tools/go/ssa"
)

// pred is a way into a function: a call from a library function, a go
// statement, a call by the application (exported API), or a goroutine
// that external code starts.
type pred struct {
	fn     *ssa.Function       // library caller (call or go statement)
	site   ssa.CallInstruction // its call site
	goStmt bool                // site starts a goroutine running the callee
	api    bool                // the application calls the function
	extGo  string              // external goroutine root
	// level is the confidence of the edge: static (a static call, or a
	// higher-order call whose argument is resolved), dispatch (an interface
	// method call, resolved by the types that flow to the receiver) or
	// value (a call of a function value, or through external code,
	// resolved field-based: every closure stored in a field of that type
	// is a callee, so the path may be infeasible).
	level int
	// hops are the higher-order functions between fn and the callee: fn
	// passes the callee as an argument at site, and each hop calls its
	// parameter (innermost last). See computePreds.
	hops []hop
}

// hop is a call of a function parameter.
type hop struct {
	fn   *ssa.Function
	site ssa.CallInstruction
}

type analyser struct {
	p        *program
	la       *lockAnalysis
	preds    map[*ssa.Function][]pred
	extCache map[*ssa.Function][]pred
	entry    map[*ssa.Function]map[string]witness
	recovers map[*ssa.Function]bool
	acqAll   map[*ssa.Function]map[string]bool
	apis     []*ssa.Function
}

// witness records how a lock held on entry got there.
type witness struct {
	st    lockSt
	level int // the lowest confidence on the best path seen
	dist  int // calls from the acquisition: witnesses form no cycle
	from  *ssa.Function
	site  ssa.CallInstruction
	hops  []hop
}

func (p *program) short(path string) string {
	if path == p.module {
		return "opcua"
	}
	return strings.TrimPrefix(path, p.module+"/")
}

func (p *program) qualifier(pkg *types.Package) string {
	if p.inModule(pkg) {
		return p.short(pkg.Path())
	}
	return pkg.Path()
}

// funcName is a stable, module-relative function name.
func (p *program) funcName(fn *ssa.Function) string {
	s := fn.RelString(nil)
	s = strings.ReplaceAll(s, p.module+"/", "")
	s = strings.ReplaceAll(s, p.module+".", "opcua.")
	return s
}

func (p *program) position(pos token.Pos) (string, int, int) {
	if !pos.IsValid() {
		return "", 0, 0
	}
	ps := p.prog.Fset.Position(pos)
	rel, err := filepath.Rel(p.root, ps.Filename)
	if err != nil || strings.HasPrefix(rel, "..") {
		return ps.Filename, ps.Line, ps.Column
	}
	return filepath.ToSlash(rel), ps.Line, ps.Column
}

func (p *program) where(pos token.Pos) string {
	f, l, _ := p.position(pos)
	if f == "" {
		return "?"
	}
	return fmt.Sprintf("%s:%d", f, l)
}

func newAnalyser(p *program) *analyser {
	a := &analyser{
		p:        p,
		la:       newLockAnalysis(p),
		preds:    map[*ssa.Function][]pred{},
		extCache: map[*ssa.Function][]pred{},
		entry:    map[*ssa.Function]map[string]witness{},
		recovers: map[*ssa.Function]bool{},
		acqAll:   map[*ssa.Function]map[string]bool{},
	}
	a.la.run()
	logTime("locks")
	a.computePreds()
	logTime("preds")
	a.propagate()
	logTime("propagate")
	a.computeRecovers()
	a.computeAcquires()
	logTime("acquires")
	return a
}

func (a *analyser) libFuncs() []*ssa.Function {
	var fns []*ssa.Function
	for fn := range a.p.graph.Nodes {
		if a.p.isLib(fn) {
			fns = append(fns, fn)
		}
	}
	sortFuncs(a.p, fns)
	return fns
}

// sortFuncs orders functions by name and position. A token.Pos is not
// stable across runs: packages load in parallel.
func sortFuncs(p *program, fns []*ssa.Function) {
	key := map[*ssa.Function]string{}
	for _, fn := range fns {
		f, l, c := p.position(fn.Pos())
		key[fn] = fmt.Sprintf("%s|%s:%08d:%04d", fn.String(), f, l, c)
	}
	sort.SliceStable(fns, func(i, j int) bool { return key[fns[i]] < key[fns[j]] })
}

// predKey orders preds: the call graph's edge lists follow map order.
func (a *analyser) predKey(p pred) string {
	var b strings.Builder
	if p.fn != nil {
		b.WriteString(a.p.funcName(p.fn))
	}
	if p.site != nil {
		f, l, c := a.p.position(p.site.Pos())
		fmt.Fprintf(&b, "|%s:%08d:%04d", f, l, c)
	}
	fmt.Fprintf(&b, "|%v|%v|%s|%d", p.goStmt, p.api, p.extGo, p.level)
	for _, h := range p.hops {
		b.WriteString("|" + a.p.funcName(h.fn))
		if h.site != nil {
			f, l, c := a.p.position(h.site.Pos())
			fmt.Fprintf(&b, "@%s:%08d:%04d", f, l, c)
		}
	}
	return b.String()
}

func (a *analyser) sortPreds(ps []pred) {
	key := make([]string, len(ps))
	idx := make([]int, len(ps))
	for i, p := range ps {
		key[i], idx[i] = a.predKey(p), i
	}
	sort.SliceStable(idx, func(i, j int) bool { return key[idx[i]] < key[idx[j]] })
	out := make([]pred, len(ps))
	for i, k := range idx {
		out[i] = ps[k]
	}
	copy(ps, out)
}

func (a *analyser) computePreds() {
	apiSet := map[*ssa.Function]bool{}
	for _, fn := range a.libFuncs() {
		node := a.p.graph.Nodes[fn]
		var ps, ext []pred
		for _, e := range node.In {
			c := e.Caller.Func
			_, isGo := e.Site.(*ssa.Go)
			switch {
			case a.p.isLib(c):
				if !isGo {
					if hp, ok := a.higherOrder(fn, c, e.Site, nil, 0); ok {
						ps = append(ps, hp...)
						continue
					}
				}
				ps = append(ps, pred{fn: c, site: e.Site, goStmt: isGo, level: edgeLevel(e.Site)})
			case a.p.isSynth(c):
				ps = append(ps, pred{api: true})
				apiSet[fn] = true
			default:
				if isGo {
					ext = append(ext, pred{extGo: a.p.funcName(c) + " starts it"})
					continue
				}
				ext = append(ext, a.external(c)...)
			}
		}
		if len(ext) > 0 {
			// A closure passed to external code (sort.Slice, sync.Map.Range,
			// http.HandlerFunc) is called on behalf of the function that
			// created it: keep the boundary calls made by its parent.
			if parent := fn.Parent(); parent != nil {
				var kept []pred
				for _, e := range ext {
					if e.fn == parent || e.extGo != "" {
						kept = append(kept, e)
					}
				}
				if len(kept) > 0 {
					ext = kept
				}
			} else {
				for i := range ext {
					ext[i].level = levelValue
				}
			}
			ps = append(ps, ext...)
		}
		a.sortPreds(ps)
		a.preds[fn] = dedupPreds(ps)
	}
	for fn := range a.preds {
		if a.p.isExportedAPI(fn) {
			apiSet[fn] = true
		}
	}
	for fn := range apiSet {
		a.apis = append(a.apis, fn)
	}
	sort.Slice(a.apis, func(i, j int) bool { return a.p.funcName(a.apis[i]) < a.p.funcName(a.apis[j]) })
}

// higherOrder handles a call of a function parameter: f calls its
// parameter at site, and the callee is callee. A context-insensitive
// call graph would let callee inherit the locks of every caller of f,
// whatever function each of them passes (server.outside and
// pubsub.(*PubSub).protect run every closure of their package). The
// preds returned are instead the calls of f that pass callee itself,
// with f as a hop. It reports false when the call is not of a
// parameter or the argument cannot be resolved; the caller then falls
// back to the plain edge.
func (a *analyser) higherOrder(callee, f *ssa.Function, site ssa.CallInstruction, inner []hop, depth int) ([]pred, bool) {
	if depth > 3 {
		return nil, false
	}
	idx := paramIndex(f, site.Common().Value)
	if idx < 0 {
		return nil, false
	}
	hops := append([]hop{{f, site}}, inner...)
	node := a.p.graph.Nodes[f]
	var out []pred
	for _, e := range node.In {
		c := e.Caller.Func
		if !a.p.isLib(c) {
			if a.p.isSynth(c) {
				out = append(out, pred{api: true})
				continue
			}
			return nil, false
		}
		cc := e.Site.Common()
		i := idx
		if cc.IsInvoke() {
			i-- // the receiver is not among the arguments
		}
		if i < 0 || i >= len(cc.Args) {
			return nil, false
		}
		_, isGo := e.Site.(*ssa.Go)
		switch r := resolveFunc(cc.Args[i]); {
		case r.fn != nil:
			if sameFunc(r.fn, callee) {
				out = append(out, pred{fn: c, site: e.Site, goStmt: isGo, hops: hops})
			}
		case r.param:
			if isGo {
				return nil, false
			}
			// The argument is c's own parameter: the callee is the
			// function passed to c.
			if pp, ok := a.forward(callee, c, cc.Args[i], hops, depth+1); ok {
				out = append(out, pp...)
			} else {
				return nil, false
			}
		default:
			return nil, false
		}
	}
	return out, true
}

// forward follows a function argument that is the caller's own
// parameter one level up.
func (a *analyser) forward(callee, f *ssa.Function, arg ssa.Value, hops []hop, depth int) ([]pred, bool) {
	if depth > 3 {
		return nil, false
	}
	idx := paramIndex(f, arg)
	if idx < 0 {
		return nil, false
	}
	var out []pred
	for _, e := range a.p.graph.Nodes[f].In {
		c := e.Caller.Func
		if !a.p.isLib(c) {
			if a.p.isSynth(c) {
				out = append(out, pred{api: true})
				continue
			}
			return nil, false
		}
		cc := e.Site.Common()
		i := idx
		if cc.IsInvoke() {
			i--
		}
		if i < 0 || i >= len(cc.Args) {
			return nil, false
		}
		_, isGo := e.Site.(*ssa.Go)
		h := append([]hop{{f, nil}}, hops...)
		switch r := resolveFunc(cc.Args[i]); {
		case r.fn != nil:
			if sameFunc(r.fn, callee) {
				out = append(out, pred{fn: c, site: e.Site, goStmt: isGo, hops: h})
			}
		case r.param && !isGo:
			pp, ok := a.forward(callee, c, cc.Args[i], h, depth+1)
			if !ok {
				return nil, false
			}
			out = append(out, pp...)
		default:
			return nil, false
		}
	}
	return out, true
}

// appParam returns the index of the parameter of external function g
// through which all its calls of application code go (the receiver of
// an invoke, a called function value), or -1.
func (a *analyser) appParam(g *ssa.Function) int {
	idx := -2
	for _, e := range a.p.graph.Nodes[g].Out {
		if !a.p.isSynth(e.Callee.Func) {
			continue
		}
		cc := e.Site.Common()
		if cc.StaticCallee() != nil {
			return -1 // a direct call of application code
		}
		i := paramIndex(g, unwrapValue(cc.Value))
		if i < 0 || (idx != -2 && i != idx) {
			return -1
		}
		idx = i
	}
	if idx < 0 {
		return -1
	}
	return idx
}

// argAt returns the value a call passes for parameter i of its callee
// (the receiver of a method is parameter 0).
func argAt(cc *ssa.CallCommon, i int) ssa.Value {
	if cc.IsInvoke() {
		if i == 0 {
			return cc.Value
		}
		i--
	}
	if i < len(cc.Args) {
		return cc.Args[i]
	}
	return nil
}

// unwrapValue strips conversions between interface and concrete types.
func unwrapValue(v ssa.Value) ssa.Value {
	for {
		switch x := v.(type) {
		case *ssa.ChangeType:
			v = x.X
		case *ssa.MakeInterface:
			v = x.X
		case *ssa.ChangeInterface:
			v = x.X
		default:
			return v
		}
	}
}

// paramIndex returns the index of v among f's parameters, or -1.
func paramIndex(f *ssa.Function, v ssa.Value) int {
	for {
		switch x := v.(type) {
		case *ssa.ChangeType:
			v = x.X
			continue
		case *ssa.Parameter:
			for i, p := range f.Params {
				if p == x {
					return i
				}
			}
		}
		return -1
	}
}

type resolved struct {
	fn    *ssa.Function
	param bool
}

// resolveFunc resolves a function-valued argument.
func resolveFunc(v ssa.Value) resolved {
	for {
		switch x := v.(type) {
		case *ssa.ChangeType:
			v = x.X
			continue
		case *ssa.MakeClosure:
			return resolved{fn: x.Fn.(*ssa.Function)}
		case *ssa.Function:
			return resolved{fn: x}
		case *ssa.Parameter:
			return resolved{param: true}
		}
		return resolved{}
	}
}

// sameFunc compares a resolved argument with a call graph callee; a bound
// method wrapper stands for its method.
func sameFunc(arg, callee *ssa.Function) bool {
	if arg == callee {
		return true
	}
	if arg.Synthetic != "" && arg.Object() != nil && callee.Object() != nil {
		return arg.Object() == callee.Object()
	}
	return false
}

func dedupPreds(ps []pred) []pred {
	type k struct {
		fn    *ssa.Function
		site  ssa.CallInstruction
		g     bool
		api   bool
		ext   string
		hops  string
		level int
	}
	seen := map[k]bool{}
	var out []pred
	for _, p := range ps {
		var hs []string
		for _, h := range p.hops {
			hs = append(hs, fmt.Sprintf("%p/%p", h.fn, h.site))
		}
		key := k{p.fn, p.site, p.goStmt, p.api, p.extGo, strings.Join(hs, ","), p.level}
		if !seen[key] {
			seen[key] = true
			out = append(out, p)
		}
	}
	return out
}

// external returns the library calls (and goroutines) through which
// external function g can be reached, searching external callers
// backwards to a bounded depth.
func (a *analyser) external(g *ssa.Function) []pred {
	if ps, ok := a.extCache[g]; ok {
		return ps
	}
	a.extCache[g] = nil
	// weak marks a path through an interface or function-value call
	// inside external code: VTA resolves those field-based (an io.Reader
	// of the library may be a *tls.Conn somewhere), so the path may be
	// infeasible. Its preds get levelValue.
	// param is the index of the parameter of fn whose value reaches the
	// application (io.ReadAtLeast calls r.Read), or -1: a caller that
	// passes there a value of its own (crypto/rand.Read passes its
	// package variable Reader) is a weak path, since the
	// context-insensitive graph lets every io.Reader given to
	// io.ReadFull anywhere reach it.
	type item struct {
		fn    *ssa.Function
		depth int
		weak  bool
		param int
	}
	type seenKey struct {
		fn    *ssa.Function
		weak  bool
		param int
	}
	start := item{g, 0, false, a.appParam(g)}
	seen := map[seenKey]bool{{g, false, start.param}: true}
	q := []item{start}
	var out []pred
	for len(q) > 0 {
		it := q[0]
		q = q[1:]
		node := a.p.graph.Nodes[it.fn]
		if node == nil {
			continue
		}
		if len(node.In) == 0 {
			out = append(out, pred{extGo: "called by the runtime or by reflection: " + a.p.funcName(it.fn)})
		}
		for _, e := range node.In {
			c := e.Caller.Func
			_, isGo := e.Site.(*ssa.Go)
			weak := it.weak || e.Site.Common().StaticCallee() == nil
			next := -1
			if it.param >= 0 && !weak {
				if v := argAt(e.Site.Common(), it.param); v != nil {
					if pi := paramIndex(c, unwrapValue(v)); pi >= 0 {
						next = pi
					} else if !a.p.isLib(c) {
						weak = true // a value of external code's own
					}
				}
			}
			level := levelStatic
			if weak {
				level = levelValue
			}
			switch {
			case opaqueExternal(it.fn):
				// Not followed: see opaqueExternal.
			case a.p.isLib(c):
				out = append(out, pred{fn: c, site: e.Site, goStmt: isGo, level: level})
			case a.p.isSynth(c):
				out = append(out, pred{api: true})
			case isGo:
				out = append(out, pred{extGo: a.p.funcName(it.fn) + " (goroutine of " + a.p.funcName(c) + ")", level: level})
			case it.depth < 8 && !opaqueExternal(c) && !seen[seenKey{c, weak, next}] && !seen[seenKey{c, false, next}]:
				seen[seenKey{c, weak, next}] = true
				q = append(q, item{c, it.depth + 1, weak, next})
			}
		}
	}
	// A weak pred with a strong twin adds nothing, and which of the two
	// a breadth-first search meets first depends on edge order.
	strong := map[ssa.CallInstruction]bool{}
	for _, p := range out {
		if p.site != nil && p.level == levelStatic {
			strong[p.site] = true
		}
	}
	kept := out[:0]
	for _, p := range out {
		if p.site == nil || p.level == levelStatic || !strong[p.site] {
			kept = append(kept, p)
		}
	}
	out = kept
	a.sortPreds(out)
	out = dedupPreds(out)
	a.extCache[g] = out
	return out
}

// propagate computes the locks that may be held on entry to every
// library function.
func (a *analyser) propagate() {
	fns := a.libFuncs()
	succ := map[*ssa.Function][]*ssa.Function{}
	for _, fn := range fns {
		a.entry[fn] = map[string]witness{}
		for _, p := range a.preds[fn] {
			if p.fn != nil && !p.goStmt {
				succ[p.fn] = append(succ[p.fn], fn)
			}
		}
	}
	work := append([]*ssa.Function(nil), fns...)
	queued := map[*ssa.Function]bool{}
	for _, fn := range fns {
		queued[fn] = true
	}
	for len(work) > 0 {
		fn := work[0]
		work = work[1:]
		queued[fn] = false
		cur := a.entry[fn]
		changed := false
		for _, p := range a.preds[fn] {
			if p.fn == nil || p.goStmt {
				continue
			}
			for k, w := range a.predLocks(p) {
				if old, ok := cur[k]; !ok || a.better(w, old) {
					cur[k] = w
					changed = true
				}
			}
		}
		if changed {
			for _, s := range succ[fn] {
				if !queued[s] {
					queued[s] = true
					work = append(work, s)
				}
			}
		}
	}
}

// predLocks returns the locks a pred brings into its callee: those its
// caller holds on entry and at the call, then those of every hop.
func (a *analyser) predLocks(p pred) map[string]witness {
	w := witness{from: p.fn, site: p.site, hops: p.hops, level: p.level}
	locks := a.la.before[p.site].over(a.entry[p.fn], w)
	for _, h := range p.hops {
		if h.site != nil {
			locks = a.la.before[h.site].over(locks, w)
		}
	}
	return locks
}

// heldAt returns the locks that may be held at call site s in fn.
func (a *analyser) heldAt(fn *ssa.Function, s ssa.CallInstruction) map[string]witness {
	return a.la.before[s].over(a.entry[fn], witness{})
}

// chain explains how lock k came to be held at site s in fn: the call
// positions from the acquisition to the site.
func (a *analyser) chain(fn *ssa.Function, s ssa.CallInstruction, k string) []string {
	var out []string
	seen := map[*ssa.Function]bool{}
	for !seen[fn] {
		seen[fn] = true
		if st, ok := a.la.before[s][k]; ok && !st.released {
			out = append(out, fmt.Sprintf("%s locked in %s", a.p.where(st.pos), a.p.funcName(st.fn)))
			break
		}
		w, ok := a.entry[fn][k]
		if !ok {
			break
		}
		acquired := false
		for j := len(w.hops) - 1; j >= 0; j-- {
			h := w.hops[j]
			if h.site == nil {
				continue
			}
			out = append(out, fmt.Sprintf("%s via %s", a.p.where(h.site.Pos()), a.p.funcName(h.fn)))
			if st, ok := a.la.before[h.site][k]; ok && !st.released {
				out = append(out, fmt.Sprintf("%s locked in %s", a.p.where(st.pos), a.p.funcName(st.fn)))
				acquired = true
				break
			}
		}
		if acquired {
			break
		}
		out = append(out, fmt.Sprintf("%s in %s", a.p.where(w.site.Pos()), a.p.funcName(w.from)))
		fn, s = w.from, w.site
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

func (a *analyser) computeRecovers() {
	for _, fn := range a.libFuncs() {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				d, ok := instr.(*ssa.Defer)
				if !ok {
					continue
				}
				if callee := d.Call.StaticCallee(); callee != nil && callsRecover(callee) {
					a.recovers[fn] = true
				}
			}
		}
	}
}

func callsRecover(fn *ssa.Function) bool {
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if c, ok := instr.(*ssa.Call); ok {
				if bi, ok := c.Call.Value.(*ssa.Builtin); ok && bi.Name() == "recover" {
					return true
				}
			}
		}
	}
	return false
}

// computeAcquires computes, for every library function, the locks it may
// acquire itself or through the library functions it calls.
func (a *analyser) computeAcquires() {
	fns := a.libFuncs()
	callers := map[*ssa.Function][]*ssa.Function{}
	for _, fn := range fns {
		set := map[string]bool{}
		for k := range a.la.acquired[fn] {
			set[k] = true
		}
		a.acqAll[fn] = set
		for _, e := range a.p.graph.Nodes[fn].Out {
			if _, isGo := e.Site.(*ssa.Go); isGo {
				continue
			}
			if c := e.Callee.Func; a.p.isLib(c) {
				callers[c] = append(callers[c], fn)
			}
		}
	}
	work := append([]*ssa.Function(nil), fns...)
	for len(work) > 0 {
		fn := work[len(work)-1]
		work = work[:len(work)-1]
		for _, c := range callers[fn] {
			changed := false
			for k := range a.acqAll[fn] {
				if !a.acqAll[c][k] {
					a.acqAll[c][k] = true
					changed = true
				}
			}
			if changed {
				work = append(work, c)
			}
		}
	}
}

// rootInfo describes where a function's code runs.
type rootInfo struct {
	goroutines  map[string]int  // goroutine entry points, best path level
	apis        map[string]bool // exported API the application calls
	unrecovered map[string]bool // roots a panic reaches unrecovered
	apiPanics   bool            // a panic reaches the application's call
	frames      map[string]int  // hand-classified frames passed, best level
}

func (p *program) isExportedAPI(fn *ssa.Function) bool {
	if fn.Parent() != nil || fn.Synthetic != "" || fn.Pkg == nil || !ast.IsExported(fn.Name()) {
		return false
	}
	if isInternalPath(fn.Pkg.Pkg.Path()) {
		return false
	}
	if recv := fn.Signature.Recv(); recv != nil {
		t := recv.Type()
		if pt, ok := t.(*types.Pointer); ok {
			t = pt.Elem()
		}
		n, ok := types.Unalias(t).(*types.Named)
		return ok && n.Obj().Exported()
	}
	return true
}

func (a *analyser) roots(fn *ssa.Function) rootInfo {
	ri := rootInfo{goroutines: map[string]int{}, apis: map[string]bool{}, unrecovered: map[string]bool{}, frames: map[string]int{}}
	type st struct {
		fn    *ssa.Function
		rec   bool
		level int
	}
	best := func(m map[string]int, k string, l int) {
		if old, ok := m[k]; !ok || l < old {
			m[k] = l
		}
	}
	seen := map[st]bool{}
	q := []st{{fn, a.recovers[fn], levelStatic}}
	seen[q[0]] = true
	for len(q) > 0 {
		cur := q[0]
		q = q[1:]
		name := a.p.funcName(cur.fn)
		if _, ok := frames[name]; ok {
			best(ri.frames, name, cur.level)
		}
		ps := a.strongPreds(cur.fn)
		if len(ps) == 0 {
			if a.p.isExportedAPI(cur.fn) {
				ri.apis[name] = true
				if !cur.rec {
					ri.apiPanics = true
				}
			} else {
				root := "no caller in the analysed program: " + name
				best(ri.goroutines, root, cur.level)
				if !cur.rec {
					ri.unrecovered[root] = true
				}
			}
		}
		for _, p := range ps {
			l := max(cur.level, p.level)
			switch {
			case p.api:
				ri.apis[name] = true
				if !cur.rec {
					ri.apiPanics = true
				}
			case p.extGo != "":
				best(ri.goroutines, "external: "+p.extGo, l)
				if !cur.rec {
					ri.unrecovered["external: "+p.extGo] = true
				}
			case p.goStmt:
				root := fmt.Sprintf("%s (go statement at %s)", name, a.p.where(p.site.Pos()))
				best(ri.goroutines, root, l)
				if !cur.rec {
					ri.unrecovered[root] = true
				}
			default:
				rec := cur.rec || a.recovers[p.fn]
				for _, h := range p.hops {
					rec = rec || a.recovers[h.fn]
				}
				n := st{p.fn, rec, l}
				if !seen[n] {
					seen[n] = true
					q = append(q, n)
				}
			}
		}
	}
	return ri
}

// siteKey groups the edges of one call site.
type rawSite struct {
	fn   *ssa.Function
	site ssa.CallInstruction
	// callees are the synthetic functions reached, true when reached
	// directly (see direct).
	callees map[*ssa.Function]bool
	via     map[string]bool // external functions through which it is reached
	// direct: the site calls application code itself, or through calls
	// inside external code that are all static.
	direct bool
}

// collectSites finds the call sites whose callees include synthetic
// application code.
func (a *analyser) collectSites() []*rawSite {
	sites := map[ssa.CallInstruction]*rawSite{}
	get := func(fn *ssa.Function, s ssa.CallInstruction) *rawSite {
		rs := sites[s]
		if rs == nil {
			rs = &rawSite{fn: fn, site: s, callees: map[*ssa.Function]bool{}, via: map[string]bool{}}
			sites[s] = rs
		}
		return rs
	}
	var nodes []*callgraph.Node
	for fn, n := range a.p.graph.Nodes {
		if fn != nil && !a.p.isSynth(fn) {
			nodes = append(nodes, n)
		}
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].Func.String() < nodes[j].Func.String() })
	for _, n := range nodes {
		for _, e := range n.Out {
			if !a.p.isSynth(e.Callee.Func) || formatting(e.Callee.Func) {
				continue
			}
			if !a.p.isLib(n.Func) && opaqueExternal(n.Func) {
				continue
			}
			if a.p.isLib(n.Func) {
				rs := get(n.Func, e.Site)
				rs.callees[e.Callee.Func] = true
				rs.direct = true
				continue
			}
			// External code calls the application: attribute it to the
			// library calls that lead there.
			for _, b := range a.external(n.Func) {
				if b.fn == nil || b.goStmt {
					continue
				}
				rs := get(b.fn, b.site)
				strong := b.level == levelStatic
				rs.callees[e.Callee.Func] = rs.callees[e.Callee.Func] || strong
				rs.direct = rs.direct || strong
				if callee := b.site.Common().StaticCallee(); callee != nil {
					rs.via[a.p.funcName(callee)] = true
				} else {
					rs.via["dynamic call into "+a.p.funcName(n.Func)] = true
				}
			}
		}
	}
	out := make([]*rawSite, 0, len(sites))
	for _, s := range sites {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool {
		fi, li, ci := a.p.position(out[i].site.Pos())
		fj, lj, cj := a.p.position(out[j].site.Pos())
		if fi != fj {
			return fi < fj
		}
		if li != lj {
			return li < lj
		}
		if ci != cj {
			return ci < cj
		}
		return a.p.funcName(out[i].fn) < a.p.funcName(out[j].fn)
	})
	return out
}

// appKinds names the application code a site can reach.
func (a *analyser) appKinds(rs *rawSite) []string {
	set := map[string]bool{}
	c := rs.site.Common()
	for callee, strong := range rs.callees {
		if rs.direct && !strong {
			continue // the possible kinds of a direct site add noise
		}
		name := callee.Name()
		if pos, ok := a.p.synth.Positions[name]; ok {
			set[a.shortPos(pos)] = true
			continue
		}
		if recv := callee.Signature.Recv(); recv != nil {
			tn := types.TypeString(recv.Type(), nil)
			tn = tn[strings.LastIndex(tn, ".")+1:]
			iface := a.p.synth.AppTypeIface[tn]
			if c.IsInvoke() && len(rs.via) == 0 {
				iface = types.TypeString(c.Value.Type(), nil)
			}
			set[a.shortPos(iface)+"."+name] = true
			continue
		}
		// A closure inside a synthetic function.
		set["application closure "+callee.Name()] = true
	}
	return sortedKeys(set)
}

func (a *analyser) shortPos(s string) string {
	s = strings.ReplaceAll(s, a.p.module+"/", "")
	return strings.ReplaceAll(s, a.p.module+".", "opcua.")
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// opaqueExternal reports whether external function fn belongs to a
// package through which the tool does not attribute application calls.
// These packages handle values of every type through any (formatting,
// reflection, sorting, errors): a context-insensitive call graph through
// them would make every formatting call in the library reach every
// application type. Application code that such packages invoke (a
// String or Error method, a json.Marshaler) is data formatting, listed
// in the exclusions of the inventory.
func opaqueExternal(fn *ssa.Function) bool {
	if fn.Pkg == nil {
		if o := fn.Origin(); o != nil && o.Pkg != nil {
			fn = o
		} else {
			return true
		}
	}
	path := fn.Pkg.Pkg.Path()
	switch path {
	case "fmt", "errors", "reflect", "sort", "slices", "maps", "strconv", "strings", "bytes",
		"context", "sync", "runtime", "encoding/json", "encoding/gob", "text/template", "html/template",
		"log", "testing", "os", "time", "unique", "iter":
		return true
	}
	return strings.HasPrefix(path, "internal/") || strings.HasPrefix(path, "runtime/") ||
		strings.HasPrefix(path, "vendor/") || strings.Contains(path, "/internal/fmtsort")
}

// formatting reports whether fn is a formatting method (String, Error,
// GoString, Format): data formatting, not an execution point of the
// inventory.
func formatting(fn *ssa.Function) bool {
	switch fn.Name() {
	case "String", "Error", "GoString", "Format":
		return fn.Signature.Recv() != nil
	}
	return false
}

// strongPreds returns the preds of fn that are not calls of function
// values, or all of them when every one is.
func (a *analyser) strongPreds(fn *ssa.Function) []pred {
	var out []pred
	for _, p := range a.preds[fn] {
		if p.level < levelValue {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return a.preds[fn]
	}
	return out
}

const (
	levelStatic = iota
	levelDispatch
	levelValue
)

var levelNames = []string{"static", "dispatch", "value"}

func edgeLevel(site ssa.CallInstruction) int {
	c := site.Common()
	switch {
	case c.StaticCallee() != nil:
		return levelStatic
	case c.IsInvoke():
		return levelDispatch
	}
	return levelValue
}

// better orders witnesses so that the fixpoint does not depend on the
// order of the call graph's maps: the lower path level first, then the
// shorter path (so that following witnesses ends at the acquisition),
// then the caller's name, the call position and the hops.
func (a *analyser) better(w, old witness) bool {
	if w.level != old.level {
		return w.level < old.level
	}
	if w.dist != old.dist {
		return w.dist < old.dist
	}
	return a.witnessKey(w) < a.witnessKey(old)
}

func (a *analyser) witnessKey(w witness) string {
	var b strings.Builder
	b.WriteString(a.p.funcName(w.from))
	f, l, c := a.p.position(w.site.Pos())
	fmt.Fprintf(&b, "|%s:%08d:%04d", f, l, c)
	for _, h := range w.hops {
		b.WriteString("|" + a.p.funcName(h.fn))
		if h.site != nil {
			f, l, c := a.p.position(h.site.Pos())
			fmt.Fprintf(&b, "@%s:%08d:%04d", f, l, c)
		}
	}
	return b.String()
}
