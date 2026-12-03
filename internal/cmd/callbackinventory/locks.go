// SPDX-License-Identifier: MIT

package main

import (
	"go/token"
	"go/types"
	"maps"
	"strings"

	"golang.org/x/tools/go/ssa"
)

// Lock analysis.
//
// A lock is identified by its abstract location: the struct field, the
// package variable or the local variable that holds the sync.Mutex,
// sync.RWMutex or sync.Once (field-based, like VTA: all instances of a
// struct type share the field). Only locks declared in the module count.
//
// Within a function a forward data-flow analysis computes the locks that
// may be held before every call (union over paths). A function that
// returns holding a lock it acquired, or releases one it did not acquire
// (lock()/unlock() helpers), gets a summary that its callers apply.
// sync.Once.Do holds the Once for the duration of its function argument.
// A deferred call runs at return: it holds the locks held at the return
// minus those whose deferred unlock was registered after it.
//
// Between functions the locks held on entry are the union, over every
// caller that does not start a goroutine, of the locks the caller holds at
// the call and on its own entry (context-insensitive, may-held).

type lockSt struct {
	write    bool
	read     bool
	once     bool
	deferred bool // released by a deferred unlock on every path seen
	// released marks a lock this function unlocked without having
	// locked it: a lock its caller holds (outside(), unlock()).
	released bool
	relock   bool // a deferred Lock takes a released lock again at return
	// cond marks a lock taken by a helper that returns holding it on
	// some paths only (x, ok := f.handle(); if !ok { return }): its
	// callers hold it until they release it, but it does not enter
	// their own summaries.
	cond bool
	pos  token.Pos
	fn   *ssa.Function
}

type lockset map[string]lockSt

func (a lockset) clone() lockset {
	b := make(lockset, len(a))
	for k, v := range a {
		b[k] = v
	}
	return b
}

// merge adds b into a and reports whether a changed.
func (a lockset) merge(b lockset) bool {
	changed := false
	for k, v := range b {
		old, ok := a[k]
		if !ok {
			a[k] = v
			changed = true
			continue
		}
		n := old
		n.write = old.write || v.write
		n.read = old.read || v.read
		n.once = old.once || v.once
		n.deferred = old.deferred && v.deferred
		n.released = old.released && v.released
		n.relock = old.relock || v.relock
		n.cond = old.cond || v.cond
		if n != old {
			a[k] = n
			changed = true
		}
	}
	return changed
}

// over applies the locks of a call site to the locks held on entry to
// its function: released ones are dropped, held ones added.
func (a lockset) over(entry map[string]witness, w witness) map[string]witness {
	out := make(map[string]witness, len(entry)+len(a))
	for k, v := range entry {
		if st, ok := a[k]; ok && st.released {
			continue
		}
		if w.from != nil {
			nw := w
			nw.st = v.st
			nw.level = max(w.level, v.level)
			nw.dist = v.dist + 1
			v = nw
		}
		out[k] = v
	}
	for k, st := range a {
		if !st.released {
			w.st = st
			out[k] = w
		}
	}
	return out
}

type summary struct {
	acquires lockset
	releases map[string]bool
}

type lockAnalysis struct {
	p *program
	// held before each call instruction of a library function.
	before map[ssa.CallInstruction]lockset
	sums   map[*ssa.Function]*summary
	// acquired lists the locks a function acquires itself.
	acquired map[*ssa.Function]map[string]bool
	keyCache map[ssa.Value]string
	// alias maps the key of a pointer field holding a lock (serviceLock.mu)
	// to the lock it points to, when every store into the field stores
	// the address of the same lock.
	alias map[string]string
}

func newLockAnalysis(p *program) *lockAnalysis {
	return &lockAnalysis{
		p:        p,
		before:   map[ssa.CallInstruction]lockset{},
		sums:     map[*ssa.Function]*summary{},
		acquired: map[*ssa.Function]map[string]bool{},
		keyCache: map[ssa.Value]string{},
		alias:    map[string]string{},
	}
}

func isLockType(t types.Type) bool {
	p, ok := t.Underlying().(*types.Pointer)
	if !ok {
		return false
	}
	n, ok := types.Unalias(p.Elem()).(*types.Named)
	if !ok || n.Obj().Pkg() == nil || n.Obj().Pkg().Path() != "sync" {
		return false
	}
	switch n.Obj().Name() {
	case "Mutex", "RWMutex":
		return true
	}
	return false
}

// findAliases records, for every pointer field of lock type, the locks
// whose addresses are stored into it.
func (la *lockAnalysis) findAliases(fns []*ssa.Function) {
	stored := map[string]map[string]bool{}
	for _, fn := range fns {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				st, ok := instr.(*ssa.Store)
				if !ok || !isLockType(st.Val.Type()) {
					continue
				}
				fa, ok := st.Addr.(*ssa.FieldAddr)
				if !ok {
					continue
				}
				field := la.key(fn, fa, 0)
				if field == "" {
					continue
				}
				if stored[field] == nil {
					stored[field] = map[string]bool{}
				}
				stored[field][la.key(fn, st.Val, 0)] = true
			}
		}
	}
	for field, vals := range stored {
		if len(vals) == 1 {
			for v := range vals {
				if v != "" {
					la.alias[field+"*"] = v
				}
			}
		}
	}
}

func (p *program) isLib(fn *ssa.Function) bool {
	if fn == nil {
		return false
	}
	if fn.Pkg != nil {
		return p.lib[fn.Pkg]
	}
	if o := fn.Origin(); o != nil && o.Pkg != nil {
		return p.lib[o.Pkg]
	}
	return false
}

func (p *program) isSynth(fn *ssa.Function) bool {
	return fn != nil && fn.Pkg == p.synthP
}

func (p *program) inModule(pkg *types.Package) bool {
	return pkg != nil && (pkg.Path() == p.module || strings.HasPrefix(pkg.Path(), p.module+"/"))
}

// syncOp classifies a static callee of package sync.
func syncOp(fn *ssa.Function) string {
	if fn == nil || fn.Pkg == nil || fn.Pkg.Pkg.Path() != "sync" || fn.Signature.Recv() == nil {
		return ""
	}
	recv := fn.Signature.Recv().Type()
	if p, ok := recv.(*types.Pointer); ok {
		recv = p.Elem()
	}
	n, ok := recv.(*types.Named)
	if !ok {
		return ""
	}
	return n.Obj().Name() + "." + fn.Name()
}

func (la *lockAnalysis) run() {
	var fns []*ssa.Function
	for fn := range la.p.graph.Nodes {
		if la.p.isLib(fn) && fn.Blocks != nil {
			fns = append(fns, fn)
		}
	}
	sortFuncs(la.p, fns)
	la.findAliases(fns)
	la.keyCache = map[ssa.Value]string{}
	// Summaries first: helpers that return holding a lock. Iterate until
	// they settle (wrappers of wrappers).
	for range 6 {
		changed := false
		for _, fn := range fns {
			if la.intra(fn, false) {
				changed = true
			}
		}
		if !changed {
			break
		}
	}
	for _, fn := range fns {
		la.intra(fn, true)
	}
}

// intra analyses one function. With record set it stores the locks held
// before every call; it reports whether the summary changed.
func (la *lockAnalysis) intra(fn *ssa.Function, record bool) bool {
	out := make([]lockset, len(fn.Blocks))
	acq := map[string]bool{}
	var exits []lockset
	deferOrder := map[string]int{}
	type dsite struct {
		instr *ssa.Defer
		order int
	}
	var defers []dsite
	// try holds, per block that ends in a branch on the result of a
	// TryLock, the lock its true successor holds: a failed TryLock
	// takes nothing.
	try := map[int]tryEdge{}
	// must holds the locks held on every path (intersection), to tell a
	// helper that returns holding a lock from one that does so on some
	// paths only.
	mout := make([]map[string]bool, len(fn.Blocks))
	var mexits []map[string]bool

	order := func(b, i int) int { return b*100000 + i }
	for changed := true; changed; {
		changed = false
		exits = exits[:0]
		mexits = mexits[:0]
		defers = defers[:0]
		for _, b := range fn.DomPreorder() {
			st := lockset{}
			var must map[string]bool
			for _, pr := range b.Preds {
				if out[pr.Index] == nil {
					continue
				}
				in, min := out[pr.Index], mout[pr.Index]
				if t, ok := try[pr.Index]; ok && t.succ == b {
					in = in.clone()
					la.lock(in, t.k, t.read, false, t.pos, fn, acq)
					min = maps.Clone(min)
					min[t.k] = true
				}
				st.merge(in)
				if must == nil {
					must = maps.Clone(min)
				} else {
					for k := range must {
						if !min[k] {
							delete(must, k)
						}
					}
				}
			}
			if must == nil {
				must = map[string]bool{}
			}
			// update applies the effect of instruction at pos on must.
			update := func(pos token.Pos) {
				for k := range must {
					if v, ok := st[k]; !ok || v.released {
						delete(must, k)
					}
				}
				for k, v := range st {
					if v.pos == pos && v.fn == fn && !v.released && !v.cond {
						must[k] = true
					}
				}
			}
			for ii, instr := range b.Instrs {
				switch instr := instr.(type) {
				case *ssa.Call:
					if t, ok := la.tryLock(fn, instr, b); ok {
						try[b.Index] = t
						continue
					}
					if record {
						bs := st.clone()
						if k := la.onceKey(fn, instr.Common()); k != "" {
							bs[k] = lockSt{once: true, deferred: true, pos: instr.Pos(), fn: fn}
						}
						la.before[instr] = bs
					}
					la.apply(fn, st, instr.Common(), instr.Pos(), acq, false, 0, deferOrder)
					update(instr.Pos())
				case *ssa.Go:
					if record {
						la.before[instr] = st.clone()
					}
				case *ssa.Defer:
					if la.apply(fn, st, instr.Common(), instr.Pos(), acq, true, order(b.Index, ii), deferOrder) {
						continue
					}
					defers = append(defers, dsite{instr, order(b.Index, ii)})
				case *ssa.Return:
					exits = append(exits, st.clone())
					mexits = append(mexits, maps.Clone(must))
				}
			}
			if out[b.Index] == nil || !equalSets(out[b.Index], st) || !maps.Equal(mout[b.Index], must) {
				out[b.Index] = st
				mout[b.Index] = must
				changed = true
			}
		}
	}
	// Deferred calls run at return.
	exit := lockset{}
	for _, e := range exits {
		exit.merge(e)
	}
	if record {
		for _, d := range defers {
			held := lockset{}
			for k, v := range exit {
				if o, ok := deferOrder[k]; ok && o > d.order {
					continue // its deferred unlock runs first
				}
				held[k] = v
			}
			la.before[d.instr] = held
		}
		la.acquired[fn] = acq
		return false
	}
	sum := &summary{acquires: lockset{}, releases: map[string]bool{}}
	for k, v := range exit {
		switch {
		case v.released && !v.relock:
			sum.releases[k] = true
		case !v.released && !v.deferred && !v.once && !v.cond && !deferredUnlock(deferOrder, k):
			// Held on some return only: the callers hold it
			// conditionally.
			for _, m := range mexits {
				if !m[k] {
					v.cond = true
				}
			}
			sum.acquires[k] = v
		}
	}
	old := la.sums[fn]
	if old == nil {
		if len(sum.acquires) == 0 && len(sum.releases) == 0 {
			return false
		}
		la.sums[fn] = sum
		return true
	}
	if equalSets(old.acquires, sum.acquires) && len(old.releases) == len(sum.releases) {
		return false
	}
	la.sums[fn] = sum
	return true
}

// tryEdge is the lock a successful TryLock takes on the true edge of
// the branch on its result.
type tryEdge struct {
	k    string
	read bool
	pos  token.Pos
	succ *ssa.BasicBlock
}

// tryLock recognises a TryLock whose result only decides the branch
// that ends its block: the lock is taken on the true edge.
func (la *lockAnalysis) tryLock(fn *ssa.Function, c *ssa.Call, b *ssa.BasicBlock) (tryEdge, bool) {
	var t tryEdge
	op := syncOp(c.Call.StaticCallee())
	if op != "Mutex.TryLock" && op != "RWMutex.TryLock" && op != "RWMutex.TryRLock" {
		return t, false
	}
	br, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If)
	if !ok || br.Cond != ssa.Value(c) || len(b.Succs) != 2 || b.Succs[0] == b.Succs[1] {
		return t, false
	}
	if refs := c.Referrers(); refs == nil || len(*refs) != 1 {
		return t, false
	}
	t.k = la.keyOf(fn, c.Call.Args[0])
	if t.k == "" {
		return t, false
	}
	t.read, t.pos, t.succ = op == "RWMutex.TryRLock", c.Pos(), b.Succs[0]
	return t, true
}

// deferredUnlock reports whether a deferred call releases k at return.
func deferredUnlock(deferOrder map[string]int, k string) bool {
	_, ok := deferOrder[k]
	return ok
}

func equalSets(a, b lockset) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}

func (la *lockAnalysis) lock(st lockset, k string, read, cond bool, pos token.Pos, fn *ssa.Function, acq map[string]bool) {
	s := st[k]
	if s.released {
		s = lockSt{}
	}
	if read {
		s.read = true
	} else {
		s.write = true
	}
	s.deferred = false
	s.cond = cond
	s.pos, s.fn = pos, fn
	st[k] = s
	acq[k] = true
}

func (la *lockAnalysis) unlock(st lockset, k string, deferred bool, ord int, deferOrder map[string]int) {
	s, ok := st[k]
	switch {
	case ok && !s.released && deferred:
		s.deferred = true
		st[k] = s
		deferOrder[k] = ord
	case ok && !s.released:
		delete(st, k)
	case !deferred:
		st[k] = lockSt{released: true}
	default:
		// A deferred unlock of a lock taken later (finishRequest):
		// it is released at return all the same.
		deferOrder[k] = ord
	}
}

// apply applies the effect of a call (or, with deferred, of a deferred
// call) on the lock state. It reports whether the call was a lock
// operation or a helper with a summary.
func (la *lockAnalysis) apply(fn *ssa.Function, st lockset, c *ssa.CallCommon, pos token.Pos, acq map[string]bool, deferred bool, ord int, deferOrder map[string]int) bool {
	callee := c.StaticCallee()
	if callee == nil {
		ks := la.unlockValue(fn, c.Value, 0)
		for _, k := range ks {
			la.unlock(st, k, deferred, ord, deferOrder)
		}
		return len(ks) > 0
	}
	op := syncOp(callee)
	switch op {
	case "Mutex.Lock", "RWMutex.Lock", "Mutex.TryLock", "RWMutex.TryLock", "RWMutex.RLock", "RWMutex.TryRLock":
		k := la.keyOf(fn, c.Args[0])
		if k == "" {
			return true
		}
		if deferred {
			// A deferred Lock takes a lock released earlier again.
			if s, ok := st[k]; ok && s.released {
				s.relock = true
				st[k] = s
			}
			return true
		}
		la.lock(st, k, strings.Contains(op, "RLock"), false, pos, fn, acq)
		return true
	case "Mutex.Unlock", "RWMutex.Unlock", "RWMutex.RUnlock":
		if k := la.keyOf(fn, c.Args[0]); k != "" {
			la.unlock(st, k, deferred, ord, deferOrder)
		}
		return true
	}
	sum := la.sums[callee]
	if sum == nil {
		return false
	}
	for k := range sum.releases {
		la.unlock(st, k, deferred, ord, deferOrder)
	}
	if !deferred {
		for k, v := range sum.acquires {
			la.lock(st, k, v.read && !v.write, v.cond, pos, fn, acq)
		}
	}
	return true
}

// unlockValue resolves a function value that releases locks: a lock's
// Unlock method (s.serviceMu.Unlock), a closure that unlocks (the unlock
// function of a lock helper), or the result of a library helper that
// returns one. It returns the keys released.
func (la *lockAnalysis) unlockValue(fn *ssa.Function, v ssa.Value, depth int) []string {
	if depth > 4 {
		return nil
	}
	var idx int
	var call *ssa.Call
	switch x := v.(type) {
	case *ssa.MakeClosure:
		f := x.Fn.(*ssa.Function)
		if o, ok := f.Object().(*types.Func); ok && len(x.Bindings) == 1 {
			if r := o.Type().(*types.Signature).Recv(); r != nil && isLockType(r.Type()) && (o.Name() == "Unlock" || o.Name() == "RUnlock") {
				if k := la.keyOf(fn, x.Bindings[0]); k != "" {
					return []string{k}
				}
				return nil
			}
		}
		if sum := la.sums[f]; sum != nil && la.p.isLib(f) {
			return sortedKeys(sum.releases)
		}
		return nil
	case *ssa.Extract:
		c, ok := x.Tuple.(*ssa.Call)
		if !ok {
			return nil
		}
		call, idx = c, x.Index
	case *ssa.Call:
		call = x
	default:
		return nil
	}
	callee := call.Call.StaticCallee()
	if callee == nil || !la.p.isLib(callee) {
		return nil
	}
	// Every result that is not nil must release the same locks.
	var keys []string
	found := false
	for _, b := range callee.Blocks {
		for _, instr := range b.Instrs {
			ret, ok := instr.(*ssa.Return)
			if !ok || idx >= len(ret.Results) {
				continue
			}
			if c, ok := ret.Results[idx].(*ssa.Const); ok && c.IsNil() {
				continue
			}
			rk := la.unlockValue(callee, ret.Results[idx], depth+1)
			if len(rk) == 0 || (found && strings.Join(rk, ",") != strings.Join(keys, ",")) {
				return nil
			}
			keys, found = rk, true
		}
	}
	return keys
}

// onceKey returns the lock key of a sync.Once.Do call, or "".
func (la *lockAnalysis) onceKey(fn *ssa.Function, c *ssa.CallCommon) string {
	if syncOp(c.StaticCallee()) != "Once.Do" {
		return ""
	}
	return la.keyOf(fn, c.Args[0])
}

// keyOf names the lock at address v, or "" when it is not a lock of the
// module.
func (la *lockAnalysis) keyOf(fn *ssa.Function, v ssa.Value) string {
	if k, ok := la.keyCache[v]; ok {
		return k
	}
	la.keyCache[v] = "" // cycle guard
	k := la.key(fn, v, 0)
	la.keyCache[v] = k
	return k
}

func (la *lockAnalysis) key(fn *ssa.Function, v ssa.Value, depth int) string {
	if depth > 8 {
		return ""
	}
	switch v := v.(type) {
	case *ssa.FieldAddr:
		pt, _ := v.X.Type().Underlying().(*types.Pointer)
		if pt == nil {
			return ""
		}
		st := pt.Elem().Underlying().(*types.Struct)
		field := st.Field(v.Field).Name()
		if n, ok := types.Unalias(pt.Elem()).(*types.Named); ok {
			n = n.Origin()
			if !la.p.inModule(n.Obj().Pkg()) {
				return ""
			}
			return la.p.short(n.Obj().Pkg().Path()) + "." + n.Obj().Name() + "." + field
		}
		// An anonymous struct nested in a field.
		if base := la.key(fn, v.X, depth+1); base != "" {
			return base + "." + field
		}
		return ""
	case *ssa.Field:
		return ""
	case *ssa.Global:
		if !la.p.inModule(v.Pkg.Pkg) {
			return ""
		}
		return la.p.short(v.Pkg.Pkg.Path()) + "." + v.Name()
	case *ssa.UnOp:
		if v.Op == token.MUL {
			if k := la.key(fn, v.X, depth+1); k != "" {
				if a, ok := la.alias[k+"*"]; ok {
					return a
				}
				return k + "*"
			}
		}
		return ""
	case *ssa.FreeVar:
		parent := v.Parent()
		idx := -1
		for i, fv := range parent.FreeVars {
			if fv == v {
				idx = i
			}
		}
		if idx < 0 || parent.Parent() == nil {
			return ""
		}
		var found string
		for _, b := range parent.Parent().Blocks {
			for _, instr := range b.Instrs {
				if mc, ok := instr.(*ssa.MakeClosure); ok && mc.Fn == parent && idx < len(mc.Bindings) {
					if k := la.key(parent.Parent(), mc.Bindings[idx], depth+1); k != "" {
						found = k
					}
				}
			}
		}
		return found
	case *ssa.Alloc:
		if v.Heap || v.Comment != "" {
			if la.p.isLib(fn) {
				return la.p.funcName(fn) + "." + strings.TrimSuffix(v.Comment, " (local)")
			}
		}
		return ""
	case *ssa.Parameter:
		if la.p.isLib(fn) {
			return la.p.funcName(fn) + "(param " + v.Name() + ")"
		}
		return ""
	case *ssa.IndexAddr:
		if k := la.key(fn, v.X, depth+1); k != "" {
			return k + "[]"
		}
		return ""
	case *ssa.Call:
		if callee := v.Call.StaticCallee(); callee != nil && la.p.isLib(callee) {
			return la.p.funcName(callee) + "()"
		}
		return ""
	case *ssa.Phi:
		var k string
		for _, e := range v.Edges {
			ek := la.key(fn, e, depth+1)
			if ek == "" {
				continue
			}
			if k != "" && k != ek {
				return k + "|" + ek
			}
			k = ek
		}
		return k
	case *ssa.ChangeType:
		return la.key(fn, v.X, depth+1)
	}
	return ""
}
