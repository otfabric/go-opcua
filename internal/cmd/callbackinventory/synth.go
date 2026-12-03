// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/types"
	"regexp"
	"sort"
	"strings"

	"golang.org/x/tools/go/packages"
)

// The synthetic application.
//
// Static analysis of the library alone cannot tell which interface
// method calls and function value calls can run application code: the
// application's types are not in the program. The tool therefore writes
// a synthetic application, a package that implements every interface
// the exported API accepts from an application and passes an application
// value to every position where the exported API accepts one:
//
//   - parameters of exported functions and methods,
//   - exported fields of every struct type reachable from such a
//     parameter (configuration structs, options, tls.Config),
//   - exported package variables of function or interface type,
//   - results of application methods and functions (a store that returns
//     an io.ReadCloser hands application code to the library too).
//
// Each application type also implements every interface that the library
// asserts a value to (optional extension interfaces such as
// server.AggregateFunctionLister), so a type assertion does not hide an
// extension. Variable type analysis (VTA) then propagates the synthetic
// types through the program; a call site whose callees include a
// synthetic function is an application execution point, and the
// synthetic function names the position the application code came in by.
//
// Not covered, and listed as gaps in the inventory: generic functions and
// types (no instantiation is written), values passed as any (codecs,
// reflection), and the methods of error, fmt.Stringer and context.Context
// (treated as data, see exclusions).

const synthPkgDir = "internal/cmd/callbackinventory/synthapp"

// excludedIfaces are the interfaces whose methods the tool treats as
// data, not as application execution points.
var excludedIfaces = map[string]string{
	"error":                     "error values: Error() formats data",
	"fmt.Stringer":              "formatting of data",
	"fmt.GoStringer":            "formatting of data",
	"fmt.Formatter":             "formatting of data",
	"context.Context":           "cancellation plumbing; an application context is a standard library context in practice",
	"encoding.TextMarshaler":    "data encoding through reflection",
	"encoding.BinaryMarshaler":  "data encoding through reflection",
	"encoding/json.Marshaler":   "data encoding through reflection",
	"encoding/json.Unmarshaler": "data encoding through reflection",
}

type synth struct {
	module   string
	libPaths map[string]bool

	imports  map[*types.Package]string
	aliasSeq int

	decls  bytes.Buffer // types and functions
	init   bytes.Buffer // statements of the init function
	sealed map[string]bool

	appTypes map[string]string // interface type string -> app type name
	ifaceSeq int
	funcSeq  int
	structs  map[string]bool
	inProg   map[string]bool

	extras []*types.Interface // asserted interfaces
	extraN []string

	// Positions is the description of the inbound position of every
	// synthetic function (app type methods are described by their type).
	Positions map[string]string
	// AppTypeIface maps an app type name to the interface it was written for.
	AppTypeIface map[string]string
	// Gaps lists exported API the synthetic application does not call.
	Gaps []string
}

func newSynth(module string, lib []*packages.Package) *synth {
	s := &synth{
		module:       module,
		libPaths:     map[string]bool{},
		imports:      map[*types.Package]string{},
		sealed:       map[string]bool{},
		appTypes:     map[string]string{},
		structs:      map[string]bool{},
		inProg:       map[string]bool{},
		Positions:    map[string]string{},
		AppTypeIface: map[string]string{},
	}
	for _, p := range lib {
		s.libPaths[p.PkgPath] = true
	}
	s.collectExtras(lib)
	return s
}

func isInternalPath(path string) bool {
	return strings.Contains(path, "/internal/") || strings.HasSuffix(path, "/internal") ||
		strings.HasPrefix(path, "internal/") || strings.Contains(path, "/vendor/")
}

// collectExtras records the interfaces that library code asserts a value
// to: optional extension interfaces.
func (s *synth) collectExtras(lib []*packages.Package) {
	seen := map[string]bool{}
	add := func(t types.Type) {
		if t == nil {
			return
		}
		it, ok := t.Underlying().(*types.Interface)
		if !ok || it.NumMethods() == 0 || s.excluded(t) {
			return
		}
		key := types.TypeString(t, nil)
		if seen[key] || !s.implementable(it) {
			return
		}
		seen[key] = true
		s.extras = append(s.extras, it)
		s.extraN = append(s.extraN, key)
	}
	for _, p := range lib {
		for _, f := range p.Syntax {
			ast.Inspect(f, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.TypeAssertExpr:
					if n.Type != nil {
						add(p.TypesInfo.TypeOf(n.Type))
					}
				case *ast.TypeSwitchStmt:
					for _, c := range n.Body.List {
						for _, e := range c.(*ast.CaseClause).List {
							add(p.TypesInfo.TypeOf(e))
						}
					}
				}
				return true
			})
		}
	}
	// Deterministic order.
	idx := make([]int, len(s.extras))
	for i := range idx {
		idx[i] = i
	}
	sort.Slice(idx, func(a, b int) bool { return s.extraN[idx[a]] < s.extraN[idx[b]] })
	ex, en := make([]*types.Interface, len(idx)), make([]string, len(idx))
	for i, j := range idx {
		ex[i], en[i] = s.extras[j], s.extraN[j]
	}
	s.extras, s.extraN = ex, en
}

func (s *synth) excluded(t types.Type) bool {
	_, ok := excludedIfaces[types.TypeString(t, nil)]
	return ok
}

func (s *synth) qual(p *types.Package) string {
	if a, ok := s.imports[p]; ok {
		return a
	}
	s.aliasSeq++
	a := fmt.Sprintf("p%d", s.aliasSeq)
	s.imports[p] = a
	return a
}

func (s *synth) typ(t types.Type) string { return types.TypeString(t, s.qual) }

// expressible reports whether the synthetic package, standing in for an
// application outside the module, can name t.
func (s *synth) expressible(t types.Type) bool {
	return s.expr(t, map[types.Type]bool{})
}

func (s *synth) expr(t types.Type, seen map[types.Type]bool) bool {
	if seen[t] {
		return true
	}
	seen[t] = true
	switch t := t.(type) {
	case *types.Basic:
		return t.Kind() != types.Invalid && t.Kind() != types.UntypedNil
	case *types.Alias:
		return s.expr(types.Unalias(t), seen)
	case *types.Named:
		o := t.Obj()
		if o.Pkg() != nil && (!o.Exported() || isInternalPath(o.Pkg().Path()) || o.Pkg().Name() == "main") {
			return false
		}
		if o.Parent() != nil && o.Pkg() != nil && o.Parent() != o.Pkg().Scope() && o.Parent() != types.Universe {
			return false // local type
		}
		if ta := t.TypeArgs(); ta != nil {
			for i := 0; i < ta.Len(); i++ {
				if !s.expr(ta.At(i), seen) {
					return false
				}
			}
		} else if t.TypeParams() != nil {
			return false
		}
		return true
	case *types.TypeParam:
		return false
	case *types.Pointer:
		return s.expr(t.Elem(), seen)
	case *types.Slice:
		return s.expr(t.Elem(), seen)
	case *types.Array:
		return s.expr(t.Elem(), seen)
	case *types.Map:
		return s.expr(t.Key(), seen) && s.expr(t.Elem(), seen)
	case *types.Chan:
		return s.expr(t.Elem(), seen)
	case *types.Signature:
		return s.tuple(t.Params(), seen) && s.tuple(t.Results(), seen)
	case *types.Struct:
		for i := 0; i < t.NumFields(); i++ {
			if !t.Field(i).Exported() || !s.expr(t.Field(i).Type(), seen) {
				return false
			}
		}
		return true
	case *types.Interface:
		for i := 0; i < t.NumMethods(); i++ {
			if !t.Method(i).Exported() || !s.expr(t.Method(i).Type(), seen) {
				return false
			}
		}
		for i := 0; i < t.NumEmbeddeds(); i++ {
			if _, ok := t.EmbeddedType(i).Underlying().(*types.Interface); !ok {
				return false // constraint
			}
		}
		return true
	case *types.Tuple:
		return s.tuple(t, seen)
	}
	return false
}

func (s *synth) tuple(t *types.Tuple, seen map[types.Type]bool) bool {
	for i := 0; i < t.Len(); i++ {
		if !s.expr(t.At(i).Type(), seen) {
			return false
		}
	}
	return true
}

// implementable reports whether an application can implement it.
func (s *synth) implementable(it *types.Interface) bool {
	if it.NumMethods() == 0 || !it.IsMethodSet() {
		return false
	}
	for i := 0; i < it.NumMethods(); i++ {
		m := it.Method(i)
		if !m.Exported() || !s.expressible(m.Type()) {
			return false
		}
	}
	return true
}

func (s *synth) zero(t types.Type) string { return "*new(" + s.typ(t) + ")" }

// value returns an expression of an application value of type t, or ok
// false when t carries no application code. pos describes the position.
func (s *synth) value(t types.Type, pos string) (string, bool) {
	if !s.expressible(t) {
		return "", false
	}
	key := types.TypeString(t, nil) + "@" + pos
	if s.inProg[key] {
		return "", false
	}
	s.inProg[key] = true
	defer delete(s.inProg, key)

	switch u := t.Underlying().(type) {
	case *types.Interface:
		if u.NumMethods() == 0 || s.excluded(t) || !s.implementable(u) {
			return "", false
		}
		return s.appType(t, u) + "{}", true
	case *types.Signature:
		if !s.expressible(u) {
			return "", false // an option of the library's own making
		}
		return s.appFunc(t, u, pos), true
	case *types.Pointer:
		if n, ok := types.Unalias(u.Elem()).(*types.Named); ok && n.Obj().Pkg() != nil &&
			n.Obj().Pkg().Path() == "log/slog" && n.Obj().Name() == "Logger" {
			// A logger carries the application's slog.Handler.
			h := n.Obj().Pkg().Scope().Lookup("Handler").Type()
			return s.qual(n.Obj().Pkg()) + ".New(" + s.appType(h, h.Underlying().(*types.Interface)) + "{})", true
		}
		s.visitStruct(u.Elem(), pos)
		return "", false
	case *types.Struct:
		s.visitStruct(t, pos)
		return "", false
	case *types.Slice:
		if v, ok := s.value(u.Elem(), pos+"[]"); ok {
			return s.typ(t) + "{" + v + "}", true
		}
	case *types.Array:
		if v, ok := s.value(u.Elem(), pos+"[]"); ok {
			return s.typ(t) + "{" + v + "}", true
		}
	case *types.Map:
		k, okk := s.value(u.Key(), pos+"[key]")
		v, okv := s.value(u.Elem(), pos+"[]")
		if !okk && !okv {
			return "", false
		}
		if !okk {
			k = s.zero(u.Key())
		}
		if !okv {
			v = s.zero(u.Elem())
		}
		return s.typ(t) + "{" + k + ": " + v + "}", true
	case *types.Chan:
		if v, ok := s.value(u.Elem(), pos+"[chan]"); ok {
			return fmt.Sprintf("func() %s { c := make(chan %s, 1); c <- %s; return c }()", s.typ(t), s.typ(u.Elem()), v), true
		}
	}
	return "", false
}

// appType returns the application type for interface t: it implements t
// and every compatible asserted interface.
func (s *synth) appType(t types.Type, it *types.Interface) string {
	key := types.TypeString(t, nil)
	if n, ok := s.appTypes[key]; ok {
		return n
	}
	s.ifaceSeq++
	name := fmt.Sprintf("App%d", s.ifaceSeq)
	s.appTypes[key] = name
	s.AppTypeIface[name] = key

	methods := map[string]*types.Func{}
	var order []string
	addAll := func(x *types.Interface) bool {
		for i := 0; i < x.NumMethods(); i++ {
			m := x.Method(i)
			if prev, ok := methods[m.Name()]; ok && !types.Identical(prev.Type(), m.Type()) {
				return false
			}
		}
		for i := 0; i < x.NumMethods(); i++ {
			m := x.Method(i)
			if _, ok := methods[m.Name()]; !ok {
				methods[m.Name()] = m
				order = append(order, m.Name())
			}
		}
		return true
	}
	addAll(it)
	for _, x := range s.extras {
		addAll(x) // a conflicting extension is left out
	}
	sort.Strings(order)
	fmt.Fprintf(&s.decls, "\n// %s implements %s.\ntype %s struct{}\n", name, key, name)
	for _, mn := range order {
		m := methods[mn]
		sig := m.Type().(*types.Signature)
		fmt.Fprintf(&s.decls, "\nfunc (%s) %s%s\n", name, mn, s.body(sig, key+"."+mn))
	}
	return name
}

// appFunc writes an application function of signature sig.
func (s *synth) appFunc(t types.Type, sig *types.Signature, pos string) string {
	s.funcSeq++
	name := fmt.Sprintf("appFunc%d", s.funcSeq)
	s.Positions[name] = pos
	fmt.Fprintf(&s.decls, "\n// %s is passed at %s.\nfunc %s%s\n", name, pos, name, s.body(sig, pos+" (result)"))
	if _, named := t.(*types.Named); named {
		return s.typ(t) + "(" + name + ")"
	}
	return name
}

// body writes the parameter list, results and body of a synthetic
// function: it returns an application value for every result that can
// carry one.
func (s *synth) body(sig *types.Signature, pos string) string {
	var b strings.Builder
	b.WriteString("(")
	for i := 0; i < sig.Params().Len(); i++ {
		if i > 0 {
			b.WriteString(", ")
		}
		pt := sig.Params().At(i).Type()
		if sig.Variadic() && i == sig.Params().Len()-1 {
			b.WriteString("_ ..." + s.typ(pt.(*types.Slice).Elem()))
		} else {
			b.WriteString("_ " + s.typ(pt))
		}
	}
	b.WriteString(")")
	res := sig.Results()
	if res.Len() > 0 {
		b.WriteString(" (")
		for i := 0; i < res.Len(); i++ {
			if i > 0 {
				b.WriteString(", ")
			}
			fmt.Fprintf(&b, "r%d %s", i, s.typ(res.At(i).Type()))
		}
		b.WriteString(")")
	}
	b.WriteString(" {\n")
	for i := 0; i < res.Len(); i++ {
		if v, ok := s.value(res.At(i).Type(), fmt.Sprintf("%s result %d", pos, i)); ok {
			fmt.Fprintf(&b, "\tr%d = %s\n", i, v)
		}
	}
	b.WriteString("\treturn\n}")
	return b.String()
}

// visitStruct assigns an application value to every exported field of
// struct type t that can carry one.
func (s *synth) visitStruct(t types.Type, pos string) {
	if !s.expressible(t) {
		return
	}
	st, ok := t.Underlying().(*types.Struct)
	if !ok {
		return
	}
	key := types.TypeString(t, nil)
	if s.structs[key] {
		return
	}
	s.structs[key] = true
	name := key
	for i := 0; i < st.NumFields(); i++ {
		f := st.Field(i)
		if !f.Exported() {
			continue
		}
		fpos := name + "." + f.Name()
		if v, ok := s.value(f.Type(), fpos); ok {
			fmt.Fprintf(&s.init, "\t{\n\t\tvar x %s\n\t\tx.%s = %s\n\t\tuse(x)\n\t}\n", s.typ(t), f.Name(), v)
		}
	}
}

// walk calls the exported API of a library package.
func (s *synth) walk(p *types.Package) {
	if isInternalPath(p.Path()) {
		return
	}
	scope := p.Scope()
	for _, n := range scope.Names() {
		o := scope.Lookup(n)
		if !o.Exported() {
			continue
		}
		switch o := o.(type) {
		case *types.Func:
			sig := o.Type().(*types.Signature)
			if sig.TypeParams() != nil {
				s.Gaps = append(s.Gaps, "generic function "+o.FullName())
				continue
			}
			s.call(s.qual(p)+"."+o.Name(), sig, o.FullName())
		case *types.Var:
			if v, ok := s.value(o.Type(), o.Pkg().Path()+"."+o.Name()); ok {
				fmt.Fprintf(&s.init, "\t%s.%s = %s\n", s.qual(p), o.Name(), v)
			}
		case *types.TypeName:
			named, ok := types.Unalias(o.Type()).(*types.Named)
			if !ok || o.IsAlias() {
				continue
			}
			if named.TypeParams() != nil {
				s.Gaps = append(s.Gaps, "generic type "+o.Pkg().Path()+"."+o.Name())
				continue
			}
			if _, isIface := named.Underlying().(*types.Interface); isIface {
				continue
			}
			s.visitStruct(named, "")
			ms := types.NewMethodSet(types.NewPointer(named))
			for i := 0; i < ms.Len(); i++ {
				m := ms.At(i).Obj().(*types.Func)
				if !m.Exported() || len(ms.At(i).Index()) > 1 {
					continue // promoted methods are walked on their own type
				}
				sig := m.Type().(*types.Signature)
				recv := fmt.Sprintf("(*new(*%s))", s.typ(named))
				s.call(recv+"."+m.Name(), sig, m.FullName())
			}
		}
	}
}

// call writes a call of fn with an application value in every parameter
// position that can carry one.
func (s *synth) call(fn string, sig *types.Signature, full string) {
	if !s.expressible(sig) {
		s.Gaps = append(s.Gaps, "signature not expressible outside the module: "+full)
		return
	}
	any := false
	args := make([]string, sig.Params().Len())
	for i := 0; i < sig.Params().Len(); i++ {
		pt := sig.Params().At(i).Type()
		if sig.Variadic() && i == sig.Params().Len()-1 {
			pt = pt.(*types.Slice).Elem()
		}
		if v, ok := s.value(pt, fmt.Sprintf("%s param %d", full, i)); ok {
			args[i] = v
			any = true
		} else {
			args[i] = s.zero(pt)
		}
	}
	if !any {
		return
	}
	if sig.Results().Len() == 0 {
		fmt.Fprintf(&s.init, "\t%s(%s)\n", fn, strings.Join(args, ", "))
	} else {
		fmt.Fprintf(&s.init, "\tuse(%s(%s))\n", fn, strings.Join(args, ", "))
	}
}

// source returns the synthetic package.
func (s *synth) source() []byte {
	var b bytes.Buffer
	b.WriteString("// Code generated by callbackinventory. DO NOT EDIT.\n\npackage synthapp\n\nimport (\n")
	type imp struct{ alias, path string }
	var imps []imp
	for p, a := range s.imports {
		imps = append(imps, imp{a, p.Path()})
	}
	sort.Slice(imps, func(i, j int) bool { return imps[i].alias < imps[j].alias })
	body := s.init.String() + s.decls.String()
	for _, i := range imps {
		if regexp.MustCompile(`\b` + i.alias + `\.`).MatchString(body) {
			fmt.Fprintf(&b, "\t%s %q\n", i.alias, i.path)
		}
	}
	b.WriteString(")\n\nfunc use(...any) {}\n\nfunc init() {\n")
	b.Write(s.init.Bytes())
	b.WriteString("}\n")
	b.Write(s.decls.Bytes())
	return b.Bytes()
}
