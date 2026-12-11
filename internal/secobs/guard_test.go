// SPDX-License-Identifier: MIT

package secobs_test

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// This file checks, from the source, that the server, the client, PubSub and
// pubsub/sks build and prepare a security event only when an observer is set:
// "cheap when unset" (OBS-R02). The allocation tests (TestSecurityEventsNone*,
// BenchmarkSecurityObserverCycle) do not see an emitter that builds its event
// on the stack and pushes it to a nil queue, such as the connection events of
// serveConn and of the opcua+uajson connections; this check does.
//
// The check parses the files of a package and type-checks them with go/types
// against empty stand-ins for the imported packages: it resolves the methods
// and functions of the package itself, and nothing of the package is compiled
// or run. Where a call cannot be resolved (its receiver has a type of another
// package or an interface type) it counts as a use of every function of the
// package with that name, which can only make the check stricter.
//
// What builds or prepares a security event (a "build"):
//
//   - a composite literal of the event type or of a part of it
//     (guardConfig.events), or of the value that attaches observation to a
//     request (guardConfig.contexts);
//   - a call X.<queue>.Push or X.<queue>.Add on the queue or tally of the
//     observer (guardConfig.queues);
//   - an assignment to a hook field that the package sets only with an
//     observer (guardConfig.hooks: Config.ReportTo of pubsub/sks, which the
//     Puller sets only for a runtime with an observer);
//   - a call of, or a reference to, an emitter. The emitters are the functions
//     the configuration names (guardConfig.preparers); the functions with a
//     parameter or result of an event type whose body does not start with an
//     early return without an observer (channelEvent, Server.security); and, to
//     a fixed point, every function with a build that is not guarded.
//
// G below is an observer test: X.<queue> != nil, X.<observer> != nil,
// <obsOf>(...) != nil, the same with a variable assigned one of these
// operands, or a call of a predicate (guardConfig.predicates, such as
// secobs.PubSubObserved). A build is guarded, that is reached only with an observer, by:
//
//  1. an enclosing if G { ... }, or the else branch of if !G { ... } else { ... };
//  2. an earlier if !G { ...; return } in an enclosing block of the same
//     function or function literal, the block of a case included;
//  3. a conjunction: if G && more { ... } and the right side of G && build; for
//     the early return a disjunction: if !G || more { return }, and the right
//     side of !G || build;
//  4. a variable: if o := requestObsOf(ctx); o != nil { ... }, or
//     o := requestObsOf(ctx) followed by if o == nil { return }. A request
//     carries a requestObs only when the server has an observer: the literal
//     that makes one is a build (guardConfig.contexts) and is guarded itself;
//  5. a guard in every caller: an unexported emitter needs no guard of its own
//     when every use of it is guarded, transitively;
//  6. a hook: a reference to an emitter (s.cb.channelSecurity =
//     s.securityChannel) is a use like a call, so a hook assigned only under a
//     guard is guarded, and the code that calls the hook through the field
//     needs no guard;
//  7. a function that guards itself: its builds are guarded by 1 to 4, so its
//     uses need no guard (ReportSecurityEvent, securityLimit, refusedBy).
//
// Not accepted: a guard in a switch case expression, in a loop that
// continues, or in another function than the build or one of its callers in
// the package. The violations are an exported function or method that builds
// without a guard (its callers are outside the package, or call it through an
// interface), an unexported emitter that the package never uses (it is reached
// in a way the check cannot see), and a build in a package-level declaration.
//
// The fixtures in testdata/guard show each accepted form (pos_*.go) and, for
// each, the same code without its guard (neg_*.go), which the check reports
// at the lines marked "// want".

// guardConfig describes the security events of one package.
type guardConfig struct {
	// dir is the directory of the package; files, if set, are the files of
	// a fixture instead.
	dir   string
	files []string
	// events are the types of an event and of its parts; "pubsub.SecurityEvent"
	// for a type of another package.
	events []string
	// contexts are the types whose value attaches observation to a request.
	contexts []string
	// queues are the fields that hold the queue or tally of the observer, nil
	// without one.
	queues []string
	// observers are the fields of the configuration that hold the observer.
	observers []string
	// obsOf are the functions whose result is nil without an observer.
	obsOf []string
	// predicates are the functions that report true only with an observer.
	predicates []string
	// hooks are fields that the package sets only with an observer: an
	// assignment to one is a build.
	hooks []string
	// preparers are functions without an event type in their signature that
	// prepare observation, to be used only with an observer.
	preparers []string
	// consumers are the methods that receive the events: the observer.
	consumers []string
}

// The configurations of the packages, with what the check derives from their
// code: emitters are the functions that need a guard at each use (ordinary
// methods are Type.method), selfGuarded the functions that build only behind
// a guard of their own. When a change of the code changes either list, review
// the function and update the list.
var guardPackages = []struct {
	name                  string
	cfg                   guardConfig
	emitters, selfGuarded []string
}{
	{
		name: "server",
		cfg: guardConfig{
			dir:       "../../server",
			events:    []string{"SecurityEvent", "SecurityKeys"},
			contexts:  []string{"requestObs"},
			queues:    []string{"secq"},
			observers: []string{"securityObserver"},
			obsOf:     []string{"requestObsOf"},
			consumers: []string{"ObserveSecurity"},
		},
		emitters: []string{
			"Server.security", "Server.securityChannel", "Server.securityChannelClosed",
			"Server.securityConnection", "Server.securityResponseSent", "Server.securitySession",
			"channelEvent", "channelKeys", "ordinarySecurityEvent",
		},
		selfGuarded: []string{
			"Server.ReportSecurityEvent", "Server.Start", "Server.activateSessionDone",
			"Server.certificateWarning", "Server.createSessionDone", "Server.decision", "Server.securityLimit", "Server.securityMethod",
			"Server.securityReported", "Server.securityResponse", "Server.securitySessionClosed",
			"Server.reportAuditingLocked", "Server.serveConn", "Server.startSecurityObserver", "Server.withRequestObs", "authorizedBy", "newVirtualChannels",
			"wssJSONServer.serve",
		},
	},
	{
		name: "client",
		cfg: guardConfig{
			dir:       "../..",
			events:    []string{"ClientSecurityEvent", "ClientSecurityKeys"},
			queues:    []string{"secq"},
			observers: []string{"securityObserver"},
			preparers: []string{"watchRefusals"},
			consumers: []string{"ObserveSecurity"},
		},
		emitters: []string{"Client.security", "Client.watchRefusals", "channelKeys"},
		selfGuarded: []string{
			"Client.doSend", "Client.observeCertificate", "Client.observeChannelRefused", "Client.observeLost",
			"Client.observeRefused", "Client.observeReverseRefused", "Client.warnCertificate",
		},
	},
	{
		name: "pubsub",
		cfg: guardConfig{
			dir:       "../../pubsub",
			events:    []string{"SecurityEvent", "SecurityKeys", "tallied"},
			queues:    []string{"sec", "tally"},
			observers: []string{"securityObserver"},
			consumers: []string{"ObserveSecurity"},
		},
		emitters: []string{"PubSub.flushTallies", "PubSub.reportTallies", "actionKeys", "claimed", "ordinarySecurityEvent"},
		selfGuarded: []string{
			"PubSub.ReportSecurityEvent", "PubSub.admittedAction", "PubSub.dropped", "PubSub.refusedAction",
			"PubSub.startSecurityObserver",
		},
	},
	{
		name: "pubsub/sks",
		cfg: guardConfig{
			dir:        "../../pubsub/sks",
			events:     []string{"pubsub.SecurityEvent", "pubsub.SecurityKeys"},
			observers:  []string{"ReportTo"},
			predicates: []string{"PubSubObserved"},
			hooks:      []string{"ReportTo"},
		},
		selfGuarded: []string{"KeySource.report", "Puller.fetchLoop"},
	},
}

// TestSecurityEventsGuarded: in the server, the client, PubSub and
// pubsub/sks every build of a security event is guarded by an observer, and
// the emitters are the ones listed.
func TestSecurityEventsGuarded(t *testing.T) {
	for _, p := range guardPackages {
		t.Run(p.name, func(t *testing.T) {
			r := checkGuards(t, p.cfg)
			for _, v := range r.violations {
				t.Errorf("%s: %s", v.pos, v.msg)
			}
			if got, want := r.emitterNames(), sorted(p.emitters); !slices.Equal(got, want) {
				t.Errorf("the emitters (guarded at every use) are\n\t%q\nlisted\n\t%q\nreview the change and update the list", got, want)
			}
			if got, want := r.selfGuarded, sorted(p.selfGuarded); !slices.Equal(got, want) {
				t.Errorf("the functions that guard their own builds are\n\t%q\nlisted\n\t%q\nreview the change and update the list", got, want)
			}
		})
	}
}

// fixtureConfig is the configuration of the fixtures: that of the server,
// with a preparer. Each fixture is checked with testdata/guard/base/base.go,
// which declares what they share.
var fixtureConfig = guardConfig{
	events:    []string{"SecurityEvent", "SecurityKeys"},
	contexts:  []string{"requestObs"},
	queues:    []string{"secq"},
	observers: []string{"securityObserver"},
	obsOf:     []string{"requestObsOf"},
	preparers: []string{"watch"},
	consumers: []string{"ObserveSecurity"},
}

var wantRE = regexp.MustCompile(`// want (".*")\s*$`)

// TestSecurityEventsGuardFixtures: the check accepts each guarded form of
// testdata/guard/pos_*.go and reports, in neg_*.go, exactly the lines marked
// // want "text", each with a message that contains the text.
func TestSecurityEventsGuardFixtures(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("testdata", "guard", "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	var pos, neg int
	for _, f := range files {
		base := filepath.Base(f)
		negative := strings.HasPrefix(base, "neg_")
		switch {
		case negative:
			neg++
		case strings.HasPrefix(base, "pos_"):
			pos++
		default:
			t.Fatalf("%s: a fixture is pos_*.go or neg_*.go", f)
		}
		t.Run(base, func(t *testing.T) {
			want := wantedLines(t, f)
			if negative && len(want) == 0 {
				t.Fatalf("%s: a negative fixture marks the lines it expects reported", f)
			}
			if !negative && len(want) != 0 {
				t.Fatalf("%s: a positive fixture expects nothing reported", f)
			}
			cfg := fixtureConfig
			cfg.files = []string{f, filepath.Join("testdata", "guard", "base", "base.go")}
			r := checkGuards(t, cfg)
			got := map[int][]string{}
			for _, v := range r.violations {
				if filepath.Base(v.pos.Filename) != base {
					t.Errorf("%s: unexpected report %q", v.pos, v.msg)
					continue
				}
				got[v.pos.Line] = append(got[v.pos.Line], v.msg)
			}
			for line, sub := range want {
				msgs, ok := got[line]
				if !ok {
					t.Errorf("%s:%d: not reported, want a report with %q", base, line, sub)
					continue
				}
				if !slices.ContainsFunc(msgs, func(m string) bool { return strings.Contains(m, sub) }) {
					t.Errorf("%s:%d: reported %q, want %q in it", base, line, msgs, sub)
				}
			}
			for line, msgs := range got {
				if _, ok := want[line]; !ok {
					t.Errorf("%s:%d: unexpected report %q", base, line, msgs)
				}
			}
		})
	}
	if pos == 0 || neg == 0 {
		t.Fatalf("%d positive and %d negative fixtures", pos, neg)
	}
}

// wantedLines returns the lines of f marked // want "text", with the text.
func wantedLines(t *testing.T, f string) map[int]string {
	t.Helper()
	b, err := os.ReadFile(f)
	if err != nil {
		t.Fatal(err)
	}
	want := map[int]string{}
	for i, l := range strings.Split(string(b), "\n") {
		if m := wantRE.FindStringSubmatch(l); m != nil {
			s, err := strconv.Unquote(m[1])
			if err != nil {
				t.Fatalf("%s:%d: %v", f, i+1, err)
			}
			want[i+1] = s
		}
	}
	return want
}

func sorted(s []string) []string {
	s = slices.Clone(s)
	sort.Strings(s)
	if s == nil {
		s = []string{}
	}
	return s
}

// guardViolation is a build that no guard covers.
type guardViolation struct {
	pos token.Position
	msg string
}

// guardResult is what checkGuards found.
type guardResult struct {
	// emitters are the functions that need a guard at every use, with the
	// build that makes each one.
	emitters    map[string]guardUse
	selfGuarded []string
	violations  []guardViolation
}

func (r *guardResult) emitterNames() []string {
	names := make([]string, 0, len(r.emitters))
	for n := range r.emitters {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// guardUse is a build in a function.
type guardUse struct {
	pos     token.Pos
	what    string   // the build, or the emitter used
	targets []string // the emitters used
	guarded bool
}

type guardChecker struct {
	cfg   guardConfig
	fset  *token.FileSet
	files []*ast.File
	info  *types.Info
	// funcs are the declarations by key: Type.method, or the name of a
	// function.
	funcs map[string][]*ast.FuncDecl
	keys  []string
	// byName are the keys of the methods and of the functions by name.
	methodsByName, funcsByName map[string][]string
	// emitters are the functions that need a guard at every use.
	emitters map[string]guardUse
}

// checkGuards checks the package or fixture of cfg.
func checkGuards(t *testing.T, cfg guardConfig) *guardResult {
	t.Helper()
	c := &guardChecker{
		cfg: cfg, fset: token.NewFileSet(), funcs: map[string][]*ast.FuncDecl{},
		methodsByName: map[string][]string{}, funcsByName: map[string][]string{}, emitters: map[string]guardUse{},
	}
	paths := cfg.files
	if paths == nil {
		var err error
		paths, err = filepath.Glob(filepath.Join(cfg.dir, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		paths = slices.DeleteFunc(paths, func(p string) bool { return strings.HasSuffix(p, "_test.go") })
	}
	if len(paths) == 0 {
		t.Fatalf("%s: no Go files", cfg.dir)
	}
	for _, p := range paths {
		f, err := parser.ParseFile(c.fset, p, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		c.files = append(c.files, f)
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			k := declKey(fd)
			if _, ok := c.funcs[k]; !ok {
				c.keys = append(c.keys, k)
				if fd.Recv != nil {
					c.methodsByName[fd.Name.Name] = append(c.methodsByName[fd.Name.Name], k)
				} else {
					c.funcsByName[fd.Name.Name] = append(c.funcsByName[fd.Name.Name], k)
				}
			}
			c.funcs[k] = append(c.funcs[k], fd)
		}
	}
	sort.Strings(c.keys)
	// The errors are those of the empty stand-ins of the imports: what they
	// leave unresolved is counted by name.
	c.info = &types.Info{Defs: map[*ast.Ident]types.Object{}, Uses: map[*ast.Ident]types.Object{}, Selections: map[*ast.SelectorExpr]*types.Selection{}}
	conf := types.Config{Importer: stubImporter{}, Error: func(error) {}}
	_, _ = conf.Check(c.files[0].Name.Name, c.fset, c.files, c.info)
	return c.run()
}

// stubImporter imports every package as an empty one.
type stubImporter map[string]*types.Package

func (m stubImporter) Import(path string) (*types.Package, error) {
	if p, ok := m[path]; ok {
		return p, nil
	}
	elems := strings.Split(path, "/")
	name := elems[len(elems)-1]
	if len(elems) > 1 && len(name) > 1 && name[0] == 'v' && strings.Trim(name[1:], "0123456789") == "" {
		name = elems[len(elems)-2]
	}
	name, _, _ = strings.Cut(strings.TrimPrefix(name, "go-"), ".")
	p := types.NewPackage(path, name)
	p.MarkComplete()
	m[path] = p
	return p, nil
}

// declKey is Type.method for a method and the name of a function.
func declKey(fd *ast.FuncDecl) string {
	if fd.Recv == nil || len(fd.Recv.List) == 0 {
		return fd.Name.Name
	}
	return typeName(fd.Recv.List[0].Type) + "." + fd.Name.Name
}

func typeName(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.StarExpr:
		return typeName(x.X)
	case *ast.ParenExpr:
		return typeName(x.X)
	case *ast.IndexExpr:
		return typeName(x.X)
	case *ast.IndexListExpr:
		return typeName(x.X)
	case *ast.Ident:
		return x.Name
	}
	return "?"
}

func (c *guardChecker) run() *guardResult {
	// The emitters by the configuration and by their signature.
	for _, k := range c.keys {
		for _, fd := range c.funcs[k] {
			name := fd.Name.Name
			switch {
			case slices.Contains(c.cfg.preparers, name):
				c.emitters[k] = guardUse{pos: fd.Name.Pos(), what: "prepares observation"}
			case !slices.Contains(c.cfg.consumers, name) && c.signatureHasEvent(fd.Type) && !c.startsWithGuard(fd):
				c.emitters[k] = guardUse{pos: fd.Name.Pos(), what: "takes or returns an event"}
			}
		}
	}
	// The functions with a build that is not guarded, to a fixed point.
	for changed := true; changed; {
		changed = false
		for _, k := range c.keys {
			if _, ok := c.emitters[k]; ok {
				continue
			}
			for _, fd := range c.funcs[k] {
				if u, ok := firstUnguarded(c.uses(fd)); ok {
					c.emitters[k] = u
					changed = true
					break
				}
			}
		}
	}

	r := &guardResult{emitters: c.emitters, selfGuarded: []string{}}
	used := map[string]bool{}
	for _, k := range c.keys {
		builds := false
		for _, fd := range c.funcs[k] {
			for _, u := range c.uses(fd) {
				builds = true
				for _, t := range u.targets {
					if t != k {
						used[t] = true
					}
				}
			}
		}
		if _, ok := c.emitters[k]; !ok && builds {
			r.selfGuarded = append(r.selfGuarded, k)
		}
	}

	for _, k := range r.emitterNames() {
		for _, fd := range c.funcs[k] {
			switch {
			case ast.IsExported(fd.Name.Name):
				reported := false
				for _, u := range c.uses(fd) {
					if !u.guarded {
						r.add(c.fset, u.pos, fmt.Sprintf("exported %s builds a security event without an observer guard: %s", k, c.chain(u)))
						reported = true
					}
				}
				if !reported {
					r.add(c.fset, fd.Name.Pos(), fmt.Sprintf("exported %s %s and does not start with an observer guard", k, c.emitters[k].what))
				}
			case !used[k]:
				r.add(c.fset, fd.Name.Pos(), fmt.Sprintf("%s builds a security event and the package has no use of it to guard: %s", k, c.chain(c.emitters[k])))
			}
		}
	}
	// A package-level declaration runs without a guard.
	for _, f := range c.files {
		for _, d := range f.Decls {
			if gd, ok := d.(*ast.GenDecl); ok {
				for _, u := range c.walk(gd, nil) {
					r.add(c.fset, u.pos, "a package-level declaration builds a security event: "+c.chain(u))
				}
			}
		}
	}
	sort.Slice(r.violations, func(i, j int) bool {
		a, b := r.violations[i].pos, r.violations[j].pos
		if a.Filename != b.Filename {
			return a.Filename < b.Filename
		}
		return a.Offset < b.Offset
	})
	return r
}

func (r *guardResult) add(fset *token.FileSet, pos token.Pos, msg string) {
	r.violations = append(r.violations, guardViolation{pos: fset.Position(pos), msg: msg})
}

func firstUnguarded(us []guardUse) (guardUse, bool) {
	for _, u := range us {
		if !u.guarded {
			return u, true
		}
	}
	return guardUse{}, false
}

// chain describes u and, for an emitter, the build that makes it one, down
// to the event.
func (c *guardChecker) chain(u guardUse) string {
	var b strings.Builder
	seen := map[string]bool{}
	for {
		p := c.fset.Position(u.pos)
		fmt.Fprintf(&b, "%s:%d %s", filepath.Base(p.Filename), p.Line, u.what)
		next := ""
		for _, t := range u.targets {
			if _, ok := c.emitters[t]; ok && !seen[t] {
				next = t
				break
			}
		}
		if next == "" {
			return b.String()
		}
		seen[next] = true
		b.WriteString(" -> ")
		u = c.emitters[next]
	}
}

// signatureHasEvent reports whether a parameter or result of ft has an event
// type.
func (c *guardChecker) signatureHasEvent(ft *ast.FuncType) bool {
	for _, fl := range []*ast.FieldList{ft.Params, ft.Results} {
		if fl == nil {
			continue
		}
		for _, f := range fl.List {
			if mentions(f.Type, c.cfg.events) {
				return true
			}
		}
	}
	return false
}

// mentions reports whether the type expression e names one of types.
func mentions(e ast.Expr, types []string) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.SelectorExpr:
			if id, ok := x.X.(*ast.Ident); ok && slices.Contains(types, id.Name+"."+x.Sel.Name) {
				found = true
			}
			return false
		case *ast.Ident:
			if slices.Contains(types, x.Name) {
				found = true
			}
		}
		return !found
	})
	return found
}

// startsWithGuard reports whether the body of fd starts with an early return
// without an observer.
func (c *guardChecker) startsWithGuard(fd *ast.FuncDecl) bool {
	return len(fd.Body.List) > 0 && c.earlyReturn(fd.Body.List[0], c.aliases(fd))
}

// uses returns the builds in fd, guarded or not.
func (c *guardChecker) uses(fd *ast.FuncDecl) []guardUse {
	return c.walk(fd.Body, c.aliases(fd))
}

// aliases are the variables of fd assigned an observer test operand.
func (c *guardChecker) aliases(fd *ast.FuncDecl) map[string]bool {
	al := map[string]bool{}
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			if len(x.Lhs) == len(x.Rhs) {
				for i, l := range x.Lhs {
					if id, ok := l.(*ast.Ident); ok && c.operand(x.Rhs[i], nil) {
						al[id.Name] = true
					}
				}
			}
		case *ast.ValueSpec:
			if len(x.Names) == len(x.Values) {
				for i, id := range x.Names {
					if c.operand(x.Values[i], nil) {
						al[id.Name] = true
					}
				}
			}
		}
		return true
	})
	return al
}

// walk returns the builds under root, each with whether a guard covers it.
func (c *guardChecker) walk(root ast.Node, al map[string]bool) []guardUse {
	var us []guardUse
	var stack []ast.Node
	skip := map[*ast.Ident]bool{} // a selected name, or a field name in a literal
	ast.Inspect(root, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		stack = append(stack, n)
		var u *guardUse
		switch x := n.(type) {
		case *ast.CompositeLit:
			if x.Type != nil && mentions(x.Type, c.cfg.events) {
				u = &guardUse{pos: x.Pos(), what: "event literal"}
			} else if x.Type != nil && mentions(x.Type, c.cfg.contexts) {
				u = &guardUse{pos: x.Pos(), what: "observation context literal"}
			}
		case *ast.CallExpr:
			if sel, ok := x.Fun.(*ast.SelectorExpr); ok && (sel.Sel.Name == "Push" || sel.Sel.Name == "Add") {
				if q, ok := sel.X.(*ast.SelectorExpr); ok && slices.Contains(c.cfg.queues, q.Sel.Name) {
					u = &guardUse{pos: x.Pos(), what: q.Sel.Name + "." + sel.Sel.Name}
				}
			}
		case *ast.SelectorExpr:
			skip[x.Sel] = true
			if ts := c.emittersOf(c.resolveSelector(x)); len(ts) > 0 {
				u = &guardUse{pos: x.Sel.Pos(), what: x.Sel.Name, targets: ts}
			}
		case *ast.AssignStmt:
			for _, l := range x.Lhs {
				if sel, ok := l.(*ast.SelectorExpr); ok && slices.Contains(c.cfg.hooks, sel.Sel.Name) {
					us = append(us, guardUse{pos: sel.Sel.Pos(), what: "sets the hook " + sel.Sel.Name, guarded: c.guarded(stack, al)})
				}
			}
		case *ast.KeyValueExpr:
			if id, ok := x.Key.(*ast.Ident); ok {
				skip[id] = true
			}
		case *ast.Ident:
			if _, def := c.info.Defs[x]; !def && !skip[x] {
				if ts := c.emittersOf(c.resolveIdent(x)); len(ts) > 0 {
					u = &guardUse{pos: x.Pos(), what: x.Name, targets: ts}
				}
			}
		}
		if u != nil {
			u.guarded = c.guarded(stack, al)
			us = append(us, *u)
		}
		return true
	})
	return us
}

func (c *guardChecker) emittersOf(keys []string) []string {
	var out []string
	for _, k := range keys {
		if _, ok := c.emitters[k]; ok {
			out = append(out, k)
		}
	}
	return out
}

// resolveSelector returns the functions of the package that x may denote.
func (c *guardChecker) resolveSelector(x *ast.SelectorExpr) []string {
	if id, ok := x.X.(*ast.Ident); ok {
		if _, ok := c.info.Uses[id].(*types.PkgName); ok {
			return nil // another package
		}
	}
	if sel, ok := c.info.Selections[x]; ok {
		f, ok := sel.Obj().(*types.Func)
		if !ok {
			return nil // a field
		}
		return c.keysOf(f)
	}
	return c.methodsByName[x.Sel.Name]
}

// resolveIdent returns the functions of the package that x may denote.
func (c *guardChecker) resolveIdent(x *ast.Ident) []string {
	switch o := c.info.Uses[x].(type) {
	case *types.Func:
		return c.keysOf(o)
	case nil:
		return c.funcsByName[x.Name]
	}
	return nil // a variable, a type, a constant
}

// keysOf returns the keys of f: of all the methods of its name when it is
// the method of an interface.
func (c *guardChecker) keysOf(f *types.Func) []string {
	f = f.Origin()
	sig, _ := f.Type().(*types.Signature)
	if sig == nil || sig.Recv() == nil {
		if _, ok := c.funcs[f.Name()]; ok {
			return []string{f.Name()}
		}
		return nil
	}
	rt := sig.Recv().Type()
	if p, ok := rt.(*types.Pointer); ok {
		rt = p.Elem()
	}
	if types.IsInterface(rt) {
		return c.methodsByName[f.Name()]
	}
	if n, ok := rt.(*types.Named); ok {
		k := n.Obj().Name() + "." + f.Name()
		if _, ok := c.funcs[k]; ok {
			return []string{k}
		}
		return nil
	}
	return c.methodsByName[f.Name()]
}

// guarded reports whether a guard covers the last node of path.
func (c *guardChecker) guarded(path []ast.Node, al map[string]bool) bool {
	for i := 0; i+1 < len(path); i++ {
		parent, child := path[i], path[i+1]
		switch p := parent.(type) {
		case *ast.IfStmt:
			if child == p.Body && c.positive(p.Cond, al) {
				return true
			}
			if p.Else != nil && child == p.Else && c.negative(p.Cond, al) {
				return true
			}
		case *ast.BlockStmt:
			if c.earlierReturn(p.List, child, al) {
				return true
			}
		case *ast.CaseClause:
			if c.earlierReturn(p.Body, child, al) {
				return true
			}
		case *ast.CommClause:
			if c.earlierReturn(p.Body, child, al) {
				return true
			}
		case *ast.BinaryExpr:
			if child == p.Y && p.Op == token.LAND && c.positive(p.X, al) {
				return true
			}
			if child == p.Y && p.Op == token.LOR && c.negative(p.X, al) {
				return true
			}
		}
	}
	return false
}

// earlierReturn reports whether a statement of list before child returns
// without an observer.
func (c *guardChecker) earlierReturn(list []ast.Stmt, child ast.Node, al map[string]bool) bool {
	for _, s := range list {
		if s == child {
			return false
		}
		if c.earlyReturn(s, al) {
			return true
		}
	}
	return false
}

// earlyReturn reports whether s is if !G { ...; return }.
func (c *guardChecker) earlyReturn(s ast.Stmt, al map[string]bool) bool {
	is, ok := s.(*ast.IfStmt)
	if !ok || is.Else != nil || len(is.Body.List) == 0 {
		return false
	}
	if _, ok := is.Body.List[len(is.Body.List)-1].(*ast.ReturnStmt); !ok {
		return false
	}
	return c.negative(is.Cond, al)
}

// positive reports whether e holds only with an observer.
func (c *guardChecker) positive(e ast.Expr, al map[string]bool) bool {
	switch x := ast.Unparen(e).(type) {
	case *ast.UnaryExpr:
		return x.Op == token.NOT && c.negative(x.X, al)
	case *ast.CallExpr:
		switch f := x.Fun.(type) {
		case *ast.Ident:
			return slices.Contains(c.cfg.predicates, f.Name)
		case *ast.SelectorExpr:
			return slices.Contains(c.cfg.predicates, f.Sel.Name)
		}
	case *ast.BinaryExpr:
		switch x.Op {
		case token.LAND:
			return c.positive(x.X, al) || c.positive(x.Y, al)
		case token.LOR:
			return c.positive(x.X, al) && c.positive(x.Y, al)
		case token.NEQ:
			return c.nilTest(x, al)
		default:
		}
	}
	return false
}

// negative reports whether e holds whenever there is no observer.
func (c *guardChecker) negative(e ast.Expr, al map[string]bool) bool {
	switch x := ast.Unparen(e).(type) {
	case *ast.UnaryExpr:
		return x.Op == token.NOT && c.positive(x.X, al)
	case *ast.BinaryExpr:
		switch x.Op {
		case token.LOR:
			return c.negative(x.X, al) || c.negative(x.Y, al)
		case token.LAND:
			return c.negative(x.X, al) && c.negative(x.Y, al)
		case token.EQL:
			return c.nilTest(x, al)
		default:
		}
	}
	return false
}

// nilTest reports whether x compares an observer test operand with nil.
func (c *guardChecker) nilTest(x *ast.BinaryExpr, al map[string]bool) bool {
	return isNil(x.Y) && c.operand(x.X, al) || isNil(x.X) && c.operand(x.Y, al)
}

func isNil(e ast.Expr) bool {
	id, ok := ast.Unparen(e).(*ast.Ident)
	return ok && id.Name == "nil"
}

// operand reports whether e is nil exactly when there is no observer: the
// queue, the observer of the configuration, a result of obsOf, or a variable
// of al.
func (c *guardChecker) operand(e ast.Expr, al map[string]bool) bool {
	switch x := ast.Unparen(e).(type) {
	case *ast.SelectorExpr:
		return slices.Contains(c.cfg.queues, x.Sel.Name) || slices.Contains(c.cfg.observers, x.Sel.Name)
	case *ast.CallExpr:
		switch f := x.Fun.(type) {
		case *ast.Ident:
			return slices.Contains(c.cfg.obsOf, f.Name)
		case *ast.SelectorExpr:
			return slices.Contains(c.cfg.obsOf, f.Sel.Name)
		}
	case *ast.Ident:
		return al[x.Name]
	}
	return false
}
