// SPDX-License-Identifier: MIT

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/tools/go/callgraph"
	"golang.org/x/tools/go/callgraph/cha"
	"golang.org/x/tools/go/callgraph/vta"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"
)

// The build context is fixed so that the inventory does not depend on the
// machine that writes it: files with build constraints (the Ethernet
// transport is Linux only) are analysed as on the CI runners.
var buildEnv = []string{"GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0", "GOFLAGS=-mod=mod"}

// nonLibrary are the module directories that are not library code: tools,
// examples, tests and harnesses. Their call sites are not inventoried.
var nonLibrary = []string{"cmd", "examples", "tests", "interop", "chaos", "conformance", "internal/cmd", "internal/testutil"}

type program struct {
	module  string
	root    string
	prog    *ssa.Program
	graph   *callgraph.Graph
	lib     map[*ssa.Package]bool
	libPath map[string]bool
	synth   *synth
	synthP  *ssa.Package
}

func isLibrary(module, path string) bool {
	if path != module && !strings.HasPrefix(path, module+"/") {
		return false
	}
	rel := strings.TrimPrefix(strings.TrimPrefix(path, module), "/")
	for _, d := range nonLibrary {
		if rel == d || strings.HasPrefix(rel, d+"/") {
			return false
		}
	}
	return true
}

func load(root string) (*program, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	env := append(os.Environ(), buildEnv...)
	cfg := &packages.Config{
		Mode: packages.NeedName | packages.NeedTypes | packages.NeedSyntax | packages.NeedTypesInfo |
			packages.NeedImports | packages.NeedDeps | packages.NeedModule,
		Dir: abs,
		Env: env,
	}
	all, err := packages.Load(cfg, "./...")
	if err != nil {
		return nil, err
	}
	if len(all) == 0 || all[0].Module == nil {
		return nil, fmt.Errorf("no module at %s", abs)
	}
	module := all[0].Module.Path
	var lib []*packages.Package
	var patterns []string
	for _, p := range all {
		if len(p.Errors) > 0 {
			return nil, fmt.Errorf("%s: %v", p.PkgPath, p.Errors[0])
		}
		if isLibrary(module, p.PkgPath) {
			lib = append(lib, p)
			patterns = append(patterns, p.PkgPath)
		}
	}
	sort.Slice(lib, func(i, j int) bool { return lib[i].PkgPath < lib[j].PkgPath })
	sort.Strings(patterns)

	s := newSynth(module, lib)
	for _, p := range lib {
		s.walk(p.Types)
	}
	src := s.source()
	synthFile := filepath.Join(abs, filepath.FromSlash(synthPkgDir), "synthapp.go")
	synthPath := module + "/" + synthPkgDir

	cfg2 := &packages.Config{
		Mode:    packages.LoadAllSyntax,
		Dir:     abs,
		Env:     env,
		Overlay: map[string][]byte{synthFile: src},
	}
	pkgs, err := packages.Load(cfg2, append(patterns, synthPath)...)
	if err != nil {
		return nil, err
	}
	for _, p := range pkgs {
		if len(p.Errors) > 0 {
			if os.Getenv("CALLBACKINVENTORY_DUMP") != "" {
				_ = os.WriteFile(os.Getenv("CALLBACKINVENTORY_DUMP"), src, 0o644)
			}
			return nil, fmt.Errorf("%s: %v", p.PkgPath, p.Errors)
		}
	}
	prog, ssaPkgs := ssautil.AllPackages(pkgs, ssa.InstantiateGenerics)
	prog.Build()

	pr := &program{module: module, root: abs, prog: prog, lib: map[*ssa.Package]bool{}, libPath: map[string]bool{}, synth: s}
	for i, p := range pkgs {
		if ssaPkgs[i] == nil {
			continue
		}
		if p.PkgPath == synthPath {
			pr.synthP = ssaPkgs[i]
		} else {
			pr.lib[ssaPkgs[i]] = true
			pr.libPath[p.PkgPath] = true
		}
	}
	if pr.synthP == nil {
		return nil, fmt.Errorf("synthetic application not loaded")
	}
	fns := ssautil.AllFunctions(prog)
	pr.graph = vta.CallGraph(fns, cha.CallGraph(prog))
	pr.graph.DeleteSyntheticNodes()
	return pr, nil
}
