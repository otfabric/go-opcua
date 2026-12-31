// SPDX-License-Identifier: MIT

package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	repoRoot = "../../.."
	modPath  = "github.com/otfabric/go-opcua"
)

var (
	coverPkgsLine = regexp.MustCompile(`(?m)^COVER_PKGS := (.*)$`)
	// The coverpkg input of the ci job and the COVERPKG variable of the
	// coverage-merged job.
	ciCoverpkgLine = regexp.MustCompile(`(?m)^ +(coverpkg|COVERPKG):(.*)$`)
)

// makefileCoverPkgs returns COVER_PKGS of a Makefile.
func makefileCoverPkgs(t *testing.T, makefile string) []string {
	m := coverPkgsLine.FindAllStringSubmatch(makefile, -1)
	require.Len(t, m, 1, "assignments of COVER_PKGS")
	return strings.Split(strings.TrimSpace(m[0][1]), ",")
}

// coverPkgsDiff describes how list differs from want, "" if it does not.
func coverPkgsDiff(want, list []string) string {
	var diff []string
	for _, p := range want {
		if !slices.Contains(list, p) {
			diff = append(diff, "missing "+p)
		}
	}
	for i, p := range list {
		if !slices.Contains(want, p) {
			diff = append(diff, "not in COVER_PKGS "+p)
		}
		if slices.Contains(list[:i], p) {
			diff = append(diff, "twice "+p)
		}
	}
	return strings.Join(diff, "\n")
}

// libraryPackages returns the import paths of the library packages below root
// (LIB_PKGS of the Makefile) that have statements outside generated code: the
// packages coverage-gate holds to COVER_PKG_MIN.
func libraryPackages(root, module string) ([]string, error) {
	// The directories LIB_PKGS leaves out, and what ./... does not match.
	skipAnywhere := []string{"cmd", "examples", "tests", "interop", "chaos", "conformance", "testdata", "vendor"}
	found := map[string]bool{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		name := d.Name()
		if d.IsDir() {
			if rel == "." {
				return nil
			}
			if slices.Contains(skipAnywhere, name) || rel == "internal/testutil" || name[0] == '.' || name[0] == '_' {
				return fs.SkipDir
			}
			// A module of its own is not part of this one.
			if _, err := os.Stat(filepath.Join(p, "go.mod")); err == nil {
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") || name[0] == '.' || name[0] == '_' {
			return nil
		}
		pkg := path.Join(module, path.Dir(rel))
		if found[pkg] || fileIsGenerated(p) {
			return nil
		}
		f, err := parser.ParseFile(token.NewFileSet(), p, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if b, ok := n.(*ast.BlockStmt); ok && len(b.List) > 0 {
				found[pkg] = true
			}
			return !found[pkg]
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	pkgs := make([]string, 0, len(found))
	for p := range found {
		pkgs = append(pkgs, p)
	}
	slices.Sort(pkgs)
	return pkgs, nil
}

// The coverage lists of the repository: the two of ci.yml repeat COVER_PKGS of
// the Makefile, because the input of a reusable workflow cannot read a file. A
// package missing from them is in no Codecov report, so codecov/patch passes
// on a change of it whatever its coverage.
func TestCoverPkgsOfCI(t *testing.T) {
	makefile, err := os.ReadFile(filepath.Join(repoRoot, "Makefile"))
	require.NoError(t, err)
	want := makefileCoverPkgs(t, string(makefile))

	ci, err := os.ReadFile(filepath.Join(repoRoot, ".github", "workflows", "ci.yml"))
	require.NoError(t, err)
	lists := ciCoverpkgLine.FindAllStringSubmatch(string(ci), -1)
	var keys []string
	for _, m := range lists {
		keys = append(keys, m[1])
		list := strings.Split(strings.TrimSpace(m[2]), ",")
		require.Empty(t, coverPkgsDiff(want, list), "%s of ci.yml differs from COVER_PKGS of the Makefile", m[1])
	}
	require.Equal(t, []string{"coverpkg", "COVERPKG"}, keys, "the package lists of ci.yml, one per line")
}

// COVER_PKGS has every package of the per-package gate, and no package that
// does not exist.
func TestCoverPkgsComplete(t *testing.T) {
	makefile, err := os.ReadFile(filepath.Join(repoRoot, "Makefile"))
	require.NoError(t, err)
	list := makefileCoverPkgs(t, string(makefile))

	lib, err := libraryPackages(repoRoot, modPath)
	require.NoError(t, err)
	var missing []string
	for _, p := range lib {
		if !slices.Contains(list, p) {
			missing = append(missing, p)
		}
	}
	require.Empty(t, missing, "library packages missing from COVER_PKGS of the Makefile (and from both lists of ci.yml)")
	for i, p := range list {
		require.NotContains(t, list[:i], p, "twice in COVER_PKGS")
		require.True(t, p == modPath || strings.HasPrefix(p, modPath+"/"), "%s is not a package of the module", p)
		files, err := filepath.Glob(filepath.Join(repoRoot, strings.TrimPrefix(p, modPath), "*.go"))
		require.NoError(t, err)
		require.NotEmpty(t, files, "COVER_PKGS has %s, which has no Go file", p)
	}
}

func TestCoverPkgsDiff(t *testing.T) {
	want := []string{"m", "m/a", "m/b"}
	require.Empty(t, coverPkgsDiff(want, []string{"m/b", "m", "m/a"}))
	require.Equal(t, "missing m/a\nnot in COVER_PKGS m/c\ntwice m/b",
		coverPkgsDiff(want, []string{"m", "m/b", "m/c", "m/b"}))
	require.Equal(t, "missing m\nmissing m/a\nmissing m/b\nnot in COVER_PKGS ", coverPkgsDiff(want, []string{""}))
}

func TestLibraryPackages(t *testing.T) {
	root := t.TempDir()
	write := func(rel, content string) {
		p := filepath.Join(root, filepath.FromSlash(rel))
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, []byte(content), 0o644))
	}
	const statement = "package x\n\nfunc F() int { return 1 }\n"
	write("x.go", statement)
	write("a/a.go", statement)
	write("literal/l.go", "package x\n\nvar F = func() int { return 1 }\n")
	write("internal/b/b.go", statement)
	// Nothing to cover.
	write("ids/ids.go", "package x\n\nconst A = 1\n\nfunc F() {}\n")
	write("gen/gen.go", "// Code generated by x. DO NOT EDIT.\n\n"+statement)
	write("onlytests/a_test.go", statement)
	// Not library packages.
	for _, dir := range []string{
		"cmd/c", "examples/e", "tests/go", "interop", "chaos/x", "conformance/x",
		"internal/cmd/c", "internal/testutil/t", "a/testdata", ".git/x", "_x",
	} {
		write(dir+"/x.go", statement)
	}
	write("nested/go.mod", "module n\n")
	write("nested/x/x.go", statement)
	pkgs, err := libraryPackages(root, "m")
	require.NoError(t, err)
	require.Equal(t, []string{"m", "m/a", "m/internal/b", "m/literal"}, pkgs)

	write("broken/b.go", "package")
	_, err = libraryPackages(root, "m")
	require.Error(t, err)
	_, err = libraryPackages(filepath.Join(root, "absent"), "m")
	require.Error(t, err)
}
