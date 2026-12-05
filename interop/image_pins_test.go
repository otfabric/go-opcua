// SPDX-License-Identifier: MIT

package interop_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// workflowImage is an image variable of .github/workflows/interop.yml pinned
// by digest.
var workflowImage = regexp.MustCompile(`(?m)^\s*([A-Z0-9_]+_IMAGE):\s*(ghcr\.io/otfabric/opcua-interop-[a-z0-9-]+)@(sha256:[0-9a-f]{64})\s*$`)

// defaultImage is the value of a default*Image constant of the harness.
var defaultImage = regexp.MustCompile(`^(ghcr\.io/otfabric/opcua-interop-[a-z0-9-]+)@(sha256:[0-9a-f]{64})$`)

// TestDefaultImagesPinnedToInteropVersion compares, without Docker, the
// default image of every peer (the default*Image constants of the interop
// harness, build tag or not) with the digest the interop workflow pins for
// the release named by interopVersion. A default that differs runs `make
// interop` without image variables against another release than CI. A peer
// whose peerInteropVersion names another release is exempt.
func TestDefaultImagesPinnedToInteropVersion(t *testing.T) {
	root := findModuleRoot(t)

	consts, peerVersions := harnessStrings(t, filepath.Join(root, "interop"))
	version := consts["interopVersion"]
	if version == "" {
		t.Fatal("interopVersion not found in the interop harness")
	}

	wf, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "interop.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(wf), "opcua-interop/releases/tag/"+version) {
		t.Errorf("interop.yml does not name the release %s of interopVersion", version)
	}
	pinned := map[string]string{} // repository → digest
	envOf := map[string]string{}  // repository → image variable
	for _, m := range workflowImage.FindAllStringSubmatch(string(wf), -1) {
		env, repo, digest := m[1], m[2], m[3]
		if d, ok := pinned[repo]; ok && d != digest {
			t.Errorf("interop.yml pins %s twice: %s and %s", repo, d, digest)
		}
		pinned[repo] = digest
		envOf[repo] = env
	}
	if len(pinned) == 0 {
		t.Fatal("no digest-pinned image variables in interop.yml")
	}

	defaults := 0
	seen := map[string]bool{}
	for name, value := range consts {
		if !strings.HasPrefix(name, "default") || !strings.HasSuffix(name, "Image") {
			continue
		}
		m := defaultImage.FindStringSubmatch(value)
		if m == nil {
			t.Errorf("%s = %q is not an opcua-interop image pinned by digest", name, value)
			continue
		}
		defaults++
		repo, digest := m[1], m[2]
		seen[repo] = true
		want, ok := pinned[repo]
		if !ok {
			t.Errorf("%s: interop.yml pins no digest of %s", name, repo)
			continue
		}
		if v, ok := peerVersions[envOf[repo]]; ok && v != version {
			t.Logf("%s: %s is written against %s, not %s; not compared", name, envOf[repo], v, version)
			continue
		}
		if digest != want {
			t.Errorf("%s is %s@%s, but interop.yml pins %s (opcua-interop %s) as %s: re-pin the default",
				name, repo, digest, version, envOf[repo], want)
		}
	}
	if defaults == 0 {
		t.Fatal("no default*Image constants found in the interop harness")
	}
	for repo, env := range envOf {
		if !seen[repo] {
			t.Errorf("interop.yml pins %s (%s), but no default*Image constant names it", repo, env)
		}
	}
}

// harnessStrings parses the Go files of dir, whatever their build tags, and
// returns their package-level string constants and variables, and the
// releases assigned to peerInteropVersion, by image variable.
func harnessStrings(t *testing.T, dir string) (map[string]string, map[string]string) {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	consts := map[string]string{}
	var assigns []*ast.AssignStmt
	for _, path := range files {
		f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range f.Decls {
			if gd, ok := decl.(*ast.GenDecl); ok && (gd.Tok == token.CONST || gd.Tok == token.VAR) {
				for _, spec := range gd.Specs {
					vs := spec.(*ast.ValueSpec)
					for i, name := range vs.Names {
						if i < len(vs.Values) {
							if s, ok := stringLit(vs.Values[i]); ok {
								consts[name.Name] = s
							}
						}
					}
				}
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if as, ok := n.(*ast.AssignStmt); ok {
				assigns = append(assigns, as)
			}
			return true
		})
	}
	peers := map[string]string{}
	for _, as := range assigns {
		for i, lhs := range as.Lhs {
			ix, ok := lhs.(*ast.IndexExpr)
			if !ok || i >= len(as.Rhs) {
				continue
			}
			if id, ok := ix.X.(*ast.Ident); !ok || id.Name != "peerInteropVersion" {
				continue
			}
			v, ok := stringLit(as.Rhs[i])
			if !ok {
				t.Errorf("%s: peerInteropVersion is assigned a value that is not a string literal", fset.Position(as.Pos()))
				continue
			}
			env, ok := stringLit(ix.Index)
			if !ok {
				if id, isIdent := ix.Index.(*ast.Ident); isIdent {
					env, ok = consts[id.Name]
				}
			}
			if !ok {
				t.Errorf("%s: peerInteropVersion index is not a string constant", fset.Position(as.Pos()))
				continue
			}
			peers[env] = v
		}
	}
	return consts, peers
}

// stringLit returns the value of a string literal.
func stringLit(e ast.Expr) (string, bool) {
	bl, ok := e.(*ast.BasicLit)
	if !ok || bl.Kind != token.STRING {
		return "", false
	}
	s, err := strconv.Unquote(bl.Value)
	return s, err == nil
}
