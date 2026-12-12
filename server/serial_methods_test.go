// SPDX-License-Identifier: MIT

package server

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestModuleMethodsAreSerial: the Methods this module provides change state
// the services share, so none of them may be registered with RegisterMethod,
// whose handlers run while other sessions are served. Those of the package
// server, of the GDS and of UAFX are called with the lock of the requests
// (registerModuleMethod, modulemethod.Register): they may not be registered
// with RegisterSerialMethod or RegisterAuditedMethod either, which are not.
func TestModuleMethodsAreSerial(t *testing.T) {
	t.Parallel()
	serial := 0
	locked := map[string]bool{".": true, "../gds": true, "../uafx": true}
	for _, dir := range []string{".", "../gds", "../uafx", "../pubsub"} {
		require.NoError(t, filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			ast.Inspect(f, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				switch sel.Sel.Name {
				case "registerModuleMethod", "registerAuditedModuleMethod", "Register", "RegisterAudited":
					serial++
				case "RegisterSerialMethod", "RegisterAuditedMethod":
					if locked[dir] {
						t.Errorf("%s: use registerModuleMethod, registerAuditedModuleMethod or modulemethod.Register", fset.Position(call.Pos()))
					}
					serial++
				case "RegisterMethod":
					t.Errorf("%s: use RegisterSerialMethod", fset.Position(call.Pos()))
				}
				return true
			})
			return nil
		}))
	}
	require.NotZero(t, serial, "no registration found")
}
