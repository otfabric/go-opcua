// SPDX-License-Identifier: MIT

package server

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestNodeValSetOnlyBySetter: the value function of a Node is set only by
// setValueFuncLocked, which stores boundedValue of one of the application,
// and copied from another Node: Node.val is library code (callback isolation,
// WS4b). The function of the application itself (appFn) is read only by
// requestValueFunc, whose callers call it without the lock of the request.
func TestNodeValSetOnlyBySetter(t *testing.T) {
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		require.NoError(t, err)
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			setter := fn.Name.Name == "setValueFuncLocked" && nodeRecv(fn)
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.AssignStmt:
					for _, l := range x.Lhs {
						if s, ok := l.(*ast.SelectorExpr); ok && (s.Sel.Name == "val" || s.Sel.Name == "appFn" || s.Sel.Name == "appVal") && !setter {
							t.Errorf("%s: %s assigned in %s, not by setValueFuncLocked", fset.Position(x.Pos()), s.Sel.Name, fn.Name.Name)
						}
					}
				case *ast.CompositeLit:
					if id, ok := x.Type.(*ast.Ident); ok && id.Name == "Node" {
						for _, e := range x.Elts {
							kv, _ := e.(*ast.KeyValueExpr)
							k, _ := kv.Key.(*ast.Ident)
							if k == nil || (k.Name != "val" && k.Name != "appFn" && k.Name != "appVal") {
								continue
							}
							s, ok := kv.Value.(*ast.SelectorExpr)
							require.True(t, ok && s.Sel.Name == k.Name, "%s: Node.%s is only copied from another Node", fset.Position(kv.Pos()), k.Name)
						}
					}
				case *ast.CallExpr:
					if s, ok := x.Fun.(*ast.SelectorExpr); ok && s.Sel.Name == "requestValueFunc" {
						require.Contains(t, []string{"valueOutside", "readBefore", "readAttribute"}, fn.Name.Name, "%s: requestValueFunc is for a request, without its lock", fset.Position(x.Pos()))
					}
				}
				return true
			})
		}
	}
}

// nodeRecv reports whether fn is a method of *Node.
func nodeRecv(fn *ast.FuncDecl) bool {
	if fn.Recv == nil || len(fn.Recv.List) != 1 {
		return false
	}
	st, ok := fn.Recv.List[0].Type.(*ast.StarExpr)
	if !ok {
		return false
	}
	id, ok := st.X.(*ast.Ident)
	return ok && id.Name == "Node"
}

// TestNamespacesThroughView: the server and uafx/fxserver ask a NameSpace
// only through the view of the server (space, spaceList, spacehook), never
// through Namespace or Namespaces, which give the application's own: so a
// NameSpace of the application is always an appSpace to them (WS4b).
func TestNamespacesThroughView(t *testing.T) {
	for _, dir := range []string{".", "../uafx/fxserver"} {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		require.NoError(t, err)
		fset := token.NewFileSet()
		for _, name := range files {
			if strings.HasSuffix(name, "_test.go") {
				continue
			}
			f, err := parser.ParseFile(fset, name, nil, 0)
			require.NoError(t, err)
			ast.Inspect(f, func(n ast.Node) bool {
				c, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				s, ok := c.Fun.(*ast.SelectorExpr)
				if ok && (s.Sel.Name == "Namespace" && len(c.Args) == 1 || s.Sel.Name == "Namespaces" && len(c.Args) == 0) {
					t.Errorf("%s: %s asks a NameSpace past the view of the server", fset.Position(c.Pos()), s.Sel.Name)
				}
				return true
			})
		}
	}
}
