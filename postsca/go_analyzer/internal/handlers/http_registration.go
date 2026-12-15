package handlers

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"

	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/types/typeutil"
)

// terminalLocalRegistration recognizes a fresh zero-value ServeMux immediately
// followed by its only use, the final statement of main. The supplied arguments
// must be inert: a constant string and a declared function or function literal.
// No path through this suffix can expose the mux or invoke its handler.
func terminalLocalRegistration(pkg *packages.Package, body *ast.BlockStmt) *ast.CallExpr {
	if len(body.List) < 2 {
		return nil
	}
	decl, ok := body.List[len(body.List)-2].(*ast.DeclStmt)
	if !ok {
		return nil
	}
	vars, ok := decl.Decl.(*ast.GenDecl)
	if !ok || vars.Tok != token.VAR || len(vars.Specs) != 1 {
		return nil
	}
	v := vars.Specs[0].(*ast.ValueSpec)
	if len(v.Names) != 1 || len(v.Values) != 0 {
		return nil
	}
	info := pkg.TypesInfo
	obj := info.Defs[v.Names[0]]
	if obj == nil || !isHTTPNamedType(obj.Type(), "ServeMux") {
		return nil
	}
	last, ok := body.List[len(body.List)-1].(*ast.ExprStmt)
	if !ok {
		return nil
	}
	call, ok := ast.Unparen(last.X).(*ast.CallExpr)
	if !ok || len(call.Args) != 2 {
		return nil
	}
	sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	if !ok {
		return nil
	}
	receiver, ok := ast.Unparen(sel.X).(*ast.Ident)
	if !ok || info.Uses[receiver] != obj {
		return nil
	}
	method := typeutil.StaticCallee(info, call)
	if method == nil || (method.FullName() != "(*net/http.ServeMux).Handle" && method.FullName() != "(*net/http.ServeMux).HandleFunc") {
		return nil
	}
	if pattern := info.Types[call.Args[0]].Value; pattern == nil || pattern.Kind() != constant.String {
		return nil
	}
	cb := ast.Unparen(call.Args[1])
	if conv, ok := cb.(*ast.CallExpr); ok && len(conv.Args) == 1 && info.Types[conv.Fun].IsType() && isHTTPNamedType(info.TypeOf(conv), "HandlerFunc") {
		cb = ast.Unparen(conv.Args[0])
	} else if method.Name() == "Handle" {
		return nil // The general Handler interface can contain application-defined behavior.
	}
	switch x := cb.(type) {
	case *ast.FuncLit:
		return call
	case *ast.Ident:
		if _, ok := info.Uses[x].(*types.Func); ok {
			return call
		}
	case *ast.SelectorExpr:
		if _, ok := info.Uses[x.Sel].(*types.Func); ok && info.Selections[x] == nil {
			return call // package-qualified function, no receiver evaluation
		}
	}
	return nil
}

func isHTTPNamedType(t types.Type, name string) bool {
	n, ok := types.Unalias(t).(*types.Named)
	return ok && n.Obj().Pkg() != nil && n.Obj().Pkg().Path() == "net/http" && n.Obj().Name() == name
}
