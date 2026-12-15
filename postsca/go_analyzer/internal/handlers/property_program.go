package handlers

import (
	"go/ast"
	"go/types"

	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/types/typeutil"
)

type propertyFunction struct {
	pkg  *packages.Package
	fn   *types.Func
	decl *ast.FuncDecl
}

func propertyFunctions(closure map[string]*packages.Package) map[*types.Func]propertyFunction {
	defs := map[*types.Func]propertyFunction{}
	for _, pkg := range closure {
		if pkg.Module == nil || !pkg.Module.Main || pkg.TypesInfo == nil {
			continue
		}
		for _, file := range pkg.Syntax {
			for _, decl := range file.Decls {
				f, ok := decl.(*ast.FuncDecl)
				if !ok || f.Body == nil {
					continue
				}
				if fn, ok := pkg.TypesInfo.Defs[f.Name].(*types.Func); ok {
					defs[fn] = propertyFunction{pkg, fn, f}
				}
			}
		}
	}
	return defs
}

func propertyMain(roots []*packages.Package, defs map[*types.Func]propertyFunction) (propertyFunction, bool) {
	var main propertyFunction
	for _, pkg := range roots {
		if pkg.Name != "main" || pkg.Types == nil {
			continue
		}
		fn, _ := pkg.Types.Scope().Lookup("main").(*types.Func)
		if f, ok := defs[fn]; ok {
			if main.fn != nil {
				return propertyFunction{}, false
			}
			main = f
		}
	}
	return main, main.fn != nil
}

func uniquePropertyCall(roots []*packages.Package, target *types.Func) (propertyFunction, *ast.CallExpr, bool) {
	var caller propertyFunction
	var site *ast.CallExpr
	count := 0
	for _, pkg := range roots {
		if pkg.Module == nil || !pkg.Module.Main || pkg.TypesInfo == nil {
			continue
		}
		for _, file := range pkg.Syntax {
			for _, d := range file.Decls {
				f, ok := d.(*ast.FuncDecl)
				if !ok || f.Body == nil {
					continue
				}
				ast.Inspect(f.Body, func(n ast.Node) bool {
					c, ok := n.(*ast.CallExpr)
					if !ok {
						return true
					}
					if fn := typeutil.StaticCallee(pkg.TypesInfo, c); fn != nil && fn.Origin() == target {
						count++
						site = c
						caller = propertyFunction{pkg, pkg.TypesInfo.Defs[f.Name].(*types.Func), f}
					}
					return true
				})
				if count > 1 {
					return propertyFunction{}, nil, false
				}
			}
		}
	}
	return caller, site, site != nil
}
