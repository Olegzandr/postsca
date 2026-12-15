package handlers

import (
	"context"
	"go/ast"
	"go/token"
	"go/types"

	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/types/typeutil"
)

// Follow referenced dependency bodies only. A call in an unused wrapper cannot
// supply positive evidence merely because its package is in the import graph.
// This walk does not evaluate guards or model dynamic dispatch. Its results are
// syntactic call sites, never evidence of reachability or an absence proof.
type dependencyCalls struct {
	packages map[string]*packages.Package
	initial  map[*packages.Package]bool
	bodies   map[*packages.Package]map[*types.Func]*ast.BlockStmt
	seen     map[*types.Func]bool
	pending  []*types.Func
}

func newDependencyCalls(roots []*packages.Package, all map[string]*packages.Package) *dependencyCalls {
	initial := make(map[*packages.Package]bool, len(roots))
	for _, pkg := range roots {
		initial[pkg] = true
	}
	return &dependencyCalls{packages: all, initial: initial, bodies: map[*packages.Package]map[*types.Func]*ast.BlockStmt{},
		seen: map[*types.Func]bool{}}
}

func (walk *dependencyCalls) enqueue(fn *types.Func) {
	if fn == nil || fn.Pkg() == nil || interfaceDispatch(fn) {
		return
	}
	fn = fn.Origin()
	pkg := walk.packages[fn.Pkg().Path()]
	if pkg == nil || pkg.Module == nil || pkg.TypesInfo == nil || walk.initial[pkg] || walk.seen[fn] {
		return
	}
	walk.seen[fn] = true
	walk.pending = append(walk.pending, fn)
}

func (walk *dependencyCalls) body(pkg *packages.Package, fn *types.Func) *ast.BlockStmt {
	bodies := walk.bodies[pkg]
	if bodies == nil {
		bodies = map[*types.Func]*ast.BlockStmt{}
		for _, file := range pkg.Syntax {
			for _, decl := range file.Decls {
				if f, ok := decl.(*ast.FuncDecl); ok && f.Body != nil {
					if symbol, ok := pkg.TypesInfo.Defs[f.Name].(*types.Func); ok {
						bodies[symbol] = f.Body
					}
				}
			}
		}
		walk.bodies[pkg] = bodies
	}
	return bodies[fn]
}

// A local function value may be called by name from an installed callback.
// Only follow one unambiguous literal initializer in this lexical function.
func localCallbackValues(info *types.Info, body *ast.BlockStmt) map[*types.Var]*ast.FuncLit {
	values := map[*types.Var]*ast.FuncLit{}
	ambiguous := map[*types.Var]bool{}
	ast.Inspect(body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.AssignStmt:
			for i, lhs := range n.Lhs {
				id, ok := lhs.(*ast.Ident)
				if !ok {
					continue
				}
				v, _ := info.ObjectOf(id).(*types.Var)
				if v == nil {
					continue
				}
				if n.Tok == token.DEFINE && info.Defs[id] == v && len(n.Lhs) == len(n.Rhs) {
					if f, ok := ast.Unparen(n.Rhs[i]).(*ast.FuncLit); ok {
						values[v] = f
					}
				} else {
					ambiguous[v] = true
				}
			}
		case *ast.UnaryExpr:
			if id, ok := ast.Unparen(n.X).(*ast.Ident); ok && n.Op == token.AND {
				if v, ok := info.ObjectOf(id).(*types.Var); ok {
					ambiguous[v] = true
				}
			}
		case *ast.RangeStmt:
			for _, expr := range []ast.Expr{n.Key, n.Value} {
				if id, ok := expr.(*ast.Ident); ok && n.Tok == token.ASSIGN {
					if v, ok := info.ObjectOf(id).(*types.Var); ok {
						ambiguous[v] = true
					}
				}
			}
		}
		return true
	})
	for v := range ambiguous {
		delete(values, v)
	}
	return values
}

// net/http invokes functions registered in this exported protocol hook. Its
// body is a referenced callback for the 'present' query regardless of which
// protocol will be negotiated. An unrelated struct or map is insufficient.
func httpProtocolCallback(info *types.Info, expr ast.Expr) bool {
	entry, ok := ast.Unparen(expr).(*ast.IndexExpr)
	if !ok {
		return false
	}
	field, ok := ast.Unparen(entry.X).(*ast.SelectorExpr)
	if !ok || field.Sel.Name != "TLSNextProto" {
		return false
	}
	t := types.Unalias(info.TypeOf(field.X))
	if ptr, ok := t.(*types.Pointer); ok {
		t = types.Unalias(ptr.Elem())
	}
	owner, ok := t.(*types.Named)
	return ok && owner.Obj().Pkg() != nil && owner.Obj().Pkg().Path() == "net/http" && owner.Obj().Name() == "Transport"
}

func referencedCalls(info *types.Info, body *ast.BlockStmt, visit func(*ast.CallExpr)) {
	var values map[*types.Var]*ast.FuncLit
	resolve := func(expr ast.Expr) *ast.FuncLit {
		switch fn := ast.Unparen(expr).(type) {
		case *ast.FuncLit:
			return fn
		case *ast.Ident:
			if v, ok := info.ObjectOf(fn).(*types.Var); ok {
				if values == nil {
					values = localCallbackValues(info, body)
				}
				return values[v]
			}
		}
		return nil
	}
	pending := []*ast.BlockStmt{body}
	seen := map[*ast.BlockStmt]bool{body: true}
	add := func(expr ast.Expr) {
		if f := resolve(expr); f != nil && !seen[f.Body] {
			seen[f.Body] = true
			pending = append(pending, f.Body)
		}
	}
	for i := 0; i < len(pending); i++ {
		ast.Inspect(pending[i], func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.FuncLit:
				return false
			case *ast.CallExpr:
				visit(n)
				add(n.Fun)
			case *ast.AssignStmt:
				if n.Tok == token.ASSIGN && len(n.Lhs) == len(n.Rhs) {
					for i, expr := range n.Lhs {
						if httpProtocolCallback(info, expr) {
							add(n.Rhs[i])
						}
					}
				}
			}
			return true
		})
	}
}

func (walk *dependencyCalls) find(ctx context.Context, session *program.Session, target *types.Func) ([]protocol.Evidence, error) {
	var sites []protocol.Evidence
	for i := 0; i < len(walk.pending); i++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		caller := walk.pending[i]
		pkg := walk.packages[caller.Pkg().Path()]
		body := walk.body(pkg, caller)
		if body == nil {
			continue
		}
		var err error
		referencedCalls(pkg.TypesInfo, body, func(call *ast.CallExpr) {
			if err != nil {
				return
			}
			fn := typeutil.StaticCallee(pkg.TypesInfo, call)
			walk.enqueue(fn)
			if fn != nil && fn.Origin() == target && !interfaceDispatch(fn) {
				var ev protocol.Evidence
				ev, err = session.Evidence(pkg.Fset, call.Lparen, "Typed call to "+target.FullName()+" in a referenced dependency function or callback; execution and argument values are not established")
				if err == nil {
					ev.Function = caller.FullName()
					sites = append(sites, ev)
				}
			}
		})
		if err != nil {
			return nil, err
		}
	}
	return sites, nil
}
