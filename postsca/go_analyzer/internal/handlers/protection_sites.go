package handlers

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"path/filepath"

	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
	"golang.org/x/tools/go/packages"
)

// A native site must name the parsed declaration and the unique call in the
// selected application. Recorders use module-relative physical coordinates.
type guardSite struct {
	caller   propertyFunction
	call     *ast.CallExpr
	sig      *types.Signature
	binding  protocol.Binding
	file     string
	evidence protocol.Evidence
}

func resolveGuardSite(session *program.Session, roots []*packages.Package, closure map[string]*packages.Package, b protocol.Binding, arg int) (guardSite, error) {
	var site guardSite
	sym := resolveOperationSymbol(closure[b.Package], b)
	if sym.fn == nil || sym.specialized || sym.openAlias || interfaceDispatch(sym.fn) {
		return site, fmt.Errorf("No direct ordinary declaration for %s", b.Symbol)
	}
	owner, reason := sym.declaringPackage(closure, b.Module)
	if reason != "" || owner.Module == nil || !owner.Module.Main {
		return site, fmt.Errorf("The symbol %s must belong to the selected application module", b.Symbol)
	}
	caller, call, unique := uniquePropertyCall(roots, sym.fn.Origin())
	sig := sym.fn.Signature()
	if !unique || sig.Variadic() || sig.TypeParams().Len() != 0 || sig.RecvTypeParams().Len() != 0 ||
		len(call.Args) != sig.Params().Len() || arg < 0 || arg >= len(call.Args) {
		return site, fmt.Errorf("A unique direct call with the selected argument is required for %s", b.Symbol)
	}
	t, ok := sig.Params().At(arg).Type().Underlying().(*types.Basic)
	if !ok || t.Kind() != types.String {
		return site, fmt.Errorf("The selected %s argument must be a string", b.Symbol)
	}
	fset := caller.pkg.Fset
	if caller.pkg.Module == nil || fset.PositionFor(call.Lparen, true) != fset.PositionFor(call.Lparen, false) {
		return site, fmt.Errorf("The native recorder needs an unambiguous physical call coordinate")
	}
	ev, err := session.Evidence(fset, call.Lparen, "Call selected by the profile in the finite native suite")
	if err != nil {
		return site, err
	}
	ev.Function = caller.fn.FullName()
	rel, err := filepath.Rel(caller.pkg.Module.Dir, ev.File)
	if err != nil {
		return site, err
	}
	return guardSite{caller, call, sig, b, filepath.ToSlash(rel), ev}, nil
}

// For a positive result the observed guard must control a returning arm before
// the target. Both arguments are the same immutable string parameter. Methods
// must use the same receiver variable. Fall back to a scoped observation if
// the program lies outside this small, typed control-flow shape.
func rejectingArm(guard, target guardSite, p *protocol.ProtectionCheck) (*ast.CallExpr, bool) {
	if guard.caller.fn != target.caller.fn || len(guard.caller.decl.Body.List) != 3 {
		return nil, false
	}
	info := guard.caller.pkg.TypesInfo
	varOf := func(e ast.Expr) *types.Var {
		id, ok := ast.Unparen(e).(*ast.Ident)
		if !ok {
			return nil
		}
		v, _ := info.ObjectOf(id).(*types.Var)
		return v
	}
	// A called function can rebind a package global. In this straight-line
	// shape it cannot rebind the caller's own string or receiver parameter.
	isParameter := func(v *types.Var) bool {
		if v == nil {
			return false
		}
		sig := guard.caller.fn.Signature()
		if sig.Recv() == v {
			return true
		}
		for i := 0; i < sig.Params().Len(); i++ {
			if sig.Params().At(i) == v {
				return true
			}
		}
		return false
	}
	arg := varOf(guard.call.Args[p.GuardArg])
	if !isParameter(arg) || arg != varOf(target.call.Args[p.ProtectedArg]) {
		return nil, false
	}
	if guard.sig.Recv() != nil || target.sig.Recv() != nil {
		g, gok := guard.call.Fun.(*ast.SelectorExpr)
		t, tok := target.call.Fun.(*ast.SelectorExpr)
		if !gok || !tok || !isParameter(varOf(g.X)) || varOf(g.X) != varOf(t.X) {
			return nil, false
		}
	}
	stmts := guard.caller.decl.Body.List
	a, ok := stmts[0].(*ast.AssignStmt)
	if !ok || a.Tok != token.DEFINE || len(a.Rhs) != 1 || a.Rhs[0] != guard.call || p.Result < 0 || p.Result >= len(a.Lhs) {
		return nil, false
	}
	result := varOf(a.Lhs[p.Result])
	if result == nil {
		return nil, false
	}
	branch, ok := stmts[1].(*ast.IfStmt)
	if !ok || branch.Init != nil || branch.Else != nil || len(branch.Body.List) != 2 {
		return nil, false
	}
	test := ast.Unparen(branch.Cond)
	rejectOn := true
	if neg, ok := test.(*ast.UnaryExpr); ok && neg.Op == token.NOT {
		test = neg.X
		rejectOn = false
	}
	if varOf(test) != result {
		return nil, false
	}
	pred := rejectOn == p.Expected
	if p.Predicate == "ne" {
		pred = !pred
	}
	if pred != p.RejectWhen {
		return nil, false
	}
	stmt, ok := branch.Body.List[0].(*ast.ExprStmt)
	if !ok {
		return nil, false
	}
	marker, ok := stmt.X.(*ast.CallExpr)
	if !ok {
		return nil, false
	}
	if _, ok := branch.Body.List[1].(*ast.ReturnStmt); !ok {
		return nil, false
	}
	final, ok := stmts[2].(*ast.ExprStmt)
	if !ok || final.X != target.call {
		return nil, false
	}
	return marker, true
}
