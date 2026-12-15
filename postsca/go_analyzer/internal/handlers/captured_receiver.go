package handlers

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"

	"example.org/postsca-go-analyzer/internal/protocol"
	"golang.org/x/tools/go/types/typeutil"
)

// Track a single local factory result up to a use in its builder or an
// immediately nested closure. Every reference to that variable is accounted
// for; a factory call site is an allocation recipe, not a runtime identity.
type receiverSetup struct {
	variable *types.Var
	origin   *ast.CallExpr
	updates  []*ast.CallExpr
	readers  []*ast.Ident
	capture  *ast.FuncLit
}

// These four methods in the hash-checked sanitize.go neither return the
// policy nor grant elements. Require the same declared receiver as the setter.
func auditedPolicyReader(fn, setter *types.Func) bool {
	return fn != nil && fn.Pkg() == setter.Pkg() && fn.Signature().Recv() != nil &&
		types.Identical(fn.Signature().Recv().Type(), setter.Signature().Recv().Type()) &&
		protocol.IsPolicyReader("(*Policy)."+fn.Name())
}

func capturedReceiver(caller propertyFunction, site *ast.CallExpr, factory, setter *types.Func) (receiverSetup, error) {
	var state receiverSetup
	info, body := caller.pkg.TypesInfo, caller.decl.Body
	selectCall, ok := site.Fun.(*ast.SelectorExpr)
	if !ok {
		return state, fmt.Errorf("use does not select a direct receiver")
	}
	recv, ok := selectCall.X.(*ast.Ident)
	if !ok {
		return state, fmt.Errorf("receiver at the selected call is not a local variable")
	}
	state.variable, _ = info.ObjectOf(recv).(*types.Var)
	var definition *ast.Ident
	for _, stmt := range body.List {
		assign, ok := stmt.(*ast.AssignStmt)
		if !ok || assign.Tok != token.DEFINE || len(assign.Lhs) != 1 || len(assign.Rhs) != 1 {
			continue
		}
		id, ok := assign.Lhs[0].(*ast.Ident)
		if !ok || state.variable == nil || info.Defs[id] != state.variable {
			continue
		}
		init, ok := assign.Rhs[0].(*ast.CallExpr)
		if !ok || typeutil.StaticCallee(info, init) != factory || len(init.Args) != 0 {
			continue
		}
		state.origin, definition = init, id
	}
	if state.origin == nil {
		return state, fmt.Errorf("no audited local factory call creates the selected receiver")
	}
	parents := map[ast.Node]ast.Node{}
	var stack []ast.Node
	ast.Inspect(body, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		if len(stack) > 0 {
			parents[n] = stack[len(stack)-1]
		}
		stack = append(stack, n)
		return true
	})
	cutoff := site.Pos()
	for n := parents[site]; n != nil; n = parents[n] {
		if lit, ok := n.(*ast.FuncLit); ok {
			if state.capture != nil {
				return state, fmt.Errorf("nested closure identity is unresolved")
			}
			state.capture, cutoff = lit, lit.Pos()
		}
	}
	if state.origin.Pos() >= cutoff {
		return state, fmt.Errorf("selected receiver origin does not precede its use or capture")
	}
	var issue error
	ast.Inspect(body, func(n ast.Node) bool {
		if issue != nil {
			return false
		}
		switch n.(type) {
		case *ast.BranchStmt, *ast.LabeledStmt:
			issue = fmt.Errorf("non-local control transfer in the receiver builder")
			return false
		}
		id, ok := n.(*ast.Ident)
		if !ok || id == definition || id == recv || info.ObjectOf(id) != state.variable {
			return true
		}
		selector, ok := parents[id].(*ast.SelectorExpr)
		if ok && selector.X == id {
			update, ok := parents[selector].(*ast.CallExpr)
			if ok && update.Fun == selector && auditedPolicyReader(typeutil.StaticCallee(info, update), setter) {
				state.readers = append(state.readers, selector.Sel)
				return true
			}
			if ok && update.Fun == selector && typeutil.StaticCallee(info, update) == setter {
				stmt, ok := parents[update].(*ast.ExprStmt)
				if ok && parents[stmt] == body && update.Pos() > state.origin.Pos() && update.Pos() < cutoff && !update.Ellipsis.IsValid() {
					state.updates = append(state.updates, update)
					return true
				}
				issue = fmt.Errorf("setter is conditional, deferred, variadic-spread, or outside the setup interval")
				return false
			}
		}
		issue = fmt.Errorf("receiver escapes, is reassigned or has another unmodeled use")
		return false
	})
	return state, issue
}
