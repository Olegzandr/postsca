package handlers

import (
	"go/ast"
	"go/token"
	"go/types"

	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
	"golang.org/x/tools/go/types/typeutil"
)

// Local provenance only: the argument is the host part of the authority
// parameter on success, or that parameter unchanged if splitting failed.
type hostAuthority struct {
	Parameter          int                 `json:"parameter"`
	Evidence           []protocol.Evidence `json:"evidence"`
	RequestHostCallers []requestHostCaller `json:"request_host_callers,omitempty"`
}

func localAuthoritySource(s *program.Session, fn propertyFunction, call *ast.CallExpr, host types.Object, site protocol.Evidence) *hostAuthority {
	if host == nil {
		return nil
	}
	info := fn.pkg.TypesInfo
	body := fn.decl.Body.List
	for i, stmt := range body {
		// All supported sites occur on the function's top-level path. An if
		// initializer also executes on this path, before its condition.
		consumer := stmt
		if guard, ok := stmt.(*ast.IfStmt); ok {
			consumer = guard.Init
		}
		if hostStatementCall(consumer) != call {
			continue
		}
		for j := 0; j+1 < i; j++ {
			assign, ok := body[j].(*ast.AssignStmt)
			if !ok || assign.Tok != token.DEFINE || len(assign.Lhs) != 3 || len(assign.Rhs) != 1 {
				continue
			}
			id, ok := assign.Lhs[0].(*ast.Ident)
			if !ok || info.Defs[id] != host {
				continue
			}
			split, ok := ast.Unparen(assign.Rhs[0]).(*ast.CallExpr)
			if !ok || len(split.Args) != 1 {
				continue
			}
			callee := typeutil.StaticCallee(info, split)
			if callee == nil || callee.Pkg() == nil || callee.Pkg().Path() != "net" ||
				callee != callee.Pkg().Scope().Lookup("SplitHostPort") {
				continue
			}
			param := hostParameter(fn, split.Args[0], call)
			guard, ok := body[j+1].(*ast.IfStmt)
			if param == nil || !ok {
				continue
			}
			fallback := splitFailureAssignment(info, guard, assign, split.Args[0], host)
			if fallback == nil || !hostVariableUnchanged(fn, host, fallback.End(), call) || hasHostGoto(fn.decl.Body) {
				continue
			}
			first, valid := hostPoint(s, fn, split.Lparen, "Standard library host/port split of the authority parameter")
			second, found := hostPoint(s, fn, fallback.TokPos, "On split error the same authority supplies the conversion argument")
			if valid && found && authorityPointsOrdered(first, second) && authorityPointsOrdered(second, site) {
				return &hostAuthority{Parameter: *param, Evidence: []protocol.Evidence{first, second}}
			}
		}
		break
	}
	return nil
}

// Require the same error result and an unconditional assignment on its
// non-nil branch. Port defaults in this block cannot alter the chosen host.
func splitFailureAssignment(info *types.Info, guard *ast.IfStmt, split *ast.AssignStmt, authority ast.Expr, host types.Object) *ast.AssignStmt {
	test, ok := ast.Unparen(guard.Cond).(*ast.BinaryExpr)
	errID, ordinary := split.Lhs[2].(*ast.Ident)
	if !ok || !ordinary || info.Defs[errID] == nil || guard.Init != nil || guard.Else != nil || test.Op != token.NEQ {
		return nil
	}
	errSlot := info.Defs[errID]
	left, right := hostIdent(info, test.X), hostIdent(info, test.Y)
	nilObj := types.Universe.Lookup("nil")
	if !(left == errSlot && right == nilObj || right == errSlot && left == nilObj) {
		return nil
	}
	source, port := hostIdent(info, authority), hostIdent(info, split.Lhs[1])
	var fallback *ast.AssignStmt
	for _, stmt := range guard.Body.List {
		write, ok := stmt.(*ast.AssignStmt)
		if !ok || write.Tok != token.ASSIGN || len(write.Lhs) != 1 || len(write.Rhs) != 1 {
			return nil
		}
		target := hostIdent(info, write.Lhs[0])
		switch {
		case target == host && fallback == nil && hostIdent(info, write.Rhs[0]) == source:
			fallback = write
		case target != nil && target == port && info.Types[write.Rhs[0]].Value != nil:
		default:
			return nil
		}
	}
	return fallback
}

// A backward jump could re-enter the consumer with a later assignment.
func hasHostGoto(body *ast.BlockStmt) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if _, closure := n.(*ast.FuncLit); closure {
			return false
		}
		if branch, ok := n.(*ast.BranchStmt); ok && branch.Tok == token.GOTO {
			found = true
		}
		return !found
	})
	return found
}

func authorityPointsOrdered(a, b protocol.Evidence) bool {
	return a.File == b.File && a.SHA256 == b.SHA256 && a.Function == b.Function &&
		(a.Line < b.Line || a.Line == b.Line && a.Column < b.Column)
}
