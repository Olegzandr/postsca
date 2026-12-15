package handlers

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"

	"golang.org/x/tools/go/packages"
)

// An index-only range over an array or array pointer does not evaluate its
// operand when len(operand) is constant. In particular, *p can be skipped
// even if p is nil. A nonconstant call or receive makes evaluation necessary.
func hasRangeEvaluation(info *types.Info, operand ast.Expr) bool {
	evaluated := false
	ast.Inspect(operand, func(node ast.Node) bool {
		expr, ok := node.(ast.Expr)
		if evaluated || !ok {
			return false
		}
		tv := info.Types[expr]
		if tv.IsType() || tv.Value != nil {
			return false
		}
		switch x := expr.(type) {
		case *ast.FuncLit:
			return false
		case *ast.UnaryExpr:
			evaluated = x.Op == token.ARROW
		case *ast.CallExpr:
			evaluated = !info.Types[x.Fun].IsType()
		}
		return !evaluated
	})
	return evaluated
}

func (s *reachSearch) rangeStatement(pkg *packages.Package, fn *types.Func, loop *ast.RangeStmt) bool {
	info := pkg.TypesInfo
	typ := info.TypeOf(loop.X).Underlying()
	pointer, pointerOperand := typ.(*types.Pointer)
	if pointerOperand {
		typ = pointer.Elem().Underlying()
	}
	array, arrayOperand := typ.(*types.Array)
	value := loop.Value
	if id, ok := value.(*ast.Ident); ok && id.Name == "_" {
		value = nil
	}
	if !arrayOperand || value != nil || hasRangeEvaluation(info, loop.X) {
		s.expression(pkg, fn, loop.X)
		if s.answer != nil {
			return false
		}
	}

	var nonempty bool
	switch {
	case arrayOperand:
		nonempty = array.Len() > 0
		if nonempty && pointerOperand && value != nil {
			s.stop(pkg, fn, loop.X.Pos(), "Reading range elements requires a non-nil array pointer on this path")
			return false
		}
	case info.Types[loop.X].Value != nil:
		bound := info.Types[loop.X].Value
		switch bound.Kind() {
		case constant.Int:
			nonempty = constant.Sign(bound) > 0
		case constant.String:
			nonempty = len(constant.StringVal(bound)) > 0
		}
	default:
		lit, literal := ast.Unparen(loop.X).(*ast.CompositeLit)
		_, slice := typ.(*types.Slice)
		if !literal || !slice {
			var finite bool
			switch t := typ.(type) {
			case *types.Slice, *types.Map:
				finite = true
			case *types.Basic:
				finite = t.Info()&(types.IsInteger|types.IsString) != 0
			}
			if finite {
				// A finite range with no body or writes can finish at any length.
				if len(loop.Body.List) == 0 && loop.Key == nil {
					return false
				}
				s.stop(pkg, fn, loop.X.Pos(), "The range operand's length or integer bound is unknown; entry into the loop body is unverified")
			} else {
				s.stop(pkg, fn, loop.X.Pos(), "This range requires an unverified iterator, channel delivery, or type constraint")
			}
			return false
		}
		nonempty = len(lit.Elts) > 0
	}
	if !nonempty {
		return false
	}
	for _, variable := range []ast.Expr{loop.Key, value} {
		if _, id := variable.(*ast.Ident); variable != nil && !id {
			s.stop(pkg, fn, variable.Pos(), "Assignment to this range variable may have unverified effects")
			return false
		}
	}
	// The admitted ranges terminate. All admitted statements are checked
	// independently of variable values: a verified fall-through holds on
	// each iteration, while an unconditional return exits on the first one.
	return s.statements(pkg, fn, loop.Body.List) == token.RETURN
}
