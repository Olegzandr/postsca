package handlers

import (
	"go/ast"
	"go/token"
	"go/types"
	"slices"
)

func (m *httpPath) applicationGlobal(f *httpFrame, expr ast.Expr) (*types.Var, bool) {
	v, ok := pointerSlot(f.function.pkg.TypesInfo, expr).(*types.Var)
	if !ok || v.Pkg() == nil || v.Parent() != v.Pkg().Scope() {
		return nil, false
	}
	p := m.packages[v.Pkg().Path()]
	return v, p != nil && p.Module != nil && p.Module.Main
}

func (m *httpPath) storeStartupGlobal(f *httpFrame, lhs ast.Expr, slot *types.Var, v httpValue) bool {
	if m.served || m.mainFunction == nil || v.kind == "sql_pool" {
		return false
	}
	switch t := slot.Type().Underlying().(type) {
	case *types.Basic:
		if t.Kind() == types.UnsafePointer {
			return false
		}
	case *types.Pointer:
		if _, ok := t.Elem().Underlying().(*types.Struct); !ok {
			return false
		}
	default:
		return false
	}
	if m.startupGlobals == nil {
		m.startupGlobals = make(map[*types.Var]httpValue)
	}
	point := m.location(f.function, lhs.Pos(), "Assigned package variable "+slot.Pkg().Path()+"."+slot.Name()+" on this startup path")
	v = httpTypedValue(v, slot.Type())
	v.steps = append(slices.Clone(v.steps), point)
	m.startupGlobals[slot] = v
	if len(m.startupEvidence) < 128 {
		m.startupEvidence = append(m.startupEvidence, point)
	}
	return true
}

func (m *httpPath) readStartupGlobal(f *httpFrame, expr ast.Expr, slot *types.Var) (httpValue, bool) {
	value, found := m.startupGlobals[slot]
	if !found {
		return httpValue{}, false
	}
	// Only the sequential entry path is replayed. A request can run later or
	// concurrently, and an imported package may have other callers at startup.
	if m.served || m.mainFunction == nil || slot.Pkg() != m.mainFunction.pkg.Types {
		return m.stop(f.function, expr.Pos(), "The stored package value is not established in this execution scope"), true
	}
	pkg := m.mainFunction.pkg
	if len(pkg.OtherFiles) != 0 || !m.inspectGlobalSlot(pkg, slot, func(info *types.Info, file *ast.File) bool {
		escaped := false
		ast.Inspect(file, func(n ast.Node) bool {
			if x, ok := n.(*ast.UnaryExpr); ok && x.Op == token.AND && pointerSlot(info, x.X) == slot {
				escaped = true
			}
			return !escaped
		})
		return escaped
	}) {
		return m.stop(f.function, expr.Pos(), "Native code, an address escape or a linker alias prevents replaying the package value"), true
	}
	m.chain = append(m.chain, value.steps...)
	return value, true
}
