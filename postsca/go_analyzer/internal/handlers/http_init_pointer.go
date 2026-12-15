package handlers

import (
	"go/ast"
	"go/token"
	"go/types"
	"strings"

	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/types/typeutil"
)

// At entry to main, imported init functions have returned normally. Recover
// the identity of a pointer stored there, independently of its field values.
func (m *httpPath) initPointer(v *types.Var) (httpValue, bool) {
	if v == nil || v.Pkg() == nil || v.Parent() != v.Pkg().Scope() {
		return httpValue{}, false
	}
	ptr, ok := types.Unalias(v.Type()).(*types.Pointer)
	if !ok {
		return httpValue{}, false
	}
	if _, ok := ptr.Elem().Underlying().(*types.Struct); !ok {
		return httpValue{}, false
	}
	if m.initPointers == nil {
		m.initPointers = make(map[*types.Var]httpValue)
	}
	if value, seen := m.initPointers[v]; seen {
		return value, value.object != nil
	}
	m.initPointers[v] = httpValue{}
	p := m.packages[v.Pkg().Path()]
	if p == nil || p.Module == nil || p.IllTyped || p.TypesInfo == nil || len(p.OtherFiles) > 0 {
		return httpValue{}, false
	}
	for _, file := range p.Syntax {
		for _, d := range file.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Recv != nil || fn.Name.Name != "init" || fn.Body == nil || len(fn.Body.List) == 0 {
				continue
			}
			// A first, unconditional assignment cannot be skipped by an
			// earlier return. Other writers anywhere in the build invalidate it.
			a, ok := fn.Body.List[0].(*ast.AssignStmt)
			if !ok || a.Tok != token.ASSIGN || len(a.Lhs) != 1 || len(a.Rhs) != 1 || pointerSlot(p.TypesInfo, a.Lhs[0]) != v {
				continue
			}
			if !m.stableInitSlot(p, v, a) {
				return httpValue{}, false
			}
			owner := &httpFunction{pkg: p, name: p.PkgPath + ".init"}
			allocator, pos := owner, a.Rhs[0].Pos()
			if !freshStructPointer(p.TypesInfo, a.Rhs[0]) {
				call, ok := ast.Unparen(a.Rhs[0]).(*ast.CallExpr)
				if !ok {
					return httpValue{}, false
				}
				target := typeutil.StaticCallee(p.TypesInfo, call)
				if target == nil {
					return httpValue{}, false
				}
				allocator = m.functions[target.Origin()]
				pos = constructorAllocation(allocator)
				if !pos.IsValid() {
					return httpValue{}, false
				}
			}
			value := httpValue{kind: "non_nil", object: &httpObject{kind: "init_pointer", id: "init:" + p.PkgPath + "." + v.Name()}}
			if call, ok := a.Rhs[0].(*ast.CallExpr); ok && allocator != owner {
				m.bindConstructorFlags(value.object, owner, call, allocator, pos)
			}
			value.steps = append(value.steps, m.location(allocator, pos, "Fresh struct allocation returned on normal completion"))
			value.steps = append(value.steps, m.location(owner, a.Pos(), "Unconditional initialization of "+v.String()+"; no other slot write or address escape found in this build"))
			m.initPointers[v] = value
			m.startupEvidence = append(m.startupEvidence, value.steps...)
			return value, true
		}
	}
	return httpValue{}, false
}

func pointerSlot(info *types.Info, expr ast.Expr) types.Object {
	switch x := ast.Unparen(expr).(type) {
	case *ast.Ident:
		return info.ObjectOf(x)
	case *ast.SelectorExpr:
		if info.Selections[x] == nil {
			return info.ObjectOf(x.Sel)
		}
	}
	return nil
}

func slotCanChange(info *types.Info, body ast.Node, slot types.Object, except *ast.AssignStmt) bool {
	changed := false
	ast.Inspect(body, func(n ast.Node) bool {
		if changed {
			return false
		}
		switch x := n.(type) {
		case *ast.AssignStmt:
			if x != except {
				for _, lhs := range x.Lhs {
					changed = changed || pointerSlot(info, lhs) == slot
				}
			}
		case *ast.RangeStmt:
			changed = pointerSlot(info, x.Key) == slot || pointerSlot(info, x.Value) == slot
		case *ast.UnaryExpr:
			changed = x.Op == token.AND && pointerSlot(info, x.X) == slot
		}
		return !changed
	})
	return changed
}

func (m *httpPath) stableInitSlot(owner *packages.Package, slot *types.Var, init *ast.AssignStmt) bool {
	return m.inspectGlobalSlot(owner, slot, func(info *types.Info, file *ast.File) bool {
		return slotCanChange(info, file, slot, init)
	})
}

func (m *httpPath) inspectGlobalSlot(owner *packages.Package, slot *types.Var, invalid func(*types.Info, *ast.File) bool) bool {
	fullName := owner.PkgPath + "." + slot.Name()
	for _, p := range m.packages {
		if p.IllTyped || p.TypesInfo == nil {
			return false
		}
		for _, file := range p.Syntax {
			for _, group := range file.Comments {
				for _, c := range group.List {
					if !strings.HasPrefix(c.Text, "//go:linkname ") && !strings.HasPrefix(c.Text, "//go:linkname\t") {
						continue
					}
					fields := strings.Fields(c.Text)
					if len(fields) >= 2 && fields[0] == "//go:linkname" &&
						((p == owner && fields[1] == slot.Name()) || (len(fields) == 3 && fields[2] == fullName)) {
						return false
					}
				}
			}
			if (p == owner || p.Imports[owner.PkgPath] != nil) && invalid(p.TypesInfo, file) {
				return false
			}
		}
	}
	return true
}

func freshStructPointer(info *types.Info, expr ast.Expr) bool {
	ptr, ok := types.Unalias(info.TypeOf(expr)).(*types.Pointer)
	if !ok {
		return false
	}
	if _, ok := ptr.Elem().Underlying().(*types.Struct); !ok {
		return false
	}
	switch x := ast.Unparen(expr).(type) {
	case *ast.UnaryExpr:
		_, literal := ast.Unparen(x.X).(*ast.CompositeLit)
		return x.Op == token.AND && literal
	case *ast.CallExpr:
		id, ok := ast.Unparen(x.Fun).(*ast.Ident)
		return ok && len(x.Args) == 1 && info.Types[x.Args[0]].IsType() && info.ObjectOf(id) == types.Universe.Lookup("new")
	}
	return false
}

func constructorAllocation(fn *httpFunction) token.Pos {
	if fn == nil || fn.body == nil || len(fn.body.List) == 0 {
		return token.NoPos
	}
	info := fn.pkg.TypesInfo
	stmts := fn.body.List
	ret, ok := stmts[len(stmts)-1].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return token.NoPos
	}
	if len(stmts) == 1 && freshStructPointer(info, ret.Results[0]) {
		return ret.Results[0].Pos()
	}
	a, ok := stmts[0].(*ast.AssignStmt)
	if !ok || a.Tok != token.DEFINE || len(a.Lhs) != 1 || len(a.Rhs) != 1 || !freshStructPointer(info, a.Rhs[0]) {
		return token.NoPos
	}
	local := pointerSlot(info, a.Lhs[0])
	if local == nil || pointerSlot(info, ret.Results[0]) != local || slotCanChange(info, fn.body, local, a) {
		return token.NoPos
	}
	for _, s := range stmts[1 : len(stmts)-1] {
		// Field initialization can change contents, but cannot select a
		// different returned pointer. Reject competing returns and defers.
		assign, ok := s.(*ast.AssignStmt)
		if !ok || assign.Tok != token.ASSIGN || len(assign.Lhs) != 1 {
			return token.NoPos
		}
		if _, ok := ast.Unparen(assign.Lhs[0]).(*ast.SelectorExpr); !ok {
			return token.NoPos
		}
	}
	return a.Rhs[0].Pos()
}
