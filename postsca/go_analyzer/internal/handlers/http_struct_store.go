package handlers

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
)

// Copy plain struct values, preserving the identity of pointer fields.
// Framework objects such as the ServeMux have separate aliasing rules.
func (m *httpPath) copyStructValue(v httpValue, t types.Type) httpValue {
	if t == nil {
		return v
	}
	st, ok := t.Underlying().(*types.Struct)
	if !ok || v.object == nil || v.object.kind != "object" {
		return v
	}
	copy := m.newObject("object")
	for field := range st.Fields() {
		if item, ok := v.object.fields[field.Name()]; ok {
			copy.fields[field.Name()] = m.copyStructValue(item, field.Type())
		}
	}
	v.object = copy
	return v
}

func addressedStruct(v httpValue, t types.Type) bool {
	st, ok := t.Underlying().(*types.Struct)
	if !ok || v.object == nil || v.object.kind != "object" {
		return false
	}
	if v.object.freshPointer {
		return true
	}
	for field := range st.Fields() {
		if item, ok := v.object.fields[field.Name()]; ok && addressedStruct(item, field.Type()) {
			return true
		}
	}
	return false
}

func (m *httpPath) storeStructField(f *httpFrame, stmt *ast.AssignStmt) bool {
	if stmt.Tok != token.ASSIGN || len(stmt.Lhs) != 1 || len(stmt.Rhs) != 1 {
		return false
	}
	lhs, ok := ast.Unparen(stmt.Lhs[0]).(*ast.SelectorExpr)
	if !ok {
		return false
	}
	info := f.function.pkg.TypesInfo
	sel := info.Selections[lhs]
	if sel == nil || sel.Kind() != types.FieldVal || len(sel.Index()) != 1 {
		return false
	}
	field := sel.Obj().(*types.Var)
	if containsHTTPMuxValue(field.Type(), map[types.Type]bool{}) {
		return false
	}
	id, ok := ast.Unparen(lhs.X).(*ast.Ident)
	if !ok {
		return false
	}
	cell := f.env[info.ObjectOf(id)]
	if cell == nil {
		return false
	}
	_, pointer := info.TypeOf(id).Underlying().(*types.Pointer)
	obj := cell.value.object
	if obj == nil || obj.kind != "object" || pointer && !obj.freshPointer {
		return false
	}
	// A pointer LHS captures the pointer before evaluating the RHS. For a
	// value variable the destination remains in the variable's current slot.
	v := m.valueExpression(f, stmt.Rhs[0])
	if m.hit != nil || m.blocked != "" || m.terminal {
		return true
	}
	if !pointer {
		obj = cell.value.object
		if obj == nil || obj.kind != "object" {
			m.stop(f.function, lhs.Pos(), "Struct assignment destination is unresolved after evaluating its right-hand side")
			return true
		}
	}
	if addressedStruct(obj.fields[field.Name()], field.Type()) {
		m.stop(f.function, lhs.Pos(), "Replacing an addressed struct field requires preserving its storage")
		return true
	}
	obj.fields[field.Name()] = httpTypedValue(v, field.Type())
	point := m.location(f.function, lhs.Pos(), fmt.Sprintf("Stored field %s on struct instance %s", field.Name(), obj.id))
	m.chain = append(m.chain, point)
	if !m.served && len(m.startupEvidence) < 128 {
		m.startupEvidence = append(m.startupEvidence, point)
	}
	return true
}
