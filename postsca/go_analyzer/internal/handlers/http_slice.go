package handlers

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"go/version"
	"slices"
	"strconv"
)

// Two copies of a header see the same prefix. A second append via the old
// header could overwrite another view, depending on capacity; stop there.
type sliceHeader struct{ extended bool }

// Keep only the header facts of make([]byte, ...). A callee may mutate the
// underlying bytes; neither their contents nor request provenance are inferred.
type byteSliceAllocation struct{ length, capacity int64 }

func (m *httpPath) byteSliceBuiltin(f *httpFrame, call *ast.CallExpr) (httpValue, bool) {
	info := f.function.pkg.TypesInfo
	id, ok := ast.Unparen(call.Fun).(*ast.Ident)
	if !ok {
		return httpValue{}, false
	}
	fn, ok := info.ObjectOf(id).(*types.Builtin)
	if !ok {
		return httpValue{}, false
	}
	switch fn.Name() {
	case "make":
		t := info.TypeOf(call)
		if !isHTTPTextType(t) {
			return httpValue{}, false
		}
		if _, ok := t.Underlying().(*types.Slice); !ok {
			return httpValue{}, false
		}
		var shape byteSliceAllocation
		for i, arg := range call.Args[1:] {
			value := m.expression(f, arg)
			n, err := strconv.ParseInt(value.text, 10, 64)
			// Bound the modeled size independently of the analyzer host and
			// leave unusually large or nonrepresentable allocations unresolved.
			if value.kind != "integer" || err != nil || n < 0 || n > 1<<30 {
				return m.stop(f.function, arg.Pos(), "Byte slice allocation size is unknown, negative or outside the modeled range"), true
			}
			if i == 0 {
				shape.length = n
			}
			shape.capacity = n
		}
		if shape.capacity < shape.length {
			return m.stop(f.function, call.Pos(), "Byte slice capacity is smaller than its length"), true
		}
		m.chain = append(m.chain, m.location(f.function, call.Lparen, fmt.Sprintf("make creates a non-nil byte slice with length %d and capacity %d", shape.length, shape.capacity)))
		return httpValue{kind: "non_nil", allocation: &shape}, true
	case "len", "cap":
		if len(call.Args) != 1 || !isHTTPTextType(info.TypeOf(call.Args[0])) {
			return httpValue{}, false
		}
		if _, ok := info.TypeOf(call.Args[0]).Underlying().(*types.Slice); !ok {
			return httpValue{}, false
		}
		shape := m.expression(f, call.Args[0]).allocation
		if shape == nil {
			return httpValue{kind: "unknown"}, true
		}
		n := shape.length
		if fn.Name() == "cap" {
			n = shape.capacity
		}
		return httpValue{kind: "integer", text: strconv.FormatInt(n, 10)}, true
	}
	return httpValue{}, false
}

func trackedSlice(t types.Type) (*types.Slice, bool) {
	s, ok := t.Underlying().(*types.Slice)
	if !ok {
		return nil, false
	}
	switch elem := s.Elem().Underlying().(type) {
	case *types.Pointer, *types.Interface:
		return s, true
	case *types.Basic:
		// Keep the request-body model for byte sequences.
		return s, elem.Kind() != types.Uint8
	}
	return nil, false
}

func builtinAppend(info *types.Info, call *ast.CallExpr) bool {
	id, ok := ast.Unparen(call.Fun).(*ast.Ident)
	return ok && info.ObjectOf(id) == types.Universe.Lookup("append")
}

func (m *httpPath) initialSliceField(f *httpFrame, sel *ast.SelectorExpr, obj *httpObject) (httpValue, bool) {
	info := f.function.pkg.TypesInfo
	selection := info.Selections[sel]
	if selection == nil || len(selection.Index()) != 1 {
		return httpValue{}, false
	}
	field, ok := selection.Obj().(*types.Var)
	if !ok {
		return httpValue{}, false
	}
	if _, ok := trackedSlice(field.Type()); !ok {
		return httpValue{}, false
	}
	if obj.kind == "init_pointer" {
		if m.served || !m.session.UntouchedInitSlice(field) {
			return httpValue{}, false
		}
	} else if !obj.freshPointer {
		return httpValue{}, false
	}
	return httpValue{kind: "slice"}, true
}

func (m *httpPath) appendSlice(f *httpFrame, call *ast.CallExpr) httpValue {
	info := f.function.pkg.TypesInfo
	s, ok := trackedSlice(info.TypeOf(call))
	if !ok || call.Ellipsis.IsValid() || len(call.Args) < 1 {
		return m.stop(f.function, call.Pos(), "Unmodeled slice append")
	}
	v := m.expression(f, call.Args[0])
	if v.kind != "slice" {
		return m.stop(f.function, call.Pos(), "Append needs a known source slice")
	}
	if len(call.Args) == 1 {
		return v
	}
	items := slices.Clone(v.items)
	for _, arg := range call.Args[1:] {
		items = append(items, httpTypedValue(m.valueExpression(f, arg), s.Elem()))
		if m.blocked != "" || m.hit != nil {
			return httpValue{kind: "unknown"}
		}
	}
	if v.sliceHeader != nil {
		if v.sliceHeader.extended {
			return m.stop(f.function, call.Pos(), "An append through an aliased slice header may overwrite a previous view")
		}
		v.sliceHeader.extended = true
	}
	return httpValue{kind: "slice", items: items, sliceHeader: &sliceHeader{}}
}

// Model p.field = append(p.field, ...) with an exact pointer and field.
// Evaluate the assignment receiver before evaluating the right hand side.
func (m *httpPath) appendField(f *httpFrame, stmt *ast.AssignStmt) bool {
	if stmt.Tok != token.ASSIGN || len(stmt.Lhs) != 1 || len(stmt.Rhs) != 1 {
		return false
	}
	left, ok := ast.Unparen(stmt.Lhs[0]).(*ast.SelectorExpr)
	if !ok {
		return false
	}
	info := f.function.pkg.TypesInfo
	call, ok := ast.Unparen(stmt.Rhs[0]).(*ast.CallExpr)
	if !ok || !builtinAppend(info, call) || len(call.Args) == 0 {
		return false
	}
	right, ok := ast.Unparen(call.Args[0]).(*ast.SelectorExpr)
	dst := info.Selections[left]
	if !ok || dst == nil || len(dst.Index()) != 1 || info.Selections[right] == nil || dst.Obj() != info.Selections[right].Obj() {
		return false
	}
	id, ok := ast.Unparen(left.X).(*ast.Ident)
	if !ok || pointerSlot(info, right.X) != info.ObjectOf(id) {
		return false
	}
	if _, ok := types.Unalias(info.TypeOf(id)).(*types.Pointer); !ok {
		return false
	}
	base := m.expression(f, id)
	if base.object == nil || (!base.object.freshPointer && base.object.kind != "init_pointer") {
		return false
	}
	value := m.appendSlice(f, call)
	if m.blocked == "" && m.hit == nil && value.kind == "slice" {
		if base.object.fields == nil {
			base.object.fields = map[string]httpValue{}
		}
		base.object.fields[left.Sel.Name] = value
		point := m.location(f.function, call.Pos(), fmt.Sprintf("Append to %s.%s on %s: length %d", id.Name, left.Sel.Name, base.object.id, len(value.items)))
		m.chain = append(m.chain, point)
		if !m.served && len(m.startupEvidence) < 128 {
			m.startupEvidence = append(m.startupEvidence, point)
		}
	}
	return true
}

func (m *httpPath) rangeSlice(f *httpFrame, stmt *ast.RangeStmt) ([]httpValue, bool) {
	info := f.function.pkg.TypesInfo
	v := m.expression(f, stmt.X)
	if v.kind != "slice" {
		m.stop(f.function, stmt.Pos(), "Slice length or its elements at range entry are not established")
		return nil, false
	}
	// Since Go 1.22 a short declaration creates new cells per iteration.
	// Use the language version of this file, including its build constraint.
	fresh := false
	for file, ver := range info.FileVersions {
		if file.Pos() <= stmt.Pos() && stmt.Pos() < file.End() {
			fresh = stmt.Tok == token.DEFINE && version.Compare(ver, "go1.22") >= 0
			break
		}
	}
	for i, item := range v.items {
		if m.halted() {
			return nil, false
		}
		for j, lhs := range []ast.Expr{stmt.Key, stmt.Value} {
			if lhs == nil {
				continue
			}
			id, ok := lhs.(*ast.Ident)
			if !ok {
				m.stop(f.function, lhs.Pos(), "Range assignment requires local identifiers")
				return nil, false
			}
			if id.Name == "_" {
				continue
			}
			obj := info.ObjectOf(id)
			if obj == nil || obj.Parent() == f.function.pkg.Types.Scope() {
				m.stop(f.function, lhs.Pos(), "Range assignment target is not local")
				return nil, false
			}
			if fresh || stmt.Tok == token.DEFINE && i == 0 {
				f.env[obj] = &httpCell{}
			}
			value := item
			if j == 0 {
				value = httpValue{kind: "integer", text: strconv.Itoa(i)}
			}
			m.assign(f, lhs, m.copyStructValue(value, obj.Type()))
		}
		m.chain = append(m.chain, m.location(f.function, stmt.Pos(), fmt.Sprintf("Range iteration %d of %d in the selected slice", i+1, len(v.items))))
		if values, returned := m.statements(f, stmt.Body.List); returned {
			return values, true
		}
		f.continueLoop = false
	}
	return nil, false
}
