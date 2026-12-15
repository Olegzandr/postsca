package joint

import (
	"fmt"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"maps"
)

// A fresh storage object has an identity independent of the variable that
// currently points to it. Allocations encountered inside loops are unsupported.
type instance struct {
	id       string
	fields   map[string]bool
	zeroSize bool
}

type value struct {
	object          *instance
	isBool, boolean bool
}

func (m *machine) fresh(pos token.Pos, typ types.Type) *instance {
	p := m.pkg.Fset.PositionFor(pos, false)
	return &instance{id: fmt.Sprintf("%s:%d:%d", p.Filename, p.Line, p.Column),
		fields: map[string]bool{}, zeroSize: m.pkg.TypesSizes.Sizeof(typ) == 0}
}

func (m *machine) eval(expr ast.Expr) value {
	info := m.pkg.TypesInfo
	if tv := info.Types[expr]; tv.Value != nil && tv.Value.Kind() == constant.Bool {
		return value{isBool: true, boolean: constant.BoolVal(tv.Value)}
	}
	switch e := ast.Unparen(expr).(type) {
	case *ast.Ident:
		v, _ := info.ObjectOf(e).(*types.Var)
		if bound, ok := m.locals[v]; ok {
			return bound
		}
	case *ast.SelectorExpr:
		obj, field, ok := m.field(e)
		if ok {
			flag := obj.fields[field]
			m.note(m.pkg, e.Sel.Pos(), fmt.Sprintf("Read object %s, field %s = %t", obj.id, field, flag))
			return value{isBool: true, boolean: flag}
		}
	case *ast.UnaryExpr:
		if e.Op == token.NOT {
			v := m.eval(e.X)
			if v.isBool {
				v.boolean = !v.boolean
				return v
			}
		}
		if e.Op == token.AND {
			switch x := ast.Unparen(e.X).(type) {
			case *ast.CompositeLit:
				return m.literal(x)
			case *ast.Ident:
				if _, ok := info.TypeOf(x).Underlying().(*types.Struct); ok {
					return m.eval(x)
				}
			}
		}
	case *ast.CompositeLit:
		return m.literal(e)
	case *ast.CallExpr:
		if id, ok := ast.Unparen(e.Fun).(*ast.Ident); ok && info.ObjectOf(id) == types.Universe.Lookup("new") && len(e.Args) == 1 {
			if t := info.TypeOf(e.Args[0]); info.Types[e.Args[0]].IsType() {
				if _, ok := t.Underlying().(*types.Struct); ok {
					obj := m.fresh(e.Lparen, t)
					m.note(m.pkg, e.Lparen, "new allocates local object "+obj.id)
					return value{object: obj}
				}
			}
		}
		if _, ok := info.TypeOf(e).Underlying().(*types.Pointer); ok {
			m.unknown(e.Lparen, "joint_receiver_unknown", "The pointer returned by this call has unverified identity and the call may change local state")
			return value{}
		}
	}
	if m.stop == nil {
		m.unknown(expr.Pos(), "joint_value_unknown", "Value or side effect outside the modeled local pointers and booleans")
	}
	return value{}
}

func (m *machine) literal(lit *ast.CompositeLit) value {
	typ := m.pkg.TypesInfo.TypeOf(lit)
	s, ok := typ.Underlying().(*types.Struct)
	if !ok {
		m.unknown(lit.Pos(), "joint_value_unknown", "Only local struct literals are modeled")
		return value{}
	}
	obj := m.fresh(lit.Pos(), typ)
	m.note(m.pkg, lit.Pos(), "Struct literal creates object "+obj.id)
	for _, element := range lit.Elts {
		kv, ok := element.(*ast.KeyValueExpr)
		if !ok {
			m.unknown(element.Pos(), "joint_value_unknown", "Unkeyed initializer outside the field model")
			return value{}
		}
		field, ok := kv.Key.(*ast.Ident)
		if !ok {
			m.unknown(kv.Pos(), "joint_value_unknown", "Unknown struct literal field")
			return value{}
		}
		var supported bool
		for f := range s.Fields() {
			b, ok := f.Type().Underlying().(*types.Basic)
			if f.Name() == field.Name && ok && b.Info()&types.IsBoolean != 0 {
				supported = true
				break
			}
		}
		if !supported {
			m.unknown(kv.Pos(), "joint_value_unknown", "Only boolean field initializers are modeled")
			return value{}
		}
		v := m.eval(kv.Value)
		if !v.isBool {
			return value{}
		}
		obj.fields[field.Name] = v.boolean
		m.note(m.pkg, field.Pos(), fmt.Sprintf("Initialize object %s, field %s = %t", obj.id, field.Name, v.boolean))
	}
	return value{object: obj}
}

func (m *machine) field(e *ast.SelectorExpr) (*instance, string, bool) {
	sel := m.pkg.TypesInfo.Selections[e]
	id, ok := ast.Unparen(e.X).(*ast.Ident)
	if !ok || sel == nil || sel.Kind() != types.FieldVal || len(sel.Index()) != 1 {
		return nil, "", false
	}
	basic, ok := sel.Type().Underlying().(*types.Basic)
	if !ok || basic.Info()&types.IsBoolean == 0 {
		return nil, "", false
	}
	local, _ := m.pkg.TypesInfo.ObjectOf(id).(*types.Var)
	obj := m.locals[local].object
	return obj, sel.Obj().Name(), obj != nil
}

func (m *machine) store(id *ast.Ident, v value) {
	if id.Name == "_" {
		return
	}
	local, _ := m.pkg.TypesInfo.ObjectOf(id).(*types.Var)
	if local == nil || local.Parent() == m.pkg.Types.Scope() {
		m.unknown(id.Pos(), "joint_value_unknown", "Only local variable assignments are modeled")
		return
	}
	if v.object != nil {
		if _, ok := local.Type().Underlying().(*types.Struct); ok {
			// Struct assignment copies fields into the variable's own storage.
			dest := m.locals[local].object
			if dest == nil {
				dest = m.fresh(local.Pos(), local.Type())
			}
			dest.fields = maps.Clone(v.object.fields)
			v.object = dest
		} else if _, ok := local.Type().Underlying().(*types.Pointer); !ok {
			m.unknown(id.Pos(), "joint_value_unknown", "Receiver stored via an unsupported type")
			return
		}
		m.note(m.pkg, id.Pos(), fmt.Sprintf("Local %s refers to object %s", id.Name, v.object.id))
	} else if v.isBool {
		m.note(m.pkg, id.Pos(), fmt.Sprintf("Local %s = %t", id.Name, v.boolean))
	}
	m.locals[local] = v
}

func (m *machine) assign(s *ast.AssignStmt) {
	if len(s.Lhs) != 1 || len(s.Rhs) != 1 || s.Tok != token.DEFINE && s.Tok != token.ASSIGN {
		m.unknown(s.Pos(), "joint_statement_unknown", "Only single assignments are modeled")
		return
	}
	v := m.eval(s.Rhs[0])
	if m.stop != nil {
		return
	}
	switch left := s.Lhs[0].(type) {
	case *ast.Ident:
		m.store(left, v)
		return
	case *ast.SelectorExpr:
		if obj, name, ok := m.field(left); ok && v.isBool {
			obj.fields[name] = v.boolean
			m.note(m.pkg, left.Sel.Pos(), fmt.Sprintf("Write object %s, field %s = %t", obj.id, name, v.boolean))
			return
		}
	}
	m.unknown(s.Pos(), "joint_statement_unknown", "Assignment target or field update is outside the local state model")
}

func (m *machine) declare(s *ast.DeclStmt) {
	decl, ok := s.Decl.(*ast.GenDecl)
	if !ok || decl.Tok != token.VAR {
		m.unknown(s.Pos(), "joint_statement_unknown", "Only local var declarations are modeled")
		return
	}
	for _, spec := range decl.Specs {
		v := spec.(*ast.ValueSpec)
		if len(v.Names) != 1 || len(v.Values) > 1 {
			m.unknown(v.Pos(), "joint_statement_unknown", "Only single-variable declarations are modeled")
			return
		}
		id := v.Names[0]
		local, _ := m.pkg.TypesInfo.ObjectOf(id).(*types.Var)
		if local == nil {
			m.unknown(id.Pos(), "joint_value_unknown", "Unresolved local variable")
			return
		}
		var result value
		if len(v.Values) == 1 {
			result = m.eval(v.Values[0])
			if m.stop != nil {
				return
			}
		} else {
			switch t := local.Type().Underlying().(type) {
			case *types.Struct:
				result.object = m.fresh(id.Pos(), local.Type())
			case *types.Pointer:
				// A nil pointer cannot establish a receiver instance.
			case *types.Basic:
				if t.Info()&types.IsBoolean == 0 {
					m.unknown(id.Pos(), "joint_value_unknown", "Only boolean scalar locals are modeled")
					return
				}
				result.isBool = true
			default:
				m.unknown(id.Pos(), "joint_value_unknown", "Unmodeled local variable type")
				return
			}
		}
		m.store(id, result)
	}
}
