package handlers

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"strconv"

	"example.org/postsca-go-analyzer/internal/values"
	"golang.org/x/tools/go/types/typeutil"
)

func localCell(f objectFrame, id *ast.Ident) *objectCell {
	v, _ := f.pkg.TypesInfo.ObjectOf(id).(*types.Var)
	return f.vars[v]
}

func (p *objectPath) assign(f objectFrame, dst *objectCell, v objectValue, pos token.Pos) {
	if dst == nil || p.stopped() {
		return
	}
	dst.assign(v)
	detail := "Assign " + dst.id
	if v.pointer != nil {
		detail += " to the same object " + v.pointer.id
	}
	if v.plain.Kind == "struct" {
		detail += " by value (independent struct storage)"
	}
	p.note(f, pos, detail)
}

func (p *objectPath) execute(f objectFrame, list []ast.Stmt) (objectValue, bool) {
	for _, stmt := range list {
		if p.stopped() {
			break
		}
		if err := p.ctx.Err(); err != nil {
			p.err = err.Error()
			break
		}
		switch x := stmt.(type) {
		case *ast.EmptyStmt:
		case *ast.ExprStmt:
			p.eval(f, x.X)
		case *ast.AssignStmt:
			if len(x.Lhs) != 1 || len(x.Rhs) != 1 || (x.Tok != token.DEFINE && x.Tok != token.ASSIGN) {
				p.err = "Only single local assignments have an established update order"
				break
			}
			var dst *objectCell
			if id, ok := x.Lhs[0].(*ast.Ident); ok && id.Name == "_" {
				p.eval(f, x.Rhs[0])
				continue
			}
			if id, ok := x.Lhs[0].(*ast.Ident); ok && x.Tok == token.DEFINE {
				local, _ := f.pkg.TypesInfo.Defs[id].(*types.Var)
				dst = &objectCell{id: p.label(f, id.Pos()) + ":" + id.Name}
				f.vars[local] = dst
			} else {
				dst = p.lvalue(f, x.Lhs[0], true)
			}
			v := p.eval(f, x.Rhs[0])
			if dst == nil {
				p.err = "Cannot resolve the storage written before the profiled use"
				break
			}
			p.assign(f, dst, v, x.Lhs[0].Pos())
		case *ast.DeclStmt:
			d, ok := x.Decl.(*ast.GenDecl)
			if !ok || d.Tok != token.VAR && d.Tok != token.CONST && d.Tok != token.TYPE {
				p.err = "Unmodeled declaration before configuration use"
				break
			}
			if d.Tok != token.VAR {
				continue
			}
			for _, spec := range d.Specs {
				v := spec.(*ast.ValueSpec)
				if len(v.Names) != 1 || len(v.Values) > 1 {
					p.err = "Only single variable declarations are supported"
					break
				}
				id := v.Names[0]
				local := f.pkg.TypesInfo.Defs[id].(*types.Var)
				label := p.label(f, id.Pos()) + ":" + id.Name
				cell := &objectCell{id: label}
				f.vars[local] = cell
				if len(v.Values) == 0 {
					cell.value = fromGoValue(values.Zero(local.Type()), label)
					p.note(f, id.Pos(), "Create "+label+" with Go zero values")
				} else {
					p.assign(f, cell, p.eval(f, v.Values[0]), id.Pos())
				}
			}
		case *ast.ReturnStmt:
			if len(x.Results) == 0 {
				return objectValue{}, true
			}
			if len(x.Results) != 1 {
				p.err = "Multiple return values on the configuration path"
				break
			}
			return p.eval(f, x.Results[0]), true
		case *ast.BlockStmt:
			if v, returned := p.execute(f, x.List); returned {
				return v, true
			}
		case *ast.IfStmt:
			if x.Init != nil {
				p.execute(f, []ast.Stmt{x.Init})
			}
			guard := p.eval(f, x.Cond)
			if p.stopped() {
				break
			}
			take := guard.plain.Bool
			source := "established Boolean guard"
			if guard.plain.Kind != "bool" {
				if p.index == len(p.choices) {
					p.split = true
					break
				}
				take = p.choices[p.index]
				p.index++
				source = "conditional path at unresolved guard"
			}
			p.note(f, x.Cond.Pos(), fmt.Sprintf("%s = %t", source, take))
			var branch ast.Stmt = x.Else
			if take {
				branch = x.Body
			}
			if branch != nil {
				if v, returned := p.execute(f, []ast.Stmt{branch}); returned {
					return v, true
				}
			}
		default:
			p.err = fmt.Sprintf("Statement %T before the use is outside the configuration model", x)
		}
	}
	return objectValue{}, false
}

func elementSlot(base objectValue, k values.Value, create bool, id string) *objectCell {
	if base.store == nil || base.store.escaped != "" {
		return nil
	}
	key, ok := values.NewKey(k)
	if !ok {
		return nil
	}
	if base.plain.Kind == "map" {
		if base.store.entries == nil {
			return nil
		}
		if base.store.entries[key] == nil && create {
			if base.store.id != "" {
				id = base.store.id
			}
			label := id + "[" + key.Text + "]"
			base.store.entries[key] = &objectCell{id: label, value: fromGoValue(values.Zero(base.plain.ElemType), label)}
		}
		return base.store.entries[key]
	}
	if key.Kind != "int" {
		return nil
	}
	i, err := strconv.Atoi(key.Text)
	if err != nil || i < 0 || i >= len(base.store.items) {
		return nil
	}
	return base.store.items[i]
}

func (p *objectPath) lvalue(f objectFrame, expr ast.Expr, create bool) *objectCell {
	switch x := ast.Unparen(expr).(type) {
	case *ast.Ident:
		return localCell(f, x)
	case *ast.StarExpr:
		return p.eval(f, x.X).pointer
	case *ast.SelectorExpr:
		sel := f.pkg.TypesInfo.Selections[x]
		if sel != nil && sel.Kind() == types.FieldVal && len(sel.Index()) != 1 {
			p.err = "Promoted field access before the configuration use is unsupported"
			return nil
		}
		if sel == nil || sel.Kind() != types.FieldVal || len(sel.Index()) != 1 {
			return nil
		}
		base := p.eval(f, x.X)
		if base.pointer != nil {
			base = base.pointer.read()
		}
		return base.fields[x.Sel.Name]
	case *ast.IndexExpr:
		base := p.eval(f, x.X)
		return elementSlot(base, p.eval(f, x.Index).snapshot(), create, p.label(f, x.Pos()))
	}
	return nil
}

func (p *objectPath) eval(f objectFrame, expr ast.Expr) objectValue {
	if p.stopped() {
		return uncertainObject("Path evaluation stopped")
	}
	info := f.pkg.TypesInfo
	if cv := info.Types[expr].Value; cv != nil {
		return objectValue{plain: values.FromConstant(cv)}
	}
	switch x := ast.Unparen(expr).(type) {
	case *ast.Ident:
		if cell := localCell(f, x); cell != nil {
			return cell.read()
		}
		return uncertainObject("A nonlocal value has no established local state")
	case *ast.SelectorExpr:
		sel := info.Selections[x]
		if sel != nil && sel.Kind() == types.MethodVal {
			// A first-class method value can retain an addressable receiver.
			cell := p.receiverCell(f, x.X)
			if cell != nil {
				escapeObject(objectValue{pointer: cell}, "A saved method value may access this receiver")
			}
			return uncertainObject("Saved method value")
		}
		return p.lvalue(f, x, false).read()
	case *ast.IndexExpr, *ast.StarExpr:
		return p.lvalue(f, x, false).read()
	case *ast.UnaryExpr:
		if x.Op == token.AND {
			if lit, ok := ast.Unparen(x.X).(*ast.CompositeLit); ok {
				v := p.composite(f, lit)
				cell := &objectCell{id: p.label(f, x.Pos()), value: v}
				p.note(f, x.Pos(), "Allocate local object "+cell.id)
				return objectValue{pointer: cell}
			}
			cell := p.lvalue(f, x.X, false)
			if cell != nil {
				return objectValue{pointer: cell}
			}
			return uncertainObject("The address of the expression is unresolved")
		}
		v := p.eval(f, x.X)
		if x.Op == token.NOT && v.plain.Kind == "bool" {
			v.plain.Bool = !v.plain.Bool
			return v
		}
		return uncertainObject("Unmodeled unary expression")
	case *ast.BinaryExpr:
		left := p.eval(f, x.X)
		if x.Op == token.LAND || x.Op == token.LOR {
			if left.plain.Kind != "bool" {
				p.err = "Unresolved short-circuit evaluation before use"
				return objectValue{}
			}
			if x.Op == token.LAND && !left.plain.Bool || x.Op == token.LOR && left.plain.Bool {
				return left
			}
		}
		right := p.eval(f, x.Y)
		if x.Op == token.LAND || x.Op == token.LOR {
			return right
		}
		if x.Op == token.EQL || x.Op == token.NEQ {
			a, aok := values.NewKey(left.plain)
			b, bok := values.NewKey(right.plain)
			if aok && bok && a.Kind == b.Kind {
				return objectValue{plain: values.Value{Kind: "bool", Bool: (a == b) == (x.Op == token.EQL)}}
			}
		}
		return uncertainObject("This expression has no established configuration value")
	case *ast.CallExpr:
		return p.call(f, x)
	case *ast.CompositeLit:
		return p.composite(f, x)
	case *ast.FuncLit:
		// An unevaluated closure can later access any captured local. It
		// never proves a mutation, but its accesses are not modeled.
		ast.Inspect(x.Body, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok {
				cell := localCell(f, id)
				if cell != nil {
					escapeObject(objectValue{pointer: cell}, "An unmodeled closure captures this variable")
				}
			}
			return true
		})
		return uncertainObject("Closure invocation is outside the modeled direct calls")
	default:
		// Skipping an expression with nested calls could discard mutations.
		p.err = fmt.Sprintf("Cannot establish the effects of %T before use", x)
		return objectValue{}
	}
}

func (p *objectPath) composite(f objectFrame, lit *ast.CompositeLit) objectValue {
	t := f.pkg.TypesInfo.TypeOf(lit)
	id := p.label(f, lit.Pos())
	v := fromGoValue(values.Zero(t), id)
	if v.plain.Kind == "unknown" {
		p.err = v.plain.Reason
		return v
	}
	switch typ := t.Underlying().(type) {
	case *types.Struct:
		for i, e := range lit.Elts {
			name := ""
			value := e
			if kv, ok := e.(*ast.KeyValueExpr); ok {
				field, _ := kv.Key.(*ast.Ident)
				if field != nil {
					name = field.Name
				}
				value = kv.Value
			} else {
				name = typ.Field(i).Name()
			}
			slot := v.fields[name]
			if slot == nil {
				p.err = "Cannot resolve a struct initializer"
				return v
			}
			p.assign(f, slot, p.eval(f, value), value.Pos())
		}
	case *types.Map:
		v.store.entries = map[values.Key]*objectCell{}
		for _, e := range lit.Elts {
			kv := e.(*ast.KeyValueExpr)
			key := p.eval(f, kv.Key).snapshot()
			slot := elementSlot(v, key, true, id)
			val := p.eval(f, kv.Value)
			if slot == nil {
				p.err = "An unknown map key prevents establishing the initializer"
				return v
			}
			p.assign(f, slot, val, kv.Pos())
		}
	case *types.Slice, *types.Array:
		for i, e := range lit.Elts {
			if _, keyed := e.(*ast.KeyValueExpr); keyed {
				p.err = "Explicit array indices in an initializer are unsupported"
				return v
			}
			if v.plain.Kind == "slice" {
				v.store.items = append(v.store.items, &objectCell{id: fmt.Sprintf("%s[%d]", id, i)})
			}
			p.assign(f, v.store.items[i], p.eval(f, e), e.Pos())
		}
	default:
		p.err = "The object initializer has an unsupported type"
	}
	return v
}

func modeledBody(decl *ast.FuncDecl) bool {
	supported := true
	ast.Inspect(decl.Body, func(n ast.Node) bool {
		switch n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.EmptyStmt, *ast.BlockStmt, *ast.AssignStmt, *ast.DeclStmt, *ast.ExprStmt, *ast.ReturnStmt, *ast.IfStmt:
		case ast.Stmt:
			supported = false
			return false
		}
		return supported
	})
	return supported
}

func (p *objectPath) receiverCell(f objectFrame, expr ast.Expr) *objectCell {
	info := f.pkg.TypesInfo
	if _, ptr := info.TypeOf(expr).Underlying().(*types.Pointer); ptr {
		return p.eval(f, expr).pointer
	}
	if info.Types[expr].Addressable() {
		return p.lvalue(f, expr, false)
	}
	// A value receiver need not be addressable. Evaluating its expression
	// may call a constructor or other function with effects on the state.
	return &objectCell{id: p.label(f, expr.Pos()) + ":value-receiver", value: p.eval(f, expr)}
}

func (p *objectPath) call(f objectFrame, call *ast.CallExpr) objectValue {
	info := f.pkg.TypesInfo
	if id, ok := ast.Unparen(call.Fun).(*ast.Ident); ok {
		if b, ok := info.ObjectOf(id).(*types.Builtin); ok {
			switch b.Name() {
			case "new":
				label := p.label(f, call.Pos())
				cell := &objectCell{id: label}
				arg := call.Args[0]
				if info.Types[arg].IsType() {
					cell.value = fromGoValue(values.Zero(info.TypeOf(arg)), label)
				} else {
					cell.assign(p.eval(f, arg))
				}
				p.note(f, call.Lparen, "Allocate local object "+label)
				return objectValue{pointer: cell}
			case "make":
				v := fromGoValue(values.Zero(info.TypeOf(call)), p.label(f, call.Pos()))
				for _, arg := range call.Args[1:] {
					p.eval(f, arg)
				}
				if v.plain.Kind == "map" {
					v.store.entries = map[values.Key]*objectCell{}
					return v
				}
				return uncertainObject("Only map allocation is modeled for make")
			}
		}
	}
	fn := typeutil.StaticCallee(info, call)
	var receiver *objectCell
	var recv objectValue
	if selector, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr); ok {
		if sel := info.Selections[selector]; sel != nil {
			if sel.Kind() != types.MethodVal || len(sel.Index()) != 1 {
				p.err = "Promoted or indirect receiver path is unsupported"
				return objectValue{}
			}
			receiver = p.receiverCell(f, selector.X)
			if receiver != nil && fn != nil {
				if _, ptr := fn.Signature().Recv().Type().Underlying().(*types.Pointer); ptr {
					recv = objectValue{pointer: receiver}
				} else {
					copy := objectCell{id: receiver.id}
					copy.assign(receiver.read())
					recv = copy.read()
				}
			}
		}
	} else if _, simple := ast.Unparen(call.Fun).(*ast.Ident); !simple {
		p.eval(f, call.Fun)
	}
	args := make([]objectValue, len(call.Args))
	for i, e := range call.Args {
		arg := objectCell{id: p.label(f, e.Pos()) + ":argument"}
		arg.assign(p.eval(f, e))
		args[i] = arg.read()
	}
	if p.stopped() {
		return objectValue{}
	}
	if call == p.target {
		state := recv
		if recv.pointer != nil {
			state = recv.pointer.read()
		}
		p.observe(f, call, receiver, state, args)
		return objectValue{}
	}
	def, local := p.defs[fn]
	if !local || fn.Signature().Variadic() || len(args) != fn.Signature().Params().Len() ||
		fn.Signature().Recv() != nil && receiver == nil || fn.Signature().Results().Len() > 1 ||
		p.active[fn] || !modeledBody(def.decl) {
		why := "An opaque call may change storage reachable through its receiver or arguments"
		if receiver != nil {
			escapeObject(objectValue{pointer: receiver}, why)
		}
		for _, v := range args {
			escapeObject(v, why)
		}
		p.note(f, call.Lparen, why)
		return uncertainObject(why)
	}
	p.calls++
	if p.calls > 256 || len(p.active) > 32 {
		p.err = "Configuration call path exceeds the inspection bound"
		return objectValue{}
	}
	detail := "Inspect direct call " + fn.FullName() + " in its typed implementation"
	if receiver != nil {
		detail += " on receiver " + receiver.id
	}
	p.note(f, call.Lparen, detail)
	child := objectFrame{propertyFunction: def, vars: map[*types.Var]*objectCell{}, scope: p.label(f, call.Lparen)}
	if v := fn.Signature().Recv(); v != nil {
		child.vars[v] = &objectCell{id: receiver.id, value: recv}
	}
	for i, v := range args {
		param := fn.Signature().Params().At(i)
		child.vars[param] = &objectCell{id: child.scope + ":" + param.Name(), value: v}
	}
	p.active[fn] = true
	value, _ := p.execute(child, def.decl.Body.List)
	delete(p.active, fn)
	return value
}
