package handlers

import (
	"context"
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"math/big"
	"slices"

	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
	"example.org/postsca-go-analyzer/internal/values"
	"golang.org/x/tools/go/types/typeutil"
)

type ValueProperty struct{ Shapes bool }

func (h ValueProperty) Capabilities() []protocol.Capability {
	caps := protocol.PropertyCapabilities("data_property.local_value", "data_property")
	if h.Shapes {
		caps = append(caps, protocol.ShapeCapabilities()...)
	}
	return caps
}

type propertyFrame map[*types.Var]values.Value

type valueWalk struct {
	ctx     context.Context
	session *program.Session
	defs    map[*types.Func]propertyFunction
	target  *ast.CallExpr
	args    []values.Value
	found   bool
	reason  string
	err     error
	active  map[*types.Func]bool
	steps   int
}

func (h ValueProperty) Check(ctx context.Context, session *program.Session, req protocol.ConditionRequest) protocol.ConditionResponse {
	if p := req.Condition.Property; h.Shapes && p != nil && p.Operator == "matches_class" && p.Subject != nil && p.Subject.Kind == "argument" {
		return checkClassProperty(ctx, session, req)
	}
	roots, closure, err := session.Load(ctx)
	if err != nil {
		return protocol.Result(req, "ERROR", "package_load_error", err.Error())
	}
	unknown := func(why string, proof ...protocol.Evidence) protocol.ConditionResponse {
		return protocol.Result(req, "UNKNOWN", "property_value_unknown", why, proof...)
	}
	b := req.Condition.Binding
	path := b.Package
	if path == "" {
		path = b.Module
	}
	sym := resolveOperationSymbol(closure[path], b)
	if sym.fn == nil || sym.specialized || sym.openAlias || interfaceDispatch(sym.fn) {
		return unknown("The selected Go declaration is not uniquely resolved")
	}
	if _, reason := sym.declaringPackage(closure, b.Module); reason != "" {
		return unknown(reason)
	}
	caller, site, ok := uniquePropertyCall(roots, sym.fn.Origin())
	if !ok {
		return unknown("The inspected packages do not identify a single direct call site for this property")
	}
	w := valueWalk{ctx: ctx, session: session, defs: propertyFunctions(closure), target: site, active: map[*types.Func]bool{}}
	callEv := w.point(caller, site.Lparen, "Check the property at this direct call to "+sym.fn.FullName())
	w.run(caller, nil, values.Unknown("No caller receiver established"))
	if w.err != nil {
		return protocol.Result(req, "ERROR", "source_snapshot_missing", w.err.Error())
	}
	if !w.found {
		if w.reason == "" {
			w.reason = "This site was not reached in the modeled lexical prefix"
		}
		return unknown(w.reason, callEv)
	}
	p := req.Condition.Property
	receiver := values.Unknown("A data property must select a call argument")
	proof := []protocol.Evidence{callEv}
	for _, sel := range []*protocol.ValueSelector{p.Subject, p.Expected} {
		if sel != nil {
			v, e := values.Select(sel, w.args, receiver)
			if e == nil {
				proof = append(proof, v.Evidence...)
			}
		}
	}
	// A binding used as both sides of a comparison may share definitions.
	seen := map[protocol.Evidence]bool{}
	proof = slices.DeleteFunc(proof, func(e protocol.Evidence) bool {
		if seen[e] {
			return true
		}
		seen[e] = true
		return false
	})
	hit, err := values.Compare(p, w.args, receiver)
	if err != nil {
		return unknown(err.Error(), proof...)
	}
	status := "FALSE"
	if hit {
		status = "TRUE"
	}
	reason := fmt.Sprintf("At this call site the established %s value makes the selected %s comparison %s", p.Feature, p.Operator, status)
	return protocol.Result(req, status, "property_value_known", reason, proof...)
}

func (w *valueWalk) point(f propertyFunction, pos token.Pos, detail string) protocol.Evidence {
	p, err := w.session.Evidence(f.pkg.Fset, pos, detail)
	if err != nil {
		w.err = err
	}
	p.Function = f.fn.FullName()
	return p
}
func (w *valueWalk) track(v values.Value, f propertyFunction, pos token.Pos, detail string) values.Value {
	v.Evidence = append(slices.Clone(v.Evidence), w.point(f, pos, detail))
	return v
}
func (w *valueWalk) stop(reason string) values.Value {
	if w.reason == "" {
		w.reason = reason
	}
	return values.Unknown(reason)
}
func (w *valueWalk) finished() bool { return w.found || w.err != nil || w.reason != "" }

func (w *valueWalk) run(f propertyFunction, args []values.Value, recv values.Value) values.Value {
	if w.active[f.fn] || len(w.active) >= 32 {
		return w.stop("Recursive or excessively deep local function evaluation")
	}
	w.active[f.fn] = true
	defer delete(w.active, f.fn)
	frame := propertyFrame{}
	sign := f.fn.Signature()
	for i, v := range args {
		p := sign.Params().At(i)
		frame[p] = w.track(v.Clone(), f, p.Pos(), "Bind the parameter "+p.Name())
	}
	if p := sign.Recv(); p != nil {
		frame[p] = recv.Clone()
	}
	if sign.Results().Len() == 1 {
		p := sign.Results().At(0)
		if p.Name() != "" {
			frame[p] = values.Zero(p.Type())
		}
	}
	result, _ := w.statements(f, f.decl.Body.List, frame)
	return result
}

func (w *valueWalk) statements(f propertyFunction, list []ast.Stmt, frame propertyFrame) (values.Value, bool) {
	info := f.pkg.TypesInfo
	for _, stmt := range list {
		if w.finished() {
			break
		}
		w.steps++
		if err := w.ctx.Err(); err != nil {
			return w.stop(err.Error()), true
		}
		if w.steps > 4096 {
			return w.stop("The local value path exceeds the supported evaluation bound"), true
		}
		switch x := stmt.(type) {
		case *ast.EmptyStmt:
		case *ast.BlockStmt:
			if v, ret := w.statements(f, x.List, frame); ret {
				return v, true
			}
		case *ast.ExprStmt:
			w.eval(f, x.X, frame)
		case *ast.DeclStmt:
			g, ok := x.Decl.(*ast.GenDecl)
			if !ok {
				return w.stop("Unmodeled declaration on the path"), true
			}
			if g.Tok != token.VAR {
				continue
			}
			for _, entry := range g.Specs {
				v := entry.(*ast.ValueSpec)
				if len(v.Values) != 0 && len(v.Values) != len(v.Names) {
					return w.stop("Tuple-valued initializer on the path"), true
				}
				for i, name := range v.Names {
					if name.Name == "_" {
						if len(v.Values) > 0 {
							w.eval(f, v.Values[i], frame)
						}
						continue
					}
					obj := info.Defs[name].(*types.Var)
					val := values.Zero(obj.Type())
					if len(v.Values) > 0 {
						val = w.eval(f, v.Values[i], frame)
					}
					frame[obj] = w.track(val.Clone(), f, name.Pos(), "Define local "+name.Name)
				}
			}
		case *ast.AssignStmt:
			if len(x.Lhs) != 1 || len(x.Rhs) != 1 || x.Tok != token.ASSIGN && x.Tok != token.DEFINE {
				return w.stop("Only single direct assignments are modeled on this path"), true
			}
			// A complex assignment evaluates its left-side operands before the
			// right-hand call. Do not reorder potentially effectful evaluations.
			if _, simple := x.Lhs[0].(*ast.Ident); !simple && containsPropertyCall(x.Rhs[0]) {
				return w.stop("A call in a compound location assignment has unmodeled evaluation order"), true
			}
			v := w.eval(f, x.Rhs[0], frame)
			if !w.finished() {
				w.assign(f, x.Lhs[0], v, frame)
			}
		case *ast.IfStmt:
			if x.Init != nil {
				w.statements(f, []ast.Stmt{x.Init}, frame)
			}
			guard := w.eval(f, x.Cond, frame)
			if guard.Kind != "bool" {
				return w.stop("The branch reaching this value definition has no established Boolean guard"), true
			}
			next := x.Else
			if guard.Bool {
				next = x.Body
			}
			if next != nil {
				if v, ret := w.statements(f, []ast.Stmt{next}, frame); ret {
					return v, true
				}
			}
		case *ast.ReturnStmt:
			if len(x.Results) == 1 {
				return w.track(w.eval(f, x.Results[0], frame), f, x.Return, "Return the selected expression from "+f.fn.FullName()), true
			}
			if len(x.Results) == 0 && f.fn.Signature().Results().Len() == 1 {
				if v, ok := frame[f.fn.Signature().Results().At(0)]; ok {
					return w.track(v, f, x.Return, "Return the current named result"), true
				}
			}
			return values.Unknown("No single return value established"), true
		default:
			return w.stop(fmt.Sprintf("Statement %T is outside the supported local value path", stmt)), true
		}
	}
	return values.Unknown("No single local return value established"), false
}

func (w *valueWalk) assign(f propertyFunction, lhs ast.Expr, v values.Value, frame propertyFrame) {
	info := f.pkg.TypesInfo
	v = w.track(v.Clone(), f, lhs.Pos(), "Assignment of the local value")
	switch l := ast.Unparen(lhs).(type) {
	case *ast.Ident:
		if l.Name == "_" {
			return
		}
		obj, ok := info.ObjectOf(l).(*types.Var)
		if ok && obj.Parent() != f.pkg.Types.Scope() {
			frame[obj] = v
			return
		}
	case *ast.SelectorExpr:
		id, ok := ast.Unparen(l.X).(*ast.Ident)
		if ok {
			obj, _ := info.ObjectOf(id).(*types.Var)
			dst := frame[obj]
			if sel := info.Selections[l]; sel != nil && sel.Kind() == types.FieldVal && len(sel.Index()) == 1 && dst.Kind == "struct" {
				dst.Fields[l.Sel.Name] = v
				return
			}
		}
	case *ast.IndexExpr:
		dst, key := w.eval(f, l.X, frame), w.eval(f, l.Index, frame)
		if dst.Kind == "map" && dst.Entries != nil {
			if k, ok := values.NewKey(key); ok {
				dst.Entries[k] = v
				return
			}
		} else if (dst.Kind == "array" || dst.Kind == "slice") && key.Kind == "int" && key.Int.IsInt64() {
			if i := key.Int.Int64(); i >= 0 && i < int64(len(dst.Items)) {
				dst.Items[i] = v
				return
			}
		}
	}
	w.stop("A write through an unresolved location may change the selected value")
}

func (w *valueWalk) eval(f propertyFunction, expr ast.Expr, frame propertyFrame) values.Value {
	if w.finished() {
		return values.Unknown("Evaluation stopped")
	}
	info := f.pkg.TypesInfo
	if c := info.Types[expr].Value; c != nil {
		return w.track(values.FromConstant(c), f, expr.Pos(), "Go constant expression")
	}
	switch x := ast.Unparen(expr).(type) {
	case *ast.Ident:
		if obj, ok := info.ObjectOf(x).(*types.Var); ok {
			if v, found := frame[obj]; found {
				return v
			}
		}
	case *ast.CompositeLit:
		return w.literal(f, x, frame)
	case *ast.SelectorExpr:
		if s := info.Selections[x]; s != nil && s.Kind() == types.FieldVal && len(s.Index()) == 1 {
			return w.track(w.eval(f, x.X, frame).Member(x.Sel.Name), f, x.Sel.Pos(), "Read field "+x.Sel.Name)
		}
	case *ast.IndexExpr:
		return w.track(w.eval(f, x.X, frame).Element(w.eval(f, x.Index, frame)), f, x.Lbrack, "Read selected collection element")
	case *ast.UnaryExpr:
		v := w.eval(f, x.X, frame)
		switch {
		case x.Op == token.NOT && v.Kind == "bool":
			v.Bool = !v.Bool
		case x.Op == token.SUB && v.Kind == "int":
			v.Int = new(big.Int).Neg(v.Int)
			v = boundedInteger(f, x, v)
		default:
			return w.track(values.Unknown("Unknown operand or unsupported unary expression"), f, x.Pos(), "Unary expression")
		}
		return w.track(v, f, x.OpPos, "Evaluate "+x.Op.String())
	case *ast.BinaryExpr:
		// Avoid evaluating an expression that Go's short-circuit rules skip.
		left := w.eval(f, x.X, frame)
		if x.Op == token.LAND || x.Op == token.LOR {
			if left.Kind != "bool" {
				return w.stop("Unknown short-circuit guard may change the evaluated path")
			}
			if x.Op == token.LAND && !left.Bool || x.Op == token.LOR && left.Bool {
				return left
			}
		}
		right := w.eval(f, x.Y, frame)
		v := binaryProperty(x.Op, left, right)
		// Expressions such as n+n share their entire definition chain.
		// Keep each source position/detail once instead of expanding it twice.
		v.Evidence = append(slices.Clone(left.Evidence), right.Evidence...)
		seen := map[protocol.Evidence]bool{}
		v.Evidence = slices.DeleteFunc(v.Evidence, func(p protocol.Evidence) bool {
			if seen[p] {
				return true
			}
			seen[p] = true
			return false
		})
		return w.track(boundedInteger(f, x, v), f, x.OpPos, "Evaluate "+x.Op.String())
	case *ast.CallExpr:
		return w.call(f, x, frame)
	}
	if containsPropertyCall(expr) {
		return w.stop("An unmodeled subexpression contains a call which may modify local state")
	}
	return w.track(values.Unknown("No typed local definition for this expression"), f, expr.Pos(), "Value is not established")
}

func containsPropertyCall(expr ast.Expr) bool {
	found := false
	ast.Inspect(expr, func(node ast.Node) bool {
		if _, ok := node.(*ast.CallExpr); ok {
			found = true
		}
		return !found
	})
	return found
}

func boundedInteger(f propertyFunction, expr ast.Expr, v values.Value) values.Value {
	if v.Kind != "int" {
		return v
	}
	t := f.pkg.TypesInfo.TypeOf(expr)
	basic, ok := t.Underlying().(*types.Basic)
	if !ok || basic.Info()&types.IsInteger == 0 || f.pkg.TypesSizes == nil {
		return values.Unknown("Could not verify the target integer width")
	}
	width := f.pkg.TypesSizes.Sizeof(t) * 8
	if width < 1 || width > 64 {
		return values.Unknown("Unsupported target integer representation")
	}
	bits := int64(v.Int.BitLen())
	if basic.Info()&types.IsUnsigned != 0 {
		if v.Int.Sign() >= 0 && bits <= width {
			return v
		}
	} else if bits < width || v.Int.Sign() < 0 && bits == width && v.Int.TrailingZeroBits() == uint(width-1) {
		return v
	}
	return values.Unknown("Integer result may wrap at its Go type width")
}

func binaryProperty(op token.Token, l, r values.Value) values.Value {
	if l.Kind == "unknown" {
		return l
	}
	if r.Kind == "unknown" {
		return r
	}
	if l.Kind != r.Kind {
		return values.Unknown("Incompatible local operand types")
	}
	cmp := 0
	switch l.Kind {
	case "int":
		n := new(big.Int)
		switch op {
		case token.ADD:
			n.Add(l.Int, r.Int)
		case token.SUB:
			n.Sub(l.Int, r.Int)
		case token.MUL:
			n.Mul(l.Int, r.Int)
		default:
			n = nil
			cmp = l.Int.Cmp(r.Int)
		}
		if n != nil {
			return values.Value{Kind: "int", Int: n}
		}
	case "string":
		if op == token.ADD {
			if len(r.String) > 1<<20 || len(l.String) > (1<<20)-len(r.String) {
				return values.Unknown("Computed string exceeds the local value limit")
			}
			return values.Value{Kind: "string", String: l.String + r.String}
		}
		if l.String < r.String {
			cmp = -1
		} else if l.String > r.String {
			cmp = 1
		}
	case "bool":
		switch op {
		case token.LAND:
			return values.Value{Kind: "bool", Bool: l.Bool && r.Bool}
		case token.LOR:
			return values.Value{Kind: "bool", Bool: l.Bool || r.Bool}
		}
		if l.Bool != r.Bool {
			cmp = 1
		}
	default:
		return values.Unknown("Unmodeled binary operand")
	}
	result := false
	switch op {
	case token.EQL:
		result = cmp == 0
	case token.NEQ:
		result = cmp != 0
	case token.LSS:
		result = cmp < 0
	case token.LEQ:
		result = cmp <= 0
	case token.GTR:
		result = cmp > 0
	case token.GEQ:
		result = cmp >= 0
	default:
		return values.Unknown("Unsupported local operator " + op.String())
	}
	return values.Value{Kind: "bool", Bool: result}
}

func (w *valueWalk) literal(f propertyFunction, x *ast.CompositeLit, frame propertyFrame) values.Value {
	t := f.pkg.TypesInfo.TypeOf(x)
	v := values.Zero(t)
	switch typ := t.Underlying().(type) {
	case *types.Struct:
		for i, elt := range x.Elts {
			name := typ.Field(i).Name()
			if kv, ok := elt.(*ast.KeyValueExpr); ok {
				name = kv.Key.(*ast.Ident).Name
				elt = kv.Value
			}
			v.Fields[name] = w.eval(f, elt, frame).Clone()
		}
	case *types.Map:
		keyType, ok := typ.Key().Underlying().(*types.Basic)
		if !ok || keyType.Info()&(types.IsBoolean|types.IsInteger|types.IsString) == 0 {
			return w.stop("The map key type is outside the modeled fixed scalar key types")
		}
		v.Entries = map[values.Key]values.Value{}
		for _, elt := range x.Elts {
			kv := elt.(*ast.KeyValueExpr)
			k := w.eval(f, kv.Key, frame)
			val := w.eval(f, kv.Value, frame)
			key, ok := values.NewKey(k)
			if !ok {
				return w.stop("A map initializer key is unknown; the remaining initializer effects cannot be skipped")
			}
			v.Entries[key] = val.Clone()
		}
	case *types.Array, *types.Slice:
		if v.Kind == "unknown" {
			return v
		}
		i := 0
		for _, elt := range x.Elts {
			if kv, ok := elt.(*ast.KeyValueExpr); ok {
				key := w.eval(f, kv.Key, frame)
				if key.Kind != "int" || !key.Int.IsInt64() {
					return w.stop("Collection initializer index is unknown")
				}
				if key.Int.Sign() < 0 || key.Int.Int64() >= 16384 {
					return w.stop("Collection exceeds local aggregate limit")
				}
				i = int(key.Int.Int64())
				elt = kv.Value
			}
			if i >= 16384 {
				return w.stop("Collection exceeds local aggregate limit")
			}
			for len(v.Items) <= i {
				v.Items = append(v.Items, values.Zero(v.ElemType))
			}
			v.Items[i] = w.eval(f, elt, frame).Clone()
			i++
		}
	default:
		return values.Unknown("Unmodeled aggregate literal")
	}
	return w.track(v, f, x.Lbrace, "Initialize "+t.String())
}

func (w *valueWalk) call(f propertyFunction, c *ast.CallExpr, frame propertyFrame) values.Value {
	info := f.pkg.TypesInfo
	recv := values.Unknown("No modeled receiver")
	if sel, ok := ast.Unparen(c.Fun).(*ast.SelectorExpr); ok && info.Selections[sel] != nil {
		recv = w.eval(f, sel.X, frame)
	}
	args := make([]values.Value, len(c.Args))
	for i, arg := range c.Args {
		args[i] = w.track(w.eval(f, arg, frame), f, arg.Pos(), fmt.Sprintf("Select argument[%d] at this call", i))
	}
	if w.finished() {
		return values.Unknown("The call's argument path is not established")
	}
	if c == w.target {
		if c.Ellipsis.IsValid() {
			return w.stop("Expanded variadic arguments have no unique modeled index")
		}
		if fn := typeutil.StaticCallee(info, c); fn.Signature().Variadic() || len(args) != fn.Signature().Params().Len() {
			return w.stop("Tuple or variadic arguments have no unique modeled index")
		}
		w.args, w.found = args, true
		return values.Unknown("Selected call point reached")
	}
	if info.Types[c.Fun].IsType() && len(args) == 1 {
		if v, handled := values.ConvertText(info.TypeOf(c.Args[0]), info.TypeOf(c), args[0]); handled {
			return w.track(v, f, c.Lparen, "Copy the bytes of the selected string or byte slice at this conversion")
		}
	}
	if id, ok := ast.Unparen(c.Fun).(*ast.Ident); ok && info.ObjectOf(id) == types.Universe.Lookup("len") && len(args) == 1 {
		v := args[0]
		var n int
		switch v.Kind {
		case "string":
			n = len(v.String)
		case "array", "slice":
			n = len(v.Items)
		case "map":
			n = len(v.Entries)
		default:
			return values.Unknown("Length of an unknown value")
		}
		return w.track(values.Value{Kind: "int", Int: big.NewInt(int64(n)), Evidence: v.Evidence}, f, c.Lparen, "Apply Go len")
	}
	fn := typeutil.StaticCallee(info, c)
	if def, ok := w.defs[fn]; ok && !fn.Signature().Variadic() && len(args) == fn.Signature().Params().Len() {
		// Value copies cannot model the implicit address taken by s.M() for
		// (*S).M. A nonempty pointer method may change s or storage it owns.
		if recvParam := fn.Signature().Recv(); recvParam != nil && len(def.decl.Body.List) != 0 {
			if _, pointer := recvParam.Type().Underlying().(*types.Pointer); pointer {
				return w.stop("A pointer-receiver method before this call may change the selected value")
			}
		}
		return w.run(def, args, recv)
	}
	// Unknown effects may invalidate an addressable argument or shared storage.
	// Plain strings and numbers passed by value cannot mutate earlier locals.
	if fn == nil || fn.Signature().Recv() != nil {
		return w.stop("An indirect or unmodeled method call may modify local state")
	}
	for _, arg := range c.Args {
		b, ok := info.TypeOf(arg).Underlying().(*types.Basic)
		if !ok || b.Kind() == types.UnsafePointer {
			return w.stop("An unmodeled call receives a reference or aggregate and may modify its storage")
		}
	}
	return w.track(values.Unknown("The return value of "+fn.FullName()+" is not established in the local snapshot model"), f, c.Lparen, "Opaque result of "+fn.FullName())
}
