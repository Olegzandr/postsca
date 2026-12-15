package handlers

// Bounded typed execution from one main through a served HTTP callback.
// Standard API contracts and value-domain guards live in the adjacent files.
import (
	"context"
	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
	"fmt"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"golang.org/x/tools/go/packages"
	"slices"
)

type httpCell struct{ value httpValue }
type httpEnv map[types.Object]*httpCell
type httpValue struct {
	dynamicType types.Type
	kind        string
	text        string
	truth       bool
	fn          *httpFunction
	object      *httpObject
	items       []httpValue
	sliceHeader *sliceHeader
	allocation  *byteSliceAllocation
	// Only net/http.HandlerFunc has the standard ServeHTTP implementation
	// that invokes the stored function. A distinct named function may define
	// completely different ServeHTTP behavior despite the same signature.
	handlerFunc bool
	// origin is empty for independently known values. Unknown is never treated
	// as independent. identity is exact byte preservation from an admitted body.
	origin   string
	identity bool
	steps    []protocol.Evidence
	reader   *httpReadState
	// A known suffix transforms the same source bytes, without changing its
	// identity. The source's same-path length bounds live in httpPath.domains.
	suffix string
}
type httpReadState struct {
	exhausted bool
	evidence  []protocol.Evidence
}
type httpObject struct {
	id           string
	kind         string
	fields       map[string]httpValue
	routes       map[string]httpValue
	freshPointer bool
}
type httpFunction struct {
	pkg      *packages.Package
	fn       *types.Func
	body     *ast.BlockStmt
	params   *ast.FieldList
	results  *ast.FieldList
	captures httpEnv
	receiver *httpValue
	name     string
}
type httpFrame struct {
	function     *httpFunction
	env          httpEnv
	continueLoop bool
}
type httpHit struct {
	seed           *protocol.HTTPExecutionSeed
	chain          []protocol.Evidence
	arguments      []httpValue
	argumentPoints []protocol.Evidence
	scope          string
}
type httpPath struct {
	mainFunction         *httpFunction
	outcomes             *callOutcomeReplay
	cli                  *cliPath
	instanceMode         bool
	enumerateAll         bool
	terminal             bool
	hitIndex             int
	selectedHit          int
	maxSteps             int
	maxInstances         int
	hits                 []*httpHit
	routePlan            []int
	routeDepth           int
	pendingPlans         [][]int
	objectCount          int
	frames               []*httpFrame
	route                protocol.HTTPSeedRoute
	ctx                  context.Context
	session              *program.Session
	packages             map[string]*packages.Package
	functions            map[*types.Func]*httpFunction
	target               *types.Func
	chain                []protocol.Evidence
	defaultMux           *httpObject
	serverWiring         protocol.Evidence
	pendingMux           *httpObject // configured for a server whose admission remains unproved
	defaultMuxUnverified bool
	initializedGlobals   map[*types.Var]program.InitialValue
	startupGlobals       map[*types.Var]httpValue
	initPointers         map[*types.Var]httpValue
	startupEvidence      []protocol.Evidence
	hit                  *httpHit
	blocked              string
	steps, depth         int
	served               bool
	scope                string
	requestID            int
	captureLocal         bool
	classShapes          bool
	domains              map[string]*httpLengthDomain
}

func newHTTPPath(ctx context.Context, session *program.Session, binding protocol.Binding) (*httpPath, *httpFunction) {
	m := &httpPath{ctx: ctx, session: session, functions: map[*types.Func]*httpFunction{},
		defaultMux:  &httpObject{id: "default-mux", kind: "mux", routes: map[string]httpValue{}, fields: map[string]httpValue{}},
		classShapes: session.ClassShapes || session.ParserClasses, domains: map[string]*httpLengthDomain{}}
	roots, all, err := session.Load(ctx)
	if err != nil {
		m.blocked = err.Error()
		return m, nil
	}
	m.packages = all
	httpImports := make(map[string]bool)
	for _, pkg := range all {
		if (pkg.Module == nil || !pkg.Module.Main) && pkg.PkgPath != "net/http" &&
			importsHTTP(pkg, httpImports) && httpInitializerEffects(pkg) {
			m.defaultMuxUnverified = true
			break
		}
	}
	symbol := resolveOperationSymbol(all[binding.Package], binding)
	if symbol.fn == nil || symbol.specialized {
		m.blocked = "The selected declaration cannot be resolved exactly"
		return m, nil
	}
	if _, why := symbol.declaringPackage(all, binding.Module); why != "" {
		m.blocked = why
		return m, nil
	}
	m.target = symbol.fn.Origin()
	for _, pkg := range all {
		if pkg.Module == nil || pkg.TypesInfo == nil {
			continue
		}
		for _, file := range pkg.Syntax {
			for _, decl := range file.Decls {
				f, ok := decl.(*ast.FuncDecl)
				if !ok || f.Body == nil {
					continue
				}
				fn, _ := pkg.TypesInfo.Defs[f.Name].(*types.Func)
				if fn == nil {
					continue
				}
				m.functions[fn.Origin()] = &httpFunction{pkg: pkg, fn: fn, body: f.Body, params: f.Type.Params, results: f.Type.Results, name: fn.FullName()}
			}
		}
	}
	var main *httpFunction
	for _, pkg := range roots {
		if pkg.Name != "main" || pkg.Module == nil || !pkg.Module.Main {
			continue
		}
		fn, _ := pkg.Types.Scope().Lookup("main").(*types.Func)
		if fn == nil {
			continue
		}
		if main != nil {
			m.blocked = "Select one main package"
			return m, nil
		}
		main = m.functions[fn.Origin()]
	}
	if main == nil {
		m.blocked = "No selected main body"
	}
	// The path starts at main. A literal written in another package's init
	// may have changed by the time the importing packages finish initializing.
	paths := make([]string, 0, len(all))
	for path := range all {
		paths = append(paths, path)
	}
	slices.Sort(paths)
	m.initializedGlobals = make(map[*types.Var]program.InitialValue)
	for _, path := range paths {
		pkg := all[path]
		if pkg.Module == nil || !pkg.Module.Main {
			continue
		}
		if pkg.TypesInfo == nil || len(pkg.Syntax) == 0 {
			m.blocked = "Application initialization has no complete typed source: " + path
			return m, nil
		}
		globals, unsupported := program.PassiveInitialization(pkg)
		if unsupported != nil {
			f := &httpFunction{pkg: pkg, name: path + ".<initialization>"}
			m.stop(f, unsupported.Pos(), fmt.Sprintf("Application initialization includes unverified %T in %s", unsupported, path))
			return m, nil
		}
		for v, init := range globals {
			if main == nil || pkg != main.pkg {
				init.Value = nil
			}
			m.initializedGlobals[v] = init
		}
	}
	m.mainFunction = main
	return m, main
}

func analyzeHTTPPath(ctx context.Context, session *program.Session, binding protocol.Binding) *httpPath {
	return analyzeArgumentPath(ctx, session, binding, false)
}

func analyzeArgumentPath(ctx context.Context, session *program.Session, binding protocol.Binding, local bool) *httpPath {
	return replayHTTPPath(ctx, session, binding, local, nil)
}

func replayHTTPPath(ctx context.Context, session *program.Session, binding protocol.Binding, local bool, reads *callOutcomeReplay) *httpPath {
	m, main := newHTTPPath(ctx, session, binding)
	m.outcomes = reads
	m.captureLocal = local
	if selection := session.HTTPInstance; selection != nil {
		m.instanceMode = true
		m.captureLocal = true
		m.scope = "local_main"
		m.routePlan = slices.Clone(selection.RoutePlan)
		m.selectedHit = selection.HitIndex
		m.maxSteps = selection.MaxSteps
	}
	if local {
		m.scope = "local_main"
	}
	if main == nil || m.blocked != "" {
		return m
	}
	m.chain = append(m.chain, m.location(main, main.body.Pos(), "Selected main entry after package initialization"))
	m.invoke(main, nil)
	// A registered handler is a conditional entry point. Keep enumeration and
	// replay of explicit instance selections in their original search scope.
	if m.hit == nil && m.pendingMux != nil && session.HTTPInstance == nil && (reads == nil || !reads.split) {
		if path := m.registeredHandlerPath(); path != nil {
			return path
		}
	}
	return m
}

func (m *httpPath) location(f *httpFunction, pos token.Pos, detail string) protocol.Evidence {
	ev, err := m.session.Evidence(f.pkg.Fset, pos, detail)
	if err != nil {
		m.blocked = err.Error()
		return protocol.Evidence{}
	}
	ev.Function = f.name
	return ev
}
func (m *httpPath) stop(f *httpFunction, pos token.Pos, why string) httpValue {
	if m.blocked == "" && m.hit == nil {
		m.blocked = why
		m.chain = append(m.chain, m.location(f, pos, why))
	}
	return httpValue{kind: "unknown"}
}
func (m *httpPath) halted() bool {
	if m.ctx.Err() != nil {
		m.blocked = m.ctx.Err().Error()
	}
	m.steps++
	limit := 4096
	if m.maxSteps > 0 {
		limit = m.maxSteps
	}
	if m.steps > limit {
		m.blocked = fmt.Sprintf("HTTP path model exceeded %d evaluation steps", limit)
	}
	return m.hit != nil || m.blocked != "" || m.terminal
}
func copyHTTPEnv(src httpEnv) httpEnv {
	dst := httpEnv{}
	for k, v := range src {
		dst[k] = v
	}
	return dst
}
func (m *httpPath) invoke(f *httpFunction, args []httpValue) []httpValue {
	if m.halted() {
		return nil
	}
	if m.depth >= 48 || f.body == nil {
		m.stop(f, f.bodyPos(), "Missing body or HTTP wrapper depth exceeds 48")
		return nil
	}
	m.depth++
	defer func() { m.depth-- }()
	frame := &httpFrame{function: f, env: copyHTTPEnv(f.captures)}
	if f.fn != nil && f.fn.Signature().Variadic() {
		fixed := f.fn.Signature().Params().Len() - 1
		if len(args) < fixed {
			m.stop(f, f.bodyPos(), "Missing fixed arguments to variadic function")
			return nil
		}
		tail := httpValue{kind: "slice", items: slices.Clone(args[fixed:])}
		if len(tail.items) > 0 {
			tail.sliceHeader = &sliceHeader{}
		}
		args = append(slices.Clone(args[:fixed]), tail)
	}
	m.frames = append(m.frames, frame)
	defer func() { m.frames = m.frames[:len(m.frames)-1] }()
	index := 0
	if f.params != nil {
		for _, field := range f.params.List {
			for _, id := range field.Names {
				v := httpValue{kind: "unknown"}
				if index < len(args) {
					v = args[index]
				}
				index++
				if len(v.steps) > 0 {
					v.steps = append(slices.Clone(v.steps), m.location(f, id.Pos(), "Bind the evaluated actual argument to this parameter"))
				}
				obj := f.pkg.TypesInfo.Defs[id]
				if obj == nil || id.Name == "_" {
					continue
				}
				frame.env[obj] = &httpCell{httpTypedValue(v, obj.Type())}
			}
		}
	}
	if f.fn != nil && f.fn.Signature().Recv() != nil && f.receiver != nil {
		receiver := f.fn.Signature().Recv()
		frame.env[receiver] = &httpCell{m.copyStructValue(*f.receiver, receiver.Type())}
	}
	if f.results != nil {
		for _, field := range f.results.List {
			for _, id := range field.Names {
				if id.Name == "_" {
					m.stop(f, id.Pos(), "Blank named result variables are outside this wrapper fragment")
					return nil
				}
				frame.env[f.pkg.TypesInfo.Defs[id]] = &httpCell{m.zero(f.pkg.TypesInfo.TypeOf(id))}
			}
		}
	}
	values, returned := m.statements(frame, f.body.List)
	if !returned && f.results != nil {
		for _, field := range f.results.List {
			for _, id := range field.Names {
				values = append(values, frame.env[f.pkg.TypesInfo.Defs[id]].value)
			}
		}
	}
	resultIndex := 0
	if f.results != nil {
		for _, field := range f.results.List {
			count := len(field.Names)
			if count == 0 {
				count = 1
			}
			for i := 0; i < count; i++ {
				if resultIndex < len(values) {
					t := f.pkg.TypesInfo.TypeOf(field.Type)
					values[resultIndex] = httpTypedValue(m.copyStructValue(values[resultIndex], t), t)
				}
				resultIndex++
			}
		}
	}
	return values
}
func (f *httpFunction) bodyPos() token.Pos {
	if f.body != nil {
		return f.body.Pos()
	}
	if f.fn != nil {
		return f.fn.Pos()
	}
	return token.NoPos
}
func (m *httpPath) zero(t types.Type) httpValue {
	if t == nil {
		return httpValue{kind: "unknown"}
	}
	switch x := t.Underlying().(type) {
	case *types.Basic:
		if x.Info()&types.IsString != 0 {
			return httpValue{kind: "text", identity: true}
		}
		if x.Info()&types.IsBoolean != 0 {
			return httpValue{kind: "bool"}
		}
	case *types.Struct:
		name := types.TypeString(types.Unalias(t), func(p *types.Package) string { return p.Path() })
		kind := "object"
		if name == "net/http.ServeMux" {
			kind = "mux"
		}
		if name == "net/http.Server" {
			kind = "server"
		}
		return httpValue{kind: "object", object: m.newObject(kind)}
	case *types.Interface:
		return httpValue{kind: "nil"}
	case *types.Slice:
		if _, ok := trackedSlice(t); ok {
			return httpValue{kind: "slice"}
		}
	case *types.Pointer, *types.Signature, *types.Map, *types.Chan:
		// A typed nil boxed in an interface is not the nil interface. This
		// bounded model withholds concrete nil values instead of erasing their
		// dynamic type and accidentally selecting DefaultServeMux.
		return httpValue{kind: "unknown"}
	}
	return httpValue{kind: "unknown"}
}
func (m *httpPath) statements(f *httpFrame, list []ast.Stmt) ([]httpValue, bool) {
	for _, stmt := range list {
		if m.halted() || f.continueLoop {
			return nil, false
		}
		switch x := stmt.(type) {
		case *ast.EmptyStmt:
		case *ast.BranchStmt:
			if x.Tok == token.CONTINUE && x.Label == nil {
				f.continueLoop = true
				return nil, false
			}
			m.stop(f.function, x.Pos(), "Unmodeled branch on HTTP path")
		case *ast.ExprStmt:
			m.expression(f, x.X)
		case *ast.BlockStmt:
			if v, ret := m.statements(f, x.List); ret {
				return v, true
			}
		case *ast.RangeStmt:
			if _, slice := f.function.pkg.TypesInfo.TypeOf(x.X).Underlying().(*types.Slice); slice {
				if ret, returned := m.rangeSlice(f, x); returned {
					return ret, true
				}
				break
			}
			// At most one iteration has a unique instance in this path model.
			// A constant integer operand has no runtime evaluation effects.
			bound := f.function.pkg.TypesInfo.Types[x.X].Value
			if x.Key != nil || x.Value != nil || bound == nil || bound.Kind() != constant.Int {
				m.stop(f.function, x.Pos(), "HTTP range needs a constant integer bound and no iteration variables")
				break
			}
			if constant.Sign(bound) <= 0 {
				break
			}
			if !constant.Compare(bound, token.EQL, constant.MakeInt64(1)) {
				m.stop(f.function, x.Pos(), "HTTP range needs a separate call-instance identity for each iteration")
				break
			}
			if v, ret := m.statements(f, x.Body.List); ret {
				return v, true
			}
			f.continueLoop = false
		case *ast.AssignStmt:
			if m.flagUsageAssignment(f, x) {
				break
			}
			if m.appendField(f, x) {
				break
			}
			if m.storeStructField(f, x) {
				break
			}
			if x.Tok != token.ASSIGN && x.Tok != token.DEFINE {
				m.stop(f.function, x.Pos(), "Compound assignment is not modeled")
				break
			}
			for _, left := range x.Lhs {
				id, ok := ast.Unparen(left).(*ast.Ident)
				if !ok {
					if _, ok := m.applicationGlobal(f, left); ok {
						continue
					}
					m.stop(f.function, left.Pos(), "An unsupported assignment target must be evaluated before the right-hand expressions")
					break
				}
				obj := f.function.pkg.TypesInfo.ObjectOf(id)
				if obj != nil && f.env[obj] != nil && containsHTTPMuxValue(obj.Type(), map[types.Type]bool{}) {
					m.stop(f.function, left.Pos(), "Reassigning storage containing a ServeMux is outside this model")
					break
				}
			}
			if m.blocked != "" {
				break
			}
			values := []httpValue{}
			for _, right := range x.Rhs {
				v := m.valueExpression(f, right)
				if v.kind == "tuple" {
					values = append(values, v.items...)
				} else {
					values = append(values, v)
				}
			}
			if m.hit != nil || m.blocked != "" || m.terminal {
				break
			}
			if len(values) != len(x.Lhs) {
				m.stop(f.function, x.Pos(), "Assignment arity could not be established")
				break
			}
			for i, left := range x.Lhs {
				m.assign(f, left, values[i])
			}
		case *ast.DeclStmt:
			d, ok := x.Decl.(*ast.GenDecl)
			if !ok {
				m.stop(f.function, x.Pos(), "Unknown declaration")
				break
			}
			if d.Tok == token.TYPE || d.Tok == token.CONST {
				continue
			}
			for _, spec := range d.Specs {
				v := spec.(*ast.ValueSpec)
				values := []httpValue{}
				for _, e := range v.Values {
					item := m.valueExpression(f, e)
					if item.kind == "tuple" {
						values = append(values, item.items...)
					} else {
						values = append(values, item)
					}
				}
				for i, id := range v.Names {
					value := m.zero(f.function.pkg.TypesInfo.TypeOf(id))
					if i < len(values) {
						value = values[i]
					}
					obj := f.function.pkg.TypesInfo.Defs[id]
					if obj == nil || id.Name == "_" {
						continue
					}
					f.env[obj] = &httpCell{httpTypedValue(value, obj.Type())}
				}
			}
		case *ast.ReturnStmt:
			out := []httpValue{}
			for _, e := range x.Results {
				v := m.valueExpression(f, e)
				if v.kind == "function" || len(v.steps) > 0 {
					v.steps = append(slices.Clone(v.steps), m.location(f.function, e.Pos(), "Return this evaluated callback or byte value from the wrapper"))
				}
				if v.kind == "tuple" {
					out = append(out, v.items...)
				} else {
					out = append(out, v)
				}
			}
			if len(x.Results) == 0 && f.function.results != nil {
				for _, field := range f.function.results.List {
					for _, id := range field.Names {
						out = append(out, f.env[f.function.pkg.TypesInfo.Defs[id]].value)
					}
				}
			}
			return out, true
		case *ast.IfStmt:
			if m.classShapes && m.constrainLengthGuard(f, x) {
				continue
			}
			if x.Init != nil {
				m.statements(f, []ast.Stmt{x.Init})
			}
			guard := m.expression(f, x.Cond)
			if guard.kind != "bool" {
				m.stop(f.function, x.Cond.Pos(), "An unresolved branch may restrict admitted request values or prevent the selected call")
				break
			}
			m.chain = append(m.chain, m.location(f.function, x.Cond.Pos(), fmt.Sprintf("Verified branch guard = %t on this path", guard.truth)))
			if guard.truth {
				if v, ret := m.statements(f, x.Body.List); ret {
					return v, true
				}
			} else if x.Else != nil {
				if v, ret := m.statements(f, []ast.Stmt{x.Else}); ret {
					return v, true
				}
			}
		default:
			m.stop(f.function, stmt.Pos(), fmt.Sprintf("Unmodeled control/effect %T on the HTTP path", stmt))
		}
	}
	return nil, false
}
func (m *httpPath) assign(f *httpFrame, left ast.Expr, v httpValue) {
	if slot, ok := m.applicationGlobal(f, left); ok && m.storeStartupGlobal(f, left, slot, v) {
		return
	}
	id, ok := ast.Unparen(left).(*ast.Ident)
	if !ok {
		m.stop(f.function, left.Pos(), "Writing a field, element, or indirect address may change source/receiver state")
		return
	}
	if id.Name == "_" {
		return
	}
	obj := f.function.pkg.TypesInfo.ObjectOf(id)
	if obj == nil {
		m.stop(f.function, id.Pos(), "Assignment has no typed object")
		return
	}
	if cell := f.env[obj]; cell != nil {
		if addressedStruct(cell.value, obj.Type()) {
			m.stop(f.function, id.Pos(), "Replacing an addressed struct requires preserving its storage")
			return
		}
		cell.value = httpTypedValue(v, obj.Type())
	} else {
		if obj.Parent() == f.function.pkg.Types.Scope() {
			// Publishing a pool handle neither calls a driver nor mutates a mux.
			// Any subsequent read of this global still requires its own model.
			if variable, ok := obj.(*types.Var); ok && v.kind == "sql_pool" &&
				types.TypeString(variable.Type(), func(p *types.Package) string { return p.Path() }) == "*database/sql.DB" {
				delete(m.startupGlobals, variable)
				m.initializedGlobals[variable] = program.InitialValue{Pos: id.Pos()}
				return
			}
			m.stop(f.function, id.Pos(), "Global mutation is not modeled")
			return
		}
		f.env[obj] = &httpCell{httpTypedValue(v, obj.Type())}
	}
}

func httpLiteral(value constant.Value) (httpValue, bool) {
	if value != nil {
		switch value.Kind() {
		case constant.String:
			return httpValue{kind: "text", text: constant.StringVal(value), identity: true}, true
		case constant.Bool:
			return httpValue{kind: "bool", truth: constant.BoolVal(value)}, true
		case constant.Int:
			return httpValue{kind: "integer", text: value.ExactString()}, true
		}
	}
	return httpValue{}, false
}

func (m *httpPath) expression(f *httpFrame, expr ast.Expr) httpValue {
	if m.halted() {
		return httpValue{kind: "unknown"}
	}
	info := f.function.pkg.TypesInfo
	if v, ok := httpLiteral(info.Types[expr].Value); ok {
		return v
	}
	switch x := ast.Unparen(expr).(type) {
	case *ast.Ident:
		if x.Name == "nil" && info.ObjectOf(x) == types.Universe.Lookup("nil") {
			return httpValue{kind: "nil"}
		}
		obj := info.ObjectOf(x)
		if v, _ := obj.(*types.Var); v != nil {
			if value, ok := m.readStartupGlobal(f, x, v); ok {
				return value
			}
			if isCryptoRandReader(v) {
				return m.randomReaderValue()
			}
			if pointer, ok := m.initPointer(v); ok {
				return pointer
			}
			if init, ok := m.initializedGlobals[v]; ok {
				if _, scalar := v.Type().Underlying().(*types.Basic); scalar {
					if value, known := httpLiteral(init.Value); known {
						m.chain = append(m.chain, m.location(&httpFunction{pkg: f.function.pkg, name: v.Pkg().Path() + ".<initialization>"}, init.Pos, "Initialization value used for "+v.Name()))
						return value
					}
				}
				return m.stop(f.function, x.Pos(), "This HTTP path reads a package initialization value that was not established: "+v.Name())
			}
		}
		if cell := f.env[obj]; cell != nil {
			return cell.value
		}
		if fn, ok := obj.(*types.Func); ok {
			return m.functionValue(fn)
		}
		return httpValue{kind: "unknown"}
	case *ast.FuncLit:
		return httpValue{kind: "function", fn: &httpFunction{pkg: f.function.pkg, body: x.Body, params: x.Type.Params, results: x.Type.Results, captures: copyHTTPEnv(f.env), name: f.function.name + ".<closure>"}, steps: []protocol.Evidence{m.location(f.function, x.Pos(), "Construct this typed closure with references to its captured variables")}}
	case *ast.SelectorExpr:
		if m.cli != nil && isFlagCommandLine(info, x) {
			return httpValue{kind: "object", object: m.cli.top}
		}
		if v, _ := info.ObjectOf(x.Sel).(*types.Var); v != nil {
			if value, ok := m.readStartupGlobal(f, x, v); ok {
				return value
			}
			if isCryptoRandReader(v) {
				return m.randomReaderValue()
			}
			if pointer, ok := m.initPointer(v); ok {
				return pointer
			}
			if _, changed := m.initializedGlobals[v]; changed {
				return m.stop(f.function, x.Pos(), "This HTTP path reads a package initialization value that was not established: "+v.Name())
			}
		}
		if fn, ok := info.ObjectOf(x.Sel).(*types.Func); ok {
			v := m.functionValue(fn)
			if selection := info.Selections[x]; selection != nil {
				if selection.Kind() != types.MethodVal || len(selection.Index()) != 1 {
					return m.stop(f.function, x.Pos(), "Promoted or unbound method expression is not modeled")
				}
				if containsHTTPMuxValue(fn.Signature().Recv().Type(), map[types.Type]bool{}) {
					return m.stop(f.function, x.Pos(), "A value receiver would copy storage containing a ServeMux")
				}
				recv := m.expression(f, x.X)
				if _, iface := info.TypeOf(x.X).Underlying().(*types.Interface); iface && recv.dynamicType != nil {
					static := info.TypeOf(x.X).Underlying().(*types.Interface)
					method, index, _ := types.LookupFieldOrMethod(recv.dynamicType, false, fn.Pkg(), fn.Name())
					concrete, _ := method.(*types.Func)
					if concrete != nil && len(index) == 1 && types.Implements(recv.dynamicType, static) && types.Identical(concrete.Signature().Recv().Type(), recv.dynamicType) {
						fn = concrete
						v = m.functionValue(fn)
					}
				}
				receiverType := fn.Signature().Recv().Type()
				_, pointerMethod := types.Unalias(receiverType).(*types.Pointer)
				if !pointerMethod {
					recv = m.copyStructValue(recv, receiverType)
				} else if _, value := info.TypeOf(x.X).Underlying().(*types.Struct); value && recv.object != nil && recv.object.kind == "object" {
					recv.object.freshPointer = true
				}
				initReceiver := recv.object != nil && recv.object.kind == "init_pointer" && pointerMethod && (types.Identical(info.TypeOf(x.X), receiverType) || types.Identical(recv.dynamicType, receiverType))
				if !initReceiver && recv.kind != "object" && recv.kind != "writer" && !(recv.kind == "function" && fn.Pkg().Path() == "net/http" && fn.Name() == "ServeHTTP") {
					reason := "Method receiver identity is unknown for " + fn.FullName()
					if id, ok := ast.Unparen(x.X).(*ast.Ident); ok {
						reason += " (receiver " + id.Name + ")"
					}
					return m.stop(f.function, x.Pos(), reason)
				}
				if v.fn != nil {
					copy := *v.fn
					copy.receiver = &recv
					v.fn = &copy
					if initReceiver {
						v.steps = append(slices.Clone(recv.steps), v.steps...)
					}
				}
			}
			return v
		}
		if obj := info.ObjectOf(x.Sel); obj != nil && obj.Pkg() != nil && obj.Pkg().Path() == "net/http" && obj.Name() == "DefaultServeMux" {
			return httpValue{kind: "object", object: m.defaultMux}
		}
		base := m.expression(f, x.X)
		if base.object != nil && (base.kind == "object" || base.object.kind == "init_pointer") {
			if value, ok := base.object.fields[x.Sel.Name]; ok {
				if base.object.kind == "request" && x.Sel.Name == "Body" {
					value.steps = append(slices.Clone(value.steps), m.location(f.function, x.Pos(), "Read Body from this exact selected HTTP request instance"))
				}
				return value
			}
			if value, ok := m.initialSliceField(f, x, base.object); ok {
				return value
			}
		}
		return m.stop(f.function, x.Pos(), "Field "+x.Sel.Name+" or its receiver has not been established")
	case *ast.StarExpr:
		v := m.expression(f, x.X)
		st, ok := info.TypeOf(x).Underlying().(*types.Struct)
		if !ok || v.object == nil || !v.object.freshPointer {
			return m.stop(f.function, x.Pos(), "Dereference requires an established pointer to a plain struct")
		}
		copy := m.zero(info.TypeOf(x))
		for field := range st.Fields() {
			if _, ok := field.Type().Underlying().(*types.Basic); !ok {
				return m.stop(f.function, x.Pos(), "Struct copy includes non-scalar state")
			}
			value, ok := v.object.fields[field.Name()]
			if !ok {
				value = m.zero(field.Type())
			}
			copy.object.fields[field.Name()] = value
		}
		return copy
	case *ast.SliceExpr:
		v := m.expression(f, x.X)
		if v.kind == "slice" && x.Low != nil && x.High == nil && x.Max == nil {
			low := info.Types[x.Low].Value
			if low != nil && low.Kind() == constant.Int {
				if i, ok := constant.Int64Val(low); ok && i >= 0 && i <= int64(len(v.items)) {
					v.items = v.items[i:]
					return v
				}
			}
		}
		return m.stop(f.function, x.Pos(), "Slice bounds or contents are unverified")
	case *ast.CallExpr:
		return m.call(f, x)
	case *ast.UnaryExpr:
		v := m.expression(f, x.X)
		if x.Op == token.AND {
			if v.kind == "object" {
				if _, fresh := ast.Unparen(x.X).(*ast.CompositeLit); fresh || v.object.kind == "object" {
					v.object.freshPointer = true
				}
				return v
			}
			return httpValue{kind: "address"}
		}
		if x.Op == token.NOT && v.kind == "bool" {
			v.truth = !v.truth
			return v
		}
		return m.stop(f.function, x.Pos(), "Unsupported unary expression")
	case *ast.CompositeLit:
		if slice, ok := trackedSlice(info.TypeOf(x)); ok {
			v := httpValue{kind: "slice", sliceHeader: &sliceHeader{}}
			for _, expr := range x.Elts {
				if _, keyed := expr.(*ast.KeyValueExpr); keyed {
					return m.stop(f.function, expr.Pos(), "Indexed slice initializer is not modeled")
				}
				v.items = append(v.items, httpTypedValue(m.valueExpression(f, expr), slice.Elem()))
				if m.blocked != "" || m.hit != nil {
					break
				}
			}
			return v
		}
		// Constant integer slice literals (e.g. configuration enum lists)
		// allocate fresh storage without calls. Contents remain opaque.
		if slice, ok := info.TypeOf(x).Underlying().(*types.Slice); ok {
			elem, basic := slice.Elem().Underlying().(*types.Basic)
			if basic && elem.Info()&types.IsInteger != 0 {
				for _, e := range x.Elts {
					if info.Types[e].Value == nil {
						return m.stop(f.function, e.Pos(), "Slice initializer is not a known integer constant")
					}
				}
				return httpValue{kind: "non_nil"}
			}
		}
		v := m.zero(info.TypeOf(x))
		if v.kind != "object" {
			return m.stop(f.function, x.Pos(), "Only typed struct construction is modeled")
		}
		for _, item := range x.Elts {
			kv, ok := item.(*ast.KeyValueExpr)
			if !ok {
				return m.stop(f.function, x.Pos(), "A keyed struct literal is required")
			}
			id, ok := kv.Key.(*ast.Ident)
			if !ok {
				return m.stop(f.function, kv.Pos(), "Unknown struct field")
			}
			v.object.fields[id.Name] = m.valueExpression(f, kv.Value)
		}
		if mux := v.object.fields["Handler"].object; m.blocked == "" && v.object.kind == "server" && mux != nil && mux.kind == "mux" {
			m.startupEvidence = append(m.startupEvidence, m.location(f.function, x.Pos(),
				fmt.Sprintf("net/http.Server constructed with the same ServeMux holding %d verified registrations. Successful serving remains unverified.", len(mux.routes))))
		}
		return v
	case *ast.BinaryExpr:
		a := m.expression(f, x.X)
		if x.Op == token.LAND || x.Op == token.LOR {
			if a.kind != "bool" {
				return m.stop(f.function, x.X.Pos(), "The short-circuit guard is not established")
			}
			if x.Op == token.LAND && !a.truth || x.Op == token.LOR && a.truth {
				return a
			}
			m.chain = append(m.chain, m.location(f.function, x.X.Pos(), fmt.Sprintf("Short-circuit guard = %t; right operand is evaluated", a.truth)))
			return m.expression(f, x.Y)
		}
		b := m.expression(f, x.Y)
		if a.kind == "integer" && b.kind == "integer" {
			switch x.Op {
			case token.LSS, token.LEQ, token.GTR, token.GEQ, token.EQL, token.NEQ:
				return httpValue{kind: "bool", truth: constant.Compare(constant.MakeFromLiteral(a.text, token.INT, 0), x.Op, constant.MakeFromLiteral(b.text, token.INT, 0))}
			}
		}
		if x.Op == token.EQL || x.Op == token.NEQ {
			known := false
			equal := false
			if a.kind == "nil" || b.kind == "nil" {
				other := a
				if a.kind == "nil" {
					other = b
				}
				known = other.kind == "nil" || other.kind == "non_nil" || other.kind == "object" || other.kind == "function"
				equal = other.kind == "nil"
				if other.kind == "slice" {
					// A slice boxed into an interface is never a nil interface.
					known = true
					tested := x.X
					if a.kind == "nil" {
						tested = x.Y
					}
					_, sliceType := info.TypeOf(tested).Underlying().(*types.Slice)
					equal = sliceType && other.sliceHeader == nil
				}
			}
			if a.kind == "text" && b.kind == "text" && a.origin == "" && b.origin == "" {
				known = true
				equal = a.text == b.text
			}
			if known {
				if x.Op == token.NEQ {
					equal = !equal
				}
				return httpValue{kind: "bool", truth: equal}
			}
		}
		if x.Op == token.ADD && a.kind == "text" && b.kind == "text" {
			if a.origin == "" && b.origin == "" {
				return httpValue{kind: "text", text: a.text + b.text, identity: true}
			}
			if a.origin != "" && b.origin == "" {
				a.identity = a.identity && b.text == ""
				a.suffix += b.text
				a.steps = append(slices.Clone(a.steps), m.location(f.function, x.Pos(), "Append a known string suffix"))
				return a
			}
		}
		// A typed string concatenation/comparison terminates normally even
		// when this value domain cannot express its result (for example a
		// prefix before symbolic bytes). Preserve unknown contents, not an
		// invented concrete value, while retaining the proven return.
		if typ, ok := info.TypeOf(x.X).Underlying().(*types.Basic); ok && typ.Info()&types.IsString != 0 && (x.Op == token.ADD || x.Op == token.EQL || x.Op == token.NEQ || x.Op == token.LSS || x.Op == token.LEQ || x.Op == token.GTR || x.Op == token.GEQ) {
			return httpValue{kind: "unknown"}
		}
		if m.instanceMode {
			return m.stop(f.function, x.Pos(), "The binary operation has no verified continuation/return semantics in the instance model")
		}
		return httpValue{kind: "unknown"}
	}
	return m.stop(f.function, expr.Pos(), fmt.Sprintf("Unsupported HTTP path expression %T", expr))
}
func (m *httpPath) functionValue(fn *types.Func) httpValue {
	f := m.functions[fn.Origin()]
	if f == nil {
		f = &httpFunction{fn: fn, pkg: m.packages[fn.Pkg().Path()], name: fn.FullName()}
	}
	v := httpValue{kind: "function", fn: f}
	if f.pkg != nil && f.pkg.Module != nil {
		v.steps = []protocol.Evidence{m.location(f, fn.Pos(), "Resolve this typed function value to its actual declaration")}
	}
	return v
}

func (m *httpPath) call(f *httpFrame, call *ast.CallExpr) httpValue {
	info := f.function.pkg.TypesInfo
	if v, ok := m.byteSliceBuiltin(f, call); ok {
		return v
	}
	if builtinAppend(info, call) {
		return m.appendSlice(f, call)
	}
	if info.Types[call.Fun].IsType() {
		if len(call.Args) != 1 {
			return m.stop(f.function, call.Pos(), "Unknown conversion arity")
		}
		value := m.expression(f, call.Args[0])
		to := info.TypeOf(call)
		if value.object != nil && value.object.kind == "init_pointer" {
			fromPtr, fromOK := types.Unalias(info.TypeOf(call.Args[0])).(*types.Pointer)
			toPtr, toOK := types.Unalias(to).(*types.Pointer)
			if fromOK && toOK && types.Identical(fromPtr.Elem().Underlying(), toPtr.Elem().Underlying()) {
				return value
			}
		}
		if _, ok := to.Underlying().(*types.Signature); ok && value.kind == "function" {
			return httpTypedValue(value, to)
		}
		if isHTTPTextType(to) && (value.kind == "text" || value.kind == "bytes") {
			if _, ok := to.Underlying().(*types.Slice); ok {
				value.kind = "bytes"
			} else {
				value.kind = "text"
			}
			value.steps = append(slices.Clone(value.steps), m.location(f.function, call.Lparen, "Byte-preserving typed string/[]byte conversion"))
			return value
		}
		return m.stop(f.function, call.Pos(), "Conversion has no verified byte or callback semantics")
	}
	if id, ok := ast.Unparen(call.Fun).(*ast.Ident); ok && info.ObjectOf(id) == types.Universe.Lookup("new") && len(call.Args) == 1 {
		if !info.Types[call.Args[0]].IsType() {
			return m.stop(f.function, call.Pos(), "new(value) copying is outside the HTTP model")
		}
		if _, slice := info.TypeOf(call.Args[0]).Underlying().(*types.Slice); slice {
			return m.stop(f.function, call.Pos(), "A pointer to a slice header needs a separate alias model")
		}
		value := m.zero(info.TypeOf(call.Args[0]))
		if value.object != nil {
			value.object.freshPointer = true
		}
		return value
	}
	callable := m.expression(f, call.Fun)
	args := []httpValue{}
	for i, e := range call.Args {
		var value httpValue
		bound := false
		if i == 0 && callable.fn != nil && callable.fn.fn != nil && callable.fn.fn.Pkg().Path() == "flag" && callable.fn.receiver != nil &&
			(callable.fn.fn.Name() == "StringVar" || callable.fn.fn.Name() == "IntVar") {
			value, bound = m.flagDestination(f, e)
		}
		if !bound {
			value = m.valueExpression(f, e)
		}
		if value.kind == "tuple" {
			args = append(args, value.items...)
		} else {
			args = append(args, value)
		}
	}
	if m.hit != nil || m.blocked != "" || m.terminal {
		return httpValue{kind: "unknown"}
	}
	if call.Ellipsis.IsValid() && len(args) > 0 {
		tail := args[len(args)-1]
		if tail.kind != "slice" {
			return m.stop(f.function, call.Pos(), "Variadic argument slice is unknown")
		}
		args = append(args[:len(args)-1], tail.items...)
	}
	if callable.kind != "function" || callable.fn == nil {
		return m.stop(f.function, call.Lparen, "Dynamic function value cannot be resolved in this invocation context")
	}
	callee := callable.fn
	ev := m.location(f.function, call.Lparen, "Typed invocation of "+callee.name)
	if callee.fn != nil && callee.fn.Origin() == m.target && (m.served || m.captureLocal) {
		points := []protocol.Evidence{}
		for i, e := range call.Args {
			points = append(points, m.location(f.function, e.Pos(), fmt.Sprintf("Selected call argument[%d]", i)))
		}
		chain := slices.Clone(m.chain)
		if m.cli != nil {
			chain = append(chain, m.cli.proof...)
		}
		chain = append(chain, callable.steps...)
		m.hit = &httpHit{chain: append(chain, ev), arguments: args, argumentPoints: points, scope: m.scope}
		m.hit.seed = m.captureSeed(callee.receiver)
		if !m.instanceMode || !m.enumerateAll && m.hitIndex == m.selectedHit {
			return httpValue{kind: "unknown"}
		}
		m.hits = append(m.hits, m.hit)
		m.hitIndex++
		m.hit = nil
		if m.maxInstances > 0 && len(m.hits) >= m.maxInstances {
			return m.stop(f.function, call.Lparen, "HTTP instance limit reached; the continuation has not been inspected")
		}
		// Continue through the actual body below: returns and effects of a
		// previous selected operation may determine later calls.
	}
	old := m.chain
	m.chain = append(slices.Clone(old), callable.steps...)
	m.chain = append(m.chain, ev)
	defer func() {
		if m.blocked == "" {
			m.chain = old
		}
	}()
	if value, handled := m.standard(f, call, callee, args); handled {
		return value
	}
	if callee.fn != nil && (callee.pkg == nil || callee.pkg.Module == nil) {
		return m.stop(f.function, call.Lparen, "Standard-library operation has no registered HTTP path model: "+callee.name)
	}
	if callee.body == nil {
		return m.stop(f.function, call.Lparen, "Reached function body is unavailable: "+callee.name)
	}
	values := m.invoke(callee, args)
	if len(values) == 1 {
		return values[0]
	}
	return httpValue{kind: "tuple", items: values}
}
