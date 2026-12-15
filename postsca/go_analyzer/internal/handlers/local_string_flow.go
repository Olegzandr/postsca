package handlers

import (
	"context"
	"fmt"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"slices"

	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/types/typeutil"
)

type LocalStringFlow struct{}

func (LocalStringFlow) Capabilities() []protocol.Capability {
	var caps []protocol.Capability
	for _, relation := range []string{"derived_from", "content_preserved"} {
		caps = append(caps, protocol.Capability{HandlerID: "data_flow.local_string", Kind: "data_flow", Relation: relation,
			Binding: protocol.CapabilityBinding{Symbol: protocol.SymbolSelector{Form: "go_function"},
				Subject: "argument", At: "same_operation", Source: "local_function_result_0"}})
	}
	return caps
}

// A fact describes the selected value expression relative to one particular
// local function result. It makes no claim about callers' rights or domains.
type StringFlowFact struct {
	Shape    string // identity, appended_suffix, independent_literal, or unknown
	Text     string // constant suffix or independent literal, when applicable
	Reason   string
	Evidence []protocol.Evidence
}

func (LocalStringFlow) Check(ctx context.Context, session *program.Session, req protocol.ConditionRequest) protocol.ConditionResponse {
	f := req.Condition.StringFlow
	fact := AnalyzeLocalString(ctx, session, f.Source, req.Condition.Binding, f.Index)
	const scope = "On normal return from the selected source call, "
	switch fact.Shape {
	case "identity":
		return protocol.Result(req, "TRUE", "local_string_flow", scope+"the selected argument receives that string result unchanged", fact.Evidence...)
	case "appended_suffix":
		if f.Relation == "derived_from" {
			return protocol.Result(req, "TRUE", "local_string_flow", scope+"the selected argument depends on the result plus a verified string suffix", fact.Evidence...)
		}
		return protocol.Result(req, "FALSE", "local_string_changed", scope+"a nonempty string suffix changes the content on this argument path", fact.Evidence...)
	case "independent_literal":
		return protocol.Result(req, "FALSE", "local_string_no_flow", scope+"this argument receives an independent string on the inspected path", fact.Evidence...)
	default:
		return protocol.Result(req, "UNKNOWN", "local_string_flow_unknown", fact.Reason, fact.Evidence...)
	}
}

type stringFunction struct {
	pkg  *packages.Package
	fn   *types.Func
	decl *ast.FuncDecl
}

type stringValue struct {
	shape string
	text  string
	steps []protocol.Evidence
}

type stringModel struct {
	ctx            context.Context
	session        *program.Session
	functions      map[*types.Func]stringFunction
	source, target *types.Func
	argument       int
	active         map[*types.Func]bool
	sourceEvidence []protocol.Evidence
	targetEvidence protocol.Evidence
	done           bool
	fact           StringFlowFact
}

// AnalyzeLocalString handles one direct call in main. Both API declarations
// belong to this application module. Flow starts with the result of the
// selected source invocation on normal return, regardless of its contents.
func AnalyzeLocalString(ctx context.Context, session *program.Session, source, target protocol.Binding, index int) StringFlowFact {
	m := stringModel{ctx: ctx, session: session, argument: index, functions: map[*types.Func]stringFunction{},
		active: map[*types.Func]bool{}, fact: StringFlowFact{Shape: "unknown"}}
	roots, all, err := session.Load(ctx)
	if err != nil {
		m.fact.Reason = err.Error()
		return m.fact
	}
	m.source, m.target = resolveOperationSymbol(all[source.Package], source).fn, resolveOperationSymbol(all[target.Package], target).fn
	if source.Module != target.Module || m.source == nil || m.target == nil || m.source == m.target ||
		!all[source.Package].Module.Main || !all[target.Package].Module.Main {
		m.fact.Reason = "The source and target must be distinct top-level functions in the selected application module"
		return m.fact
	}
	srcSig, dstSig := m.source.Signature(), m.target.Signature()
	if srcSig.Recv() != nil || srcSig.Params().Len() != 0 || srcSig.Results().Len() != 1 ||
		!types.Identical(srcSig.Results().At(0).Type(), types.Typ[types.String]) || dstSig.Recv() != nil || dstSig.Variadic() ||
		index < 0 || index >= dstSig.Params().Len() || !types.Identical(dstSig.Params().At(index).Type(), types.Typ[types.String]) {
		m.fact.Reason = "The source must return one string and the target must have the exact requested nonvariadic string parameter"
		return m.fact
	}
	var entry *types.Func
	for _, pkg := range roots {
		if pkg.Name != "main" || pkg.Module == nil || !pkg.Module.Main {
			continue
		}
		if entry != nil {
			m.fact.Reason = "The local fragment needs one selected main"
			return m.fact
		}
		entry, _ = pkg.Types.Scope().Lookup("main").(*types.Func)
	}
	counts := map[*types.Func]int{}
	var call *ast.CallExpr
	var owner *types.Func
	for _, pkg := range all {
		if pkg.Module == nil || !pkg.Module.Main || pkg.Module.Path != source.Module || pkg.TypesInfo == nil {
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
				m.functions[fn] = stringFunction{pkg, fn, f}
				ast.Inspect(f.Body, func(n ast.Node) bool {
					if c, ok := n.(*ast.CallExpr); ok {
						callee := typeutil.StaticCallee(pkg.TypesInfo, c)
						if callee == m.source || callee == m.target {
							counts[callee]++
							if callee == m.target {
								call, owner = c, fn
							}
						}
					}
					return true
				})
			}
		}
	}
	main, ok := m.functions[entry]
	if !ok || counts[m.target] != 1 || counts[m.source] != 1 || owner != entry {
		m.fact.Reason = "The typed source must have one direct result site and one distinct target call in the selected main"
		return m.fact
	}
	m.targetEvidence = m.evidence(main, call.Lparen, fmt.Sprintf("Inspect %s argument[%d] at this direct call", m.target.FullName(), index))
	m.run(main, nil)
	if !m.done {
		m.fail(main, main.fn.Pos(), "The selected argument could not be established in the linear local fragment")
	}
	return m.fact
}

func (m *stringModel) evidence(f stringFunction, pos token.Pos, detail string) protocol.Evidence {
	ev, err := m.session.Evidence(f.pkg.Fset, pos, detail)
	if err != nil {
		m.done, m.fact.Shape, m.fact.Reason = true, "unknown", err.Error()
		return protocol.Evidence{}
	}
	ev.Function = f.fn.FullName()
	return ev
}

func (m *stringModel) fail(f stringFunction, pos token.Pos, reason string) stringValue {
	if !m.done {
		ev := m.evidence(f, pos, reason)
		if !m.done {
			m.done = true
			m.fact = StringFlowFact{Shape: "unknown", Reason: reason,
				Evidence: slices.Concat([]protocol.Evidence{m.targetEvidence}, m.sourceEvidence, []protocol.Evidence{ev})}
		}
	}
	return stringValue{}
}

func (m *stringModel) step(v stringValue, f stringFunction, pos token.Pos, detail string) stringValue {
	v.steps = append(slices.Clone(v.steps), m.evidence(f, pos, detail))
	return v
}

type stringFrame map[*types.Var]stringValue

func (m *stringModel) run(f stringFunction, args []stringValue) stringValue {
	if m.ctx.Err() != nil || m.active[f.fn] || len(m.active) >= 64 {
		return m.fail(f, f.fn.Pos(), "The wrapper chain is recursive, exceeds the local depth bound, or was cancelled")
	}
	m.active[f.fn] = true
	defer delete(m.active, f.fn)
	frame := stringFrame{}
	results := f.fn.Signature().Results()
	if results.Len() == 1 {
		result := results.At(0)
		if result.Name() != "" && result.Name() != "_" && types.Identical(result.Type(), types.Typ[types.String]) {
			frame[result] = m.step(stringValue{shape: "independent_literal"}, f, result.Pos(),
				"Named string result "+result.Name()+" starts with the empty string")
		}
	}
	for i, arg := range args {
		param := f.fn.Signature().Params().At(i)
		frame[param] = m.step(arg, f, param.Pos(), fmt.Sprintf("Bind argument[%d] to parameter %s", i, param.Name()))
	}
	for _, stmt := range f.decl.Body.List {
		if m.done {
			break
		}
		switch x := stmt.(type) {
		case *ast.AssignStmt:
			if len(x.Lhs) != 1 || len(x.Rhs) != 1 || x.Tok != token.DEFINE && x.Tok != token.ASSIGN {
				return m.fail(f, x.Pos(), "Only single local assignments have a modeled value chain")
			}
			id, ok := x.Lhs[0].(*ast.Ident)
			if !ok {
				return m.fail(f, x.Pos(), "Writing through an object is outside local string assignments")
			}
			v := m.eval(f, x.Rhs[0], frame)
			m.bind(f, id, frame, v)
		case *ast.DeclStmt:
			d, ok := x.Decl.(*ast.GenDecl)
			if !ok || d.Tok != token.VAR {
				return m.fail(f, x.Pos(), "Unmodeled declaration in a string wrapper")
			}
			for _, spec := range d.Specs {
				v := spec.(*ast.ValueSpec)
				if len(v.Names) != 1 || len(v.Values) != 1 {
					return m.fail(f, v.Pos(), "A local string needs one definition")
				}
				value := m.eval(f, v.Values[0], frame)
				m.bind(f, v.Names[0], frame, value)
			}
		case *ast.ExprStmt:
			m.eval(f, x.X, frame)
		case *ast.ReturnStmt:
			if len(x.Results) == 0 {
				if results.Len() == 0 {
					return stringValue{}
				}
				if results.Len() == 1 {
					result := results.At(0)
					if v, ok := frame[result]; ok {
						return m.step(v, f, x.Return, "Return named result "+result.Name()+" from "+f.fn.FullName())
					}
				}
				return m.fail(f, x.Return, "The bare return does not identify one modeled named string result")
			}
			if len(x.Results) != 1 {
				return m.fail(f, x.Pos(), "Only single string return values are supported")
			}
			v := m.eval(f, x.Results[0], frame)
			return m.step(v, f, x.Return, "Return this value from "+f.fn.FullName())
		case *ast.EmptyStmt:
		default:
			return m.fail(f, stmt.Pos(), fmt.Sprintf("Unresolved control flow or effect %T on this local value path", stmt))
		}
	}
	return stringValue{}
}

func (m *stringModel) bind(f stringFunction, id *ast.Ident, frame stringFrame, v stringValue) {
	if m.done || id.Name == "_" {
		return
	}
	local, _ := f.pkg.TypesInfo.ObjectOf(id).(*types.Var)
	if local == nil || local.Parent() == f.pkg.Types.Scope() {
		m.fail(f, id.Pos(), "The assignment is not to a local variable")
		return
	}
	frame[local] = m.step(v, f, id.Pos(), "Assign value to local "+id.Name)
}

func (m *stringModel) eval(f stringFunction, expr ast.Expr, frame stringFrame) stringValue {
	if m.done {
		return stringValue{}
	}
	info := f.pkg.TypesInfo
	if cv := info.Types[expr].Value; cv != nil && cv.Kind() == constant.String {
		return m.step(stringValue{shape: "independent_literal", text: constant.StringVal(cv)}, f, expr.Pos(), "Independent constant string expression")
	}
	switch x := ast.Unparen(expr).(type) {
	case *ast.Ident:
		local, _ := info.ObjectOf(x).(*types.Var)
		if v, ok := frame[local]; ok {
			return v
		}
	case *ast.BinaryExpr:
		if x.Op == token.ADD {
			left := m.eval(f, x.X, frame)
			suffix := info.Types[x.Y].Value
			if !m.done && suffix != nil && suffix.Kind() == constant.String {
				value := constant.StringVal(suffix)
				if left.shape == "identity" && value != "" {
					left.shape = "appended_suffix"
				}
				left.text += value
				return m.step(left, f, x.OpPos, fmt.Sprintf("Append constant string suffix %q", value))
			}
		}
	case *ast.CallExpr:
		return m.call(f, x, frame)
	}
	return m.fail(f, expr.Pos(), "Value definition is not a verified local string assignment, constant suffix, or direct wrapper")
}

func (m *stringModel) call(f stringFunction, call *ast.CallExpr, frame stringFrame) stringValue {
	fn := typeutil.StaticCallee(f.pkg.TypesInfo, call)
	callee, ok := m.functions[fn]
	if !ok || fn.Signature().Recv() != nil || fn.Signature().Variadic() || len(call.Args) != fn.Signature().Params().Len() {
		return m.fail(f, call.Lparen, "Opaque, external, indirect, or non-scalar call on the selected string path")
	}
	args := make([]stringValue, len(call.Args))
	for i, expr := range call.Args {
		args[i] = m.eval(f, expr, frame)
		if m.done {
			return stringValue{}
		}
	}
	switch fn {
	case m.source:
		if len(m.sourceEvidence) != 0 {
			return m.fail(f, call.Lparen, "Multiple activations of the selected source cannot identify a single value")
		}
		m.sourceEvidence = []protocol.Evidence{
			m.evidence(callee, callee.decl.Name.Pos(), "Declaration of the selected source returning one string"),
			m.evidence(f, call.Lparen, "Select result[0] of "+fn.FullName()+" on normal return from this call")}
		return stringValue{shape: "identity"}
	case m.target:
		if len(m.sourceEvidence) == 0 {
			return m.fail(f, call.Lparen, "No selected source result established before this target call")
		}
		value := args[m.argument]
		if value.shape == "" {
			return m.fail(f, call.Args[m.argument].Pos(), "The selected argument has no established string value on this path")
		}
		value = m.step(value, f, call.Args[m.argument].Pos(), fmt.Sprintf("Selected argument[%d] of %s", m.argument, fn.FullName()))
		if !m.done {
			m.done = true
			m.fact = StringFlowFact{Shape: value.shape, Text: value.text,
				Evidence: slices.Concat([]protocol.Evidence{m.targetEvidence}, m.sourceEvidence, value.steps)}
		}
		return stringValue{}
	default:
		if fn.Signature().Results().Len() == 0 && len(callee.decl.Body.List) == 0 {
			return stringValue{}
		}
		if fn.Signature().Results().Len() != 1 || !types.Identical(fn.Signature().Results().At(0).Type(), types.Typ[types.String]) {
			return m.fail(f, call.Lparen, "The local wrapper has no single string result or has unverified effects")
		}
		for p := range fn.Signature().Params().Variables() {
			if !types.Identical(p.Type(), types.Typ[types.String]) {
				return m.fail(f, call.Lparen, "The wrapper has a non-string parameter")
			}
		}
		return m.step(m.run(callee, args), f, call.Lparen, "Receive returned value from "+fn.FullName())
	}
}
