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

// OperationReachable starts at entry to one main. It follows a call only after
// its receiver and arguments have been evaluated. To advance past a call the
// inspected callee must also return. An opaque prefix cannot prove reachability.
type OperationReachable struct{}

func (OperationReachable) Capabilities() []protocol.Capability {
	caps := OperationPresent{}.Capabilities()
	for i := range caps {
		caps[i].HandlerID, caps[i].State = "operation.reachable", "reachable"
	}
	return caps
}

type reachSearch struct {
	ctx                  context.Context
	session              *program.Session
	request              protocol.ConditionRequest
	packages             map[string]*packages.Package
	target               *types.Func
	terminalRegistration *ast.CallExpr
	active               map[*types.Func]bool
	completed            map[*types.Func]bool
	chain                []protocol.Evidence
	scope                []protocol.Evidence
	answer               *protocol.ConditionResponse
}

func (OperationReachable) Check(ctx context.Context, session *program.Session, req protocol.ConditionRequest) (result protocol.ConditionResponse) {
	if session.HTTPInstance != nil {
		m := analyzeArgumentPath(ctx, session, req.Condition.Binding, true)
		if m.hit == nil {
			return protocol.Result(req, "UNKNOWN", "instance_not_replayed", "The selected call instance could not be replayed: "+m.blocked, m.chain...)
		}
		result := protocol.Result(req, "TRUE", "reachable_call_chain", "This selected instance is reached in the recorded finite main/admitted-request variant; no actual execution or network exposure is asserted", m.hit.chain...)
		if m.hit.scope == "admitted_request" {
			indices := make([]int, len(m.hit.chain))
			for i := range indices {
				indices[i] = i
			}
			result.Basis.HTTPPath = m.proof(len(indices)-1, indices)
		}
		return result
	}
	roots, all, err := session.Load(ctx)
	if err != nil {
		return protocol.Result(req, "ERROR", "package_load_error", err.Error())
	}
	b := req.Condition.Binding
	symbol := resolveOperationSymbol(all[b.Package], b)
	if session.CallCoverage {
		defer func() {
			if result.Status == "FALSE" || result.Status == "UNKNOWN" {
				if absence := provenCallAbsence(ctx, session, req, all, symbol); absence != nil {
					result = *absence
				}
			}
			if result.Status == "UNKNOWN" && symbol.fn != nil && !symbol.specialized {
				result.Basis.Evidence = append(result.Basis.Evidence, handlerArgumentSites(session, all, symbol.fn)...)
				if point := xpathResultContract(session, all[b.Package], symbol.fn); point != nil {
					result.Basis.Evidence = append(result.Basis.Evidence, *point)
				}
			}
		}()
	}
	if symbol.fn == nil || symbol.specialized {
		return protocol.Result(req, "UNKNOWN", "reachability_incomplete", "No exact non-specialized declaration resolved in the profiled module and package")
	}
	if _, reason := symbol.declaringPackage(all, b.Module); reason != "" {
		return protocol.Result(req, "UNKNOWN", "reachability_incomplete", reason)
	}
	var main *types.Func
	for _, pkg := range roots {
		if pkg.Name != "main" || pkg.Types == nil || pkg.Module == nil || !pkg.Module.Main {
			continue
		}
		fn, _ := pkg.Types.Scope().Lookup("main").(*types.Func)
		if fn != nil {
			if main != nil {
				return protocol.Result(req, "UNKNOWN", "reachability_incomplete", "Select one main package to define the root of this search")
			}
			main = fn
		}
	}
	if main == nil {
		return protocol.Result(req, "UNKNOWN", "reachability_incomplete", "The selected package scope contains no main entry point")
	}
	s := &reachSearch{ctx: ctx, session: session, request: req, packages: all, target: symbol.fn.Origin(),
		active: map[*types.Func]bool{}, completed: map[*types.Func]bool{}}
	pkg := all[main.Pkg().Path()]
	s.chain = append(s.chain, s.location(pkg, main, main.Pos(), "Entry of the selected main (after package initialization)"))
	s.enter(main)
	if s.answer != nil {
		if session.HTTPPaths && s.answer.Status == "UNKNOWN" {
			// The standard framework supplies a callback edge only after a
			// particular handler/mux is actually passed to serving. This model
			// also follows function-valued wrapper arguments in their context.
			http, branched := checkCallOutcomePaths(ctx, session, req)
			if branched != nil {
				if branched.Status == "UNKNOWN" {
					branched.Basis.Evidence = append(slices.Clone(s.answer.Basis.Evidence), branched.Basis.Evidence...)
					if session.CallCoverage && all[b.Package].Module != nil {
						branched.Basis.Evidence = append(branched.Basis.Evidence, httpRouteSites(ctx, session, all, symbol.fn, req)...)
					}
				}
				return *branched
			}
			if http.hit != nil {
				result := protocol.Result(req, "TRUE", "reachable_call_chain",
					"Conditional static path to the profiled call given a request delivered to the configured handler; server startup, execution and network exposure are not asserted", http.hit.chain...)
				indices := make([]int, len(http.hit.chain))
				for i := range indices {
					indices[i] = i
				}
				result.Basis.HTTPPath = http.proof(len(indices)-1, indices)
				return result
			}
			if http.blocked != "" {
				result := *s.answer
				result.Basis.Reason += "; HTTP path: " + http.blocked
				result.Basis.Evidence = append(slices.Clone(http.chain), result.Basis.Evidence...)
				result.Basis.Evidence = append(result.Basis.Evidence, http.startupEvidence...)
				if session.CallCoverage && all[b.Package].Module != nil {
					result.Basis.Evidence = append(result.Basis.Evidence, httpRouteSites(ctx, session, all, symbol.fn, req)...)
				}
				return result
			}
		}
		return *s.answer
	}
	reason := fmt.Sprintf("From entry of %s the complete direct-call search for package %s (tags %v) inspected every executable statement on the resolved path through %d typed function bodies. No invocation of %s is reachable in this scope.",
		main.FullName(), req.ProjectRef.Package, req.ProjectRef.Tags, len(s.completed), symbol.fn.FullName())
	return protocol.Result(req, "FALSE", "unreachable_from_main", reason, s.scope...)
}

func (s *reachSearch) location(pkg *packages.Package, fn *types.Func, pos token.Pos, detail string) protocol.Evidence {
	ev, err := s.session.Evidence(pkg.Fset, pos, detail)
	if err != nil {
		r := protocol.Result(s.request, "ERROR", "source_snapshot_missing", err.Error())
		s.answer = &r
	} else {
		ev.Function = fn.FullName()
	}
	return ev
}

func (s *reachSearch) stop(pkg *packages.Package, fn *types.Func, pos token.Pos, reason string) {
	if s.answer != nil {
		return
	}
	ev := s.location(pkg, fn, pos, reason)
	if s.answer == nil {
		r := protocol.Result(s.request, "UNKNOWN", "reachability_incomplete", reason, append(s.chain, ev)...)
		s.answer = &r
	}
}

func (s *reachSearch) enter(fn *types.Func) {
	if s.answer != nil || s.completed[fn] {
		return
	}
	if err := s.ctx.Err(); err != nil {
		r := protocol.Result(s.request, "ERROR", "cancelled", err.Error())
		s.answer = &r
		return
	}
	pkg := s.packages[fn.Pkg().Path()]
	var decl *ast.FuncDecl
	if pkg != nil && pkg.TypesInfo != nil {
		for _, file := range pkg.Syntax {
			for _, d := range file.Decls {
				if f, ok := d.(*ast.FuncDecl); ok && pkg.TypesInfo.Defs[f.Name] == fn {
					decl = f
					break
				}
			}
			if decl != nil {
				break
			}
		}
	}
	if decl == nil || decl.Body == nil || s.active[fn] {
		reason := "The reached function has no verified Go body, or is recursive: " + fn.FullName()
		r := protocol.Result(s.request, "UNKNOWN", "reachability_incomplete", reason, s.chain...)
		s.answer = &r
		return
	}
	s.scope = append(s.scope, s.location(pkg, fn, fn.Pos(), "Inspected reachable body of "+fn.FullName()))
	if len(s.chain) == 1 && pkg.Name == "main" && fn.Name() == "main" {
		// Ignoring the internal calls of a standard-library API is sound only
		// for the application declarations covered by this model.
		targetPkg := s.packages[s.target.Pkg().Path()]
		if targetPkg != nil && targetPkg.Module != nil && targetPkg.Module.Main {
			s.terminalRegistration = terminalLocalRegistration(pkg, decl.Body)
		}
	}
	s.active[fn] = true
	s.statements(pkg, fn, decl.Body.List)
	delete(s.active, fn)
	// Every branch handled below is compile-time fixed. No conclusion here
	// depends on the runtime values of the callee's parameters.
	if s.answer == nil {
		s.completed[fn] = true
	}
}

// A nonzero token propagates an unconditional transfer to the nearest loop
// or function. Branches with labels need a separate control-flow model.
func (s *reachSearch) statements(pkg *packages.Package, fn *types.Func, list []ast.Stmt) token.Token {
	for _, stmt := range list {
		if s.answer != nil {
			return 0
		}
		switch x := stmt.(type) {
		case *ast.EmptyStmt:
		case *ast.ExprStmt:
			s.expression(pkg, fn, x.X)
		case *ast.AssignStmt:
			if x.Tok != token.DEFINE && x.Tok != token.ASSIGN {
				s.stop(pkg, fn, x.Pos(), "Compound assignment is outside the verified path fragment")
				return 0
			}
			for _, left := range x.Lhs {
				if _, ok := left.(*ast.Ident); !ok {
					s.stop(pkg, fn, left.Pos(), "Writing through this expression may not complete")
					return 0
				}
			}
			for _, right := range x.Rhs {
				s.expression(pkg, fn, right)
			}
		case *ast.DeclStmt:
			d, ok := x.Decl.(*ast.GenDecl)
			if !ok || d.Tok != token.VAR && d.Tok != token.TYPE && d.Tok != token.CONST {
				s.stop(pkg, fn, x.Pos(), "Unverified declaration")
				return 0
			}
			if d.Tok == token.VAR {
				for _, spec := range d.Specs {
					for _, v := range spec.(*ast.ValueSpec).Values {
						s.expression(pkg, fn, v)
					}
				}
			}
		case *ast.BlockStmt:
			if transfer := s.statements(pkg, fn, x.List); transfer != 0 {
				return transfer
			}
		case *ast.RangeStmt:
			if s.rangeStatement(pkg, fn, x) {
				return token.RETURN
			}
		case *ast.BranchStmt:
			if x.Label == nil && (x.Tok == token.BREAK || x.Tok == token.CONTINUE) {
				return x.Tok
			}
			s.stop(pkg, fn, x.Pos(), "The destination of this branch is outside the verified path")
		case *ast.ReturnStmt:
			for _, v := range x.Results {
				s.expression(pkg, fn, v)
			}
			return token.RETURN
		case *ast.IfStmt:
			if x.Init != nil {
				s.statements(pkg, fn, []ast.Stmt{x.Init})
			}
			next, known := selectedConstantBranch(pkg.TypesInfo, x)
			if !known {
				s.expression(pkg, fn, x.Cond)
				s.stop(pkg, fn, x.Cond.Pos(), "The value of this branch guard is not established on the path from main")
				return 0
			}
			if next != nil {
				if transfer := s.statements(pkg, fn, []ast.Stmt{next}); transfer != 0 {
					return transfer
				}
			}
		default:
			s.stop(pkg, fn, x.Pos(), fmt.Sprintf("Control transfer or effect %T is outside the verified direct-call path", stmt))
		}
	}
	return 0
}

// A false guard without an else has a known, empty continuation.
// Callers evaluate the initializer before entering the selected branch.
func selectedConstantBranch(info *types.Info, stmt *ast.IfStmt) (ast.Stmt, bool) {
	value := info.Types[stmt.Cond].Value
	if value == nil || value.Kind() != constant.Bool {
		return nil, false
	}
	if constant.BoolVal(value) {
		return stmt.Body, true
	}
	return stmt.Else, true
}

func (s *reachSearch) expression(pkg *packages.Package, fn *types.Func, expr ast.Expr) {
	if s.answer != nil || pkg.TypesInfo.Types[expr].Value != nil {
		return
	}
	switch x := ast.Unparen(expr).(type) {
	case *ast.Ident, *ast.FuncLit:
		return // reading a value (including a closure) does not call it
	case *ast.CallExpr:
		s.call(pkg, fn, x)
	case *ast.UnaryExpr:
		if x.Op == token.AND || x.Op == token.NOT {
			s.expression(pkg, fn, x.X)
			return
		}
		s.stop(pkg, fn, x.Pos(), "Unverified unary operation on the path")
	case *ast.BinaryExpr:
		if x.Op == token.ADD {
			s.expression(pkg, fn, x.X)
			s.expression(pkg, fn, x.Y)
			return
		}
		s.stop(pkg, fn, x.Pos(), "Unverified binary operation on the path")
	case *ast.CompositeLit:
		switch pkg.TypesInfo.TypeOf(x).Underlying().(type) {
		case *types.Struct, *types.Slice, *types.Array:
			// Struct keys name fields; slice and array keys are constant indices.
		default:
			s.stop(pkg, fn, x.Pos(), "Construction outside the supported struct, slice or array literal forms")
			return
		}
		for _, field := range x.Elts {
			if kv, ok := field.(*ast.KeyValueExpr); ok {
				field = kv.Value
			}
			s.expression(pkg, fn, field)
		}
	case *ast.SelectorExpr:
		if pkg.TypesInfo.Selections[x] == nil {
			return // qualified name
		}
		s.stop(pkg, fn, x.Pos(), "Selector evaluation may involve a nil dereference")
	default:
		s.stop(pkg, fn, expr.Pos(), "Unverified evaluation before the selected call")
	}
}

func (s *reachSearch) call(pkg *packages.Package, caller *types.Func, call *ast.CallExpr) {
	// Function conversions and conversions between pointer types evaluate the
	// operand without calling the result or dereferencing the pointer. Other
	// conversions (such as slice to array pointer) can fail and stay opaque.
	if pkg.TypesInfo.Types[call.Fun].IsType() && len(call.Args) == 1 {
		_, isFunc := pkg.TypesInfo.TypeOf(call).Underlying().(*types.Signature)
		_, toPtr := pkg.TypesInfo.TypeOf(call).Underlying().(*types.Pointer)
		_, fromPtr := pkg.TypesInfo.TypeOf(call.Args[0]).Underlying().(*types.Pointer)
		if isFunc || toPtr && fromPtr {
			s.expression(pkg, caller, call.Args[0])
			return
		}
	}
	fn := typeutil.StaticCallee(pkg.TypesInfo, call)
	if fn == nil || fn.Pkg() == nil || interfaceDispatch(fn) {
		if id, ok := ast.Unparen(call.Fun).(*ast.Ident); ok && pkg.TypesInfo.ObjectOf(id) == types.Universe.Lookup("new") {
			// Go 1.26 also permits new(value). That argument executes before
			// allocation, unlike the type in the traditional new(T) form.
			if arg := call.Args[0]; !pkg.TypesInfo.Types[arg].IsType() {
				s.expression(pkg, caller, arg)
			}
			return
		}
		reason := "An unresolved dynamic call or unmodeled operation may affect reachability"
		if member, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr); ok {
			if selection := pkg.TypesInfo.Selections[member]; selection != nil {
				reason += ": " + selection.Obj().String()
			}
		}
		s.stop(pkg, caller, call.Lparen, reason)
		return
	}
	if fn.Signature().Recv() != nil {
		sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
		if !ok {
			s.stop(pkg, caller, call.Lparen, "The method receiver could not be resolved")
			return
		}
		member := pkg.TypesInfo.Selections[sel]
		if member == nil || member.Kind() != types.MethodVal || len(member.Index()) != 1 {
			s.stop(pkg, caller, call.Lparen, "The method requires indirect or promoted receiver evaluation")
			return
		}
		_, actualPtr := pkg.TypesInfo.TypeOf(sel.X).Underlying().(*types.Pointer)
		_, formalPtr := types.Unalias(fn.Signature().Recv().Type()).(*types.Pointer)
		if actualPtr && !formalPtr {
			s.stop(pkg, caller, call.Lparen, "The value method needs a receiver pointer that has not been proved non-nil")
			return
		}
		s.expression(pkg, caller, sel.X)
	}
	for _, arg := range call.Args {
		s.expression(pkg, caller, arg)
	}
	if s.answer != nil {
		return
	}
	ev := s.location(pkg, caller, call.Lparen, "Direct invocation of "+fn.FullName())
	if s.answer != nil {
		return
	}
	s.chain = append(s.chain, ev)
	if fn.Origin() == s.target {
		r := protocol.Result(s.request, "TRUE", "reachable_call_chain",
			"Starting at the selected main, the typed direct calls reach the profiled operation at the last evidence location", s.chain...)
		s.answer = &r
	} else if call == s.terminalRegistration {
		ev.Detail = "The final statement of main registers this callback on a fresh local ServeMux. Its address does not escape, the registration does not invoke the callback, and main has no subsequent statement."
		s.scope = append(s.scope, ev)
	} else if why := httpDispatchBoundary(fn); why != "" {
		s.stop(pkg, caller, call.Lparen, why)
	} else {
		s.enter(fn.Origin())
	}
	s.chain = s.chain[:len(s.chain)-1]
}

func httpDispatchBoundary(fn *types.Func) string {
	if fn.Pkg().Path() != "net/http" {
		return ""
	}
	switch fn.FullName() {
	case "net/http.Handle", "net/http.HandleFunc", "(*net/http.ServeMux).Handle", "(*net/http.ServeMux).HandleFunc":
		return "Registration alone does not establish delivery to this handler; the direct-call search stops at this registration"
	case "net/http.Serve", "net/http.ServeTLS", "net/http.ListenAndServe", "net/http.ListenAndServeTLS",
		"(*net/http.Server).Serve", "(*net/http.Server).ServeTLS",
		"(*net/http.Server).ListenAndServe", "(*net/http.Server).ListenAndServeTLS",
		"(*net/http.ServeMux).ServeHTTP":
		return "The HTTP operation is reached; delivery to a particular handler on the served instance is unverified"
	}
	return ""
}
