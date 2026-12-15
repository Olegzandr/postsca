package handlers

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"maps"
	"slices"

	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/types/typeutil"
)

// Origin describes the argument expression at this compiled call. Only Entry
// establishes a value on an independently followed path from the program entry.
type hostInput struct {
	Origin      string              `json:"origin"`
	Parameter   *int                `json:"parameter,omitempty"`
	Producer    string              `json:"producer,omitempty"`
	ResultIndex *int                `json:"result_index,omitempty"`
	DirectEntry bool                `json:"direct_at_caller_entry,omitempty"`
	Projection  *hostProjection     `json:"projection,omitempty"`
	Authority   *hostAuthority      `json:"authority_source,omitempty"`
	Callers     []hostCaller        `json:"project_callers,omitempty"`
	Evidence    []protocol.Evidence `json:"evidence"`
	Entry       *hostEntry          `json:"entry,omitempty"`
}

type hostEntry struct {
	hostEntryValue
	Evidence []protocol.Evidence `json:"evidence"`
	caller   propertyFunction
	op       [3]string
}

type hostEntryValue struct {
	Text     string `json:"text,omitempty"`
	ArgIndex int    `json:"argv_index,omitempty"`
	Class    string `json:"wire_class,omitempty"`
}

type hostCaller struct {
	Site       protocol.Evidence    `json:"site"`
	Parameter  *int                 `json:"forwarded_parameter,omitempty"`
	Rules      []hostLocalRule      `json:"input_rules,omitempty"`
	FileSource *hostFileSource      `json:"file_source,omitempty"`
	SMTPSource *smtpRecipientSource `json:"smtp_source,omitempty"`
}

// Extend a local provenance receipt by one typed application call. The edge
// records where the argument is supplied; it cannot grant input admissibility.
func addHostCallers(s *program.Session, all map[string]*packages.Package, subjects map[*types.Func][]*hostInput, image *executableInventory) {
	if len(subjects) == 0 {
		return
	}
	defs := propertyFunctions(all)
	var uses hostUses
	smtp := smtpInputSources(s, all["github.com/emersion/go-smtp"])
	for _, path := range slices.Sorted(maps.Keys(all)) {
		pkg := all[path]
		if pkg.Module == nil || !pkg.Module.Main || pkg.TypesInfo == nil {
			continue
		}
		for _, file := range pkg.Syntax {
			for _, d := range file.Decls {
				decl, ok := d.(*ast.FuncDecl)
				if !ok || decl.Body == nil {
					continue
				}
				fn := propertyFunction{pkg, pkg.TypesInfo.Defs[decl.Name].(*types.Func), decl}
				ast.Inspect(decl.Body, func(n ast.Node) bool {
					if _, literal := n.(*ast.FuncLit); literal {
						return false
					}
					call, ok := n.(*ast.CallExpr)
					if !ok {
						return true
					}
					target := typeutil.StaticCallee(pkg.TypesInfo, call)
					for _, input := range subjects[target] {
						if input.Parameter == nil || *input.Parameter >= len(call.Args) || len(input.Callers) >= 8 {
							continue
						}
						// A method expression has an extra receiver argument.
						offset := 0
						if sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr); ok {
							if selection := pkg.TypesInfo.Selections[sel]; selection != nil && selection.Kind() == types.MethodExpr {
								offset = 1
							}
						}
						if *input.Parameter+offset >= len(call.Args) {
							continue
						}
						arg := call.Args[*input.Parameter+offset]
						site, ok := hostPoint(s, fn, call.Lparen, "Direct typed caller supplying this parameter")
						if ok {
							parameter := hostParameter(fn, arg, call)
							rules := hostLocalRules(s, fn, call, arg, defs)
							if parameter != nil && input.Projection != nil && input.Projection.Delimiter == '@' {
								for _, rule := range smtp.callerRules(s, fn, *parameter, defs) {
									rule.Evidence = slices.Concat([]protocol.Evidence{site}, rule.Evidence)
									rules = append(rules, rule)
								}
							}
							caller := hostCaller{Site: site, Parameter: parameter, Rules: rules}
							if parameter != nil && input.Projection != nil && input.Projection.Success != nil && input.Projection.Delimiter == '@' && len(smtp.grammar) > 0 {
								for _, rule := range rules {
									if rule.Kind != "smtp_mailbox_domain" || rule.Callback != "Rcpt" {
										continue
									}
									if uses == nil {
										uses = hostUseIndex(defs, smtp.server)
									}
									caller.SMTPSource = smtp.recipientSource(s, fn, *parameter, call, defs, uses, image)
								}
							}
							if input.DirectEntry && len(rules) == 1 && preservesDNSField(&rules[0]) {
								if uses == nil {
									uses = hostUseIndex(defs, smtp.server)
								}
								caller.FileSource = uses.configuredInput(s, fn, rules[0], defs)
								if caller.FileSource != nil {
									caller.FileSource.Evidence = append(caller.FileSource.Evidence, site)
								}
							}
							input.Callers = append(input.Callers, caller)
						}
					}
					return true
				})
			}
		}
	}
}

func hostConversion(op [3]string) bool {
	return op[0] == netModule && op[1] == netModule+"/idna" && (op[2] == "ToASCII" || op[2] == "ToUnicode")
}

// A direct typed source path does not depend on the compiler choosing to inline
// the operation. The planner still needs its separate, same-site call fact.
func hostEntrySites(s *program.Session, all map[string]*packages.Package, ops []protocol.Binding, blocked map[string]bool) []inlineReceipt {
	var out []inlineReceipt
	targets := map[*types.Func][3]string{}
	for _, binding := range ops {
		op := [3]string{binding.Module, binding.Package, binding.Symbol}
		pkg := all[binding.Package]
		if !hostConversion(op) || pkg == nil || pkg.Module == nil || pkg.Module.Replace != nil || blocked[binding.Package] {
			continue
		}
		if fn := resolveOperationSymbol(pkg, binding).fn; fn != nil && ordinaryGoBody(pkg, fn) {
			targets[fn] = op
		}
	}
	if len(targets) > 0 {
		entries := entryHostInputs(s, all, targets)
		for call, entry := range entries {
			site := entry.Evidence[len(entry.Evidence)-1]
			input := describeHostInput(s, entry.caller.pkg, entry.caller.decl, call, entries)
			if input != nil {
				out = append(out, inlineReceipt{Operation: entry.op, Site: site, HostInput: input})
			}
		}
	}
	return out
}

func hostConstant(info *types.Info, expr ast.Expr) (string, bool) {
	value := info.Types[expr].Value
	if value == nil || value.Kind() != constant.String {
		return "", false
	}
	text := constant.StringVal(value)
	return text, len(text) > 0 && len(text) <= 253
}

func hostPoint(s *program.Session, fn propertyFunction, pos token.Pos, detail string) (protocol.Evidence, bool) {
	point, err := s.Evidence(fn.pkg.Fset, pos, detail)
	point.Function = fn.fn.FullName()
	if fn.pkg.Name == "main" {
		point.Function = "main." + fn.fn.Name()
	}
	return point, err == nil
}

// Go strings are immutable. Reassignment, taking the address of the variable
// or capture by another function can change which string the expression denotes.
func hostVariableUnchanged(fn propertyFunction, obj types.Object, from token.Pos, at ast.Node) bool {
	info := fn.pkg.TypesInfo
	isVar := func(expr ast.Expr) bool {
		id, ok := ast.Unparen(expr).(*ast.Ident)
		return ok && info.ObjectOf(id) == obj
	}
	changed := false
	ast.Inspect(fn.decl.Body, func(n ast.Node) bool {
		if n == nil || changed || n.Pos() >= at.Pos() {
			return false
		}
		switch v := n.(type) {
		case *ast.AssignStmt:
			// A string assignment takes effect after evaluation of the RHS.
			if v.End() > from && v.End() < at.Pos() {
				for _, lhs := range v.Lhs {
					changed = changed || isVar(lhs)
				}
			}
		case *ast.RangeStmt:
			changed = v.Tok == token.ASSIGN && (isVar(v.Key) || isVar(v.Value))
		case *ast.UnaryExpr:
			changed = v.Op == token.AND && isVar(v.X)
		case *ast.FuncLit:
			ast.Inspect(v.Body, func(n ast.Node) bool {
				id, ok := n.(*ast.Ident)
				changed = changed || (ok && info.ObjectOf(id) == obj)
				return !changed
			})
			return false
		}
		return !changed
	})
	return !changed
}

func hostParameter(fn propertyFunction, expr ast.Expr, at *ast.CallExpr) *int {
	id, ok := ast.Unparen(expr).(*ast.Ident)
	if !ok {
		return nil
	}
	obj := fn.pkg.TypesInfo.ObjectOf(id)
	params := fn.fn.Signature().Params()
	for i := 0; i < params.Len(); i++ {
		if params.At(i) == obj && hostVariableUnchanged(fn, obj, fn.decl.Pos(), at) {
			return &i
		}
	}
	return nil
}

func describeHostInput(s *program.Session, pkg *packages.Package, decl *ast.FuncDecl, call *ast.CallExpr, entries map[*ast.CallExpr]hostEntry) *hostInput {
	fn := propertyFunction{pkg, pkg.TypesInfo.Defs[decl.Name].(*types.Func), decl}
	arg := call.Args[0]
	point, ok := hostPoint(s, fn, arg.Pos(), "Argument of this typed hostname conversion in the selected build")
	if !ok {
		return nil
	}
	input := &hostInput{Origin: "expression", Evidence: []protocol.Evidence{point}}
	if entry, found := entries[call]; found {
		input.Entry = &entry
	}
	if _, known := hostConstant(pkg.TypesInfo, arg); known {
		input.Origin = "constant"
		return input
	}
	if index := hostParameter(fn, arg, call); index != nil {
		input.Origin, input.Parameter = "parameter", index
		input.DirectEntry = firstHostOperation(fn, call)
		return input
	}
	id, ok := ast.Unparen(arg).(*ast.Ident)
	if !ok {
		return input
	}
	obj := pkg.TypesInfo.ObjectOf(id)
	if input.Entry == nil {
		if authority := localAuthoritySource(s, fn, call, obj, point); authority != nil {
			input.Authority = authority
			return input
		}
	}
	for _, stmt := range decl.Body.List {
		assign, ok := stmt.(*ast.AssignStmt)
		if !ok || assign.End() >= call.Pos() || assign.Tok != token.DEFINE || len(assign.Rhs) != 1 {
			continue
		}
		producer, ok := ast.Unparen(assign.Rhs[0]).(*ast.CallExpr)
		if !ok {
			continue
		}
		callee := typeutil.StaticCallee(pkg.TypesInfo, producer)
		if callee == nil || callee.Pkg() == nil || !hostVariableUnchanged(fn, obj, assign.End(), call) {
			continue
		}
		for i, lhs := range assign.Lhs {
			bound, ok := lhs.(*ast.Ident)
			if !ok || pkg.TypesInfo.Defs[bound] != obj {
				continue
			}
			where, ok := hostPoint(s, fn, producer.Lparen, "Typed producer of the result used as the conversion argument")
			if !ok {
				return input
			}
			input.Origin, input.Producer, input.ResultIndex = "call_result", callee.FullName(), &i
			if callee.Pkg().Name() == "main" && callee.Signature().Recv() == nil {
				input.Producer = "main." + callee.Name()
			}
			input.Evidence = append(input.Evidence, where)
			if len(producer.Args) == 1 {
				input.Parameter = hostParameter(fn, producer.Args[0], producer)
				if input.Parameter != nil && callee.Pkg() == pkg.Types {
					input.Projection = returnedHostSuffix(s, pkg, callee, i)
					if p := input.Projection; p != nil && !bindHostSuffix(s, fn, assign, hostIdent(pkg.TypesInfo, producer.Args[0]), call, p.Success) {
						p.Success = nil
					}
				}
			}
			return input
		}
	}
	return input
}

// Only defer registration with inert arguments may precede the conversion.
// The deferred body runs on return. This describes the local API boundary.
func firstHostOperation(fn propertyFunction, target *ast.CallExpr) bool {
	for _, stmt := range fn.decl.Body.List {
		switch st := stmt.(type) {
		case *ast.DeferStmt:
			callee := typeutil.StaticCallee(fn.pkg.TypesInfo, st.Call)
			if callee == nil || callee.Signature().Recv() != nil {
				return false
			}
			for _, arg := range st.Call.Args {
				if ptr, ok := ast.Unparen(arg).(*ast.UnaryExpr); ok && ptr.Op == token.AND {
					arg = ptr.X
				}
				if _, ok := ast.Unparen(arg).(*ast.Ident); !ok && fn.pkg.TypesInfo.Types[arg].Value == nil {
					return false
				}
			}
		default:
			return hostStatementCall(stmt) == target
		}
	}
	return false
}

// Follow the prefix from main that the selected build proves will execute.
// A callee parameter alone cannot establish the values admitted at the call.
func entryHostInputs(s *program.Session, all map[string]*packages.Package, targets map[*types.Func][3]string) map[*ast.CallExpr]hostEntry {
	out := map[*ast.CallExpr]hostEntry{}
	roots := []*packages.Package{}
	for _, pkg := range all {
		if pkg.Name == "main" && pkg.Module != nil && pkg.Module.Main {
			roots = append(roots, pkg)
		}
	}
	defs := propertyFunctions(all)
	fn, ok := propertyMain(roots, defs)
	if !ok {
		return out
	}
	values := map[types.Object]hostEntryValue{}
	constrainedArgs := map[int]bool{}
	var evidence []protocol.Evidence
	for depth := 0; depth < 16; depth++ {
		if !ordinaryGoBody(fn.pkg, fn.fn) {
			return out
		}
		if call, entry := projectedHostEntry(s, fn, values, targets, evidence); call != nil {
			out[call] = entry
			return out
		}
		info := fn.pkg.TypesInfo
		textAt := func(expr ast.Expr) (hostEntryValue, bool) {
			if id, ok := ast.Unparen(expr).(*ast.Ident); ok {
				if value, known := values[info.ObjectOf(id)]; known {
					return value, true
				}
			}
			if text, ok := hostConstant(info, expr); ok {
				return hostEntryValue{Text: text}, true
			}
			// A bare process argument is a set of possible strings. Keep the
			// argv index and source location; do not generate or run inputs.
			idx, ok := ast.Unparen(expr).(*ast.IndexExpr)
			if !ok {
				return hostEntryValue{}, false
			}
			obj := pointerSlot(info, idx.X)
			if obj == nil || obj.Pkg() == nil || obj.Pkg().Path() != "os" || obj != obj.Pkg().Scope().Lookup("Args") {
				return hostEntryValue{}, false
			}
			v := info.Types[idx.Index].Value
			if v == nil || v.Kind() != constant.Int {
				return hostEntryValue{}, false
			}
			n, fits := constant.Int64Val(v)
			if !fits || n < 1 || n > 64 || constrainedArgs[int(n)] || !stableCLIRead(all, idx) {
				return hostEntryValue{}, false
			}
			return hostEntryValue{ArgIndex: int(n)}, true
		}
		var next propertyFunction
		pending := fn.decl.Body.List
		if selected, points := boundConfigField(s, fn, values); selected != nil {
			for _, v := range values {
				if v.Class != "" {
					constrainedArgs[v.ArgIndex] = true
				}
			}
			evidence = append(evidence, points...)
			pending = []ast.Stmt{selected}
		}
		for len(pending) > 0 {
			stmt := pending[0]
			pending = pending[1:]
			if point, pass := passingWireRunes(s, fn, stmt, values, defs); pass {
				for _, v := range values {
					if v.Class != "" {
						constrainedArgs[v.ArgIndex] = true
					}
				}
				evidence = append(evidence, point)
				continue
			}
			var expr ast.Expr
			switch st := stmt.(type) {
			case *ast.EmptyStmt:
				continue
			case *ast.BlockStmt:
				pending = slices.Concat(st.List, pending)
				continue
			case *ast.IfStmt:
				branch, known := selectedConstantBranch(info, st)
				if !known {
					return out
				}
				point, ok := hostPoint(s, fn, st.Cond.Pos(), "Compile-time guard in this build: "+info.Types[st.Cond].Value.ExactString())
				if !ok {
					return out
				}
				evidence = append(evidence, point)
				var prefix []ast.Stmt
				if st.Init != nil {
					prefix = append(prefix, st.Init)
				}
				if branch != nil {
					prefix = append(prefix, branch)
				}
				pending = slices.Concat(prefix, pending)
				continue
			case *ast.AssignStmt:
				if len(st.Rhs) != 1 {
					return out
				}
				expr = st.Rhs[0]
				if value, known := textAt(expr); known && st.Tok == token.DEFINE && len(st.Lhs) == 1 {
					id, ok := st.Lhs[0].(*ast.Ident)
					if !ok || info.Defs[id] == nil {
						return out
					}
					point, ok := hostPoint(s, fn, expr.Pos(), "Source of an unchanged string on the selected entry path")
					if !ok {
						return out
					}
					evidence = append(evidence, point)
					values[info.Defs[id]] = value
					continue
				}
				for _, lhs := range st.Lhs {
					if _, simple := lhs.(*ast.Ident); !simple {
						return out
					}
				}
			case *ast.ExprStmt:
				expr = st.X
			case *ast.ReturnStmt:
				if len(st.Results) != 1 {
					return out
				}
				expr = st.Results[0]
			default:
				return out
			}
			call, ok := ast.Unparen(expr).(*ast.CallExpr)
			if !ok {
				return out
			}
			callee := typeutil.StaticCallee(info, call)
			if callee == nil || callee.Signature().Recv() != nil || callee.Signature().Variadic() ||
				callee.Signature().TypeParams().Len() != 0 || callee.Signature().Params().Len() != len(call.Args) {
				return out
			}
			arguments := map[types.Object]hostEntryValue{}
			for i, arg := range call.Args {
				text, known := textAt(arg)
				if !known {
					return out
				}
				arguments[callee.Signature().Params().At(i)] = text
			}
			point, ok := hostPoint(s, fn, call.Lparen, "Direct call on an unconditional entry path with preserved string values")
			if !ok {
				return out
			}
			evidence = append(evidence, point)
			if hostConversion(targets[callee]) && len(call.Args) == 1 {
				out[call] = hostEntry{hostEntryValue: arguments[callee.Signature().Params().At(0)], Evidence: evidence, caller: fn, op: targets[callee]}
				return out
			}
			next, values = defs[callee], arguments
			break
		}
		if next.decl == nil {
			return out
		}
		fn = next
	}
	return out
}
