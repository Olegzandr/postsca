package handlers

import (
	"context"
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"maps"
	"slices"
	"strings"
	"sync"

	"example.org/postsca-go-analyzer/internal/policyconfig"
	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/types/typeutil"
)

type coveredCall struct {
	caller propertyFunction
	call   *ast.CallExpr
}

type memberUse struct {
	pkg *packages.Package
	id  *ast.Ident
}

type callSurvey struct {
	calls       []coveredCall
	scope       []protocol.Evidence
	packages    []string
	externalUse []memberUse
	factories   []coveredCall
	gap         string
}

func executableRoot(roots []*packages.Package) bool {
	var entries []*packages.Package
	for _, root := range roots {
		if root.Name == "main" && root.Module != nil && root.Module.Main && root.Types != nil {
			if entry, ok := root.Types.Scope().Lookup("main").(*types.Func); ok && entry.Signature().Params().Len() == 0 && entry.Signature().Results().Len() == 0 {
				entries = append(entries, root)
			}
		}
	}
	linked := map[*packages.Package]bool{}
	packages.Visit(entries, func(pkg *packages.Package) bool { linked[pkg] = true; return true }, nil)
	return len(entries) > 0 && !slices.ContainsFunc(roots, func(pkg *packages.Package) bool { return !linked[pkg] })
}

// A direct callee and a stored method/function value both reference the
// declaration. Only the former is an enumerated invocation.
func calleeIdent(expr ast.Expr) *ast.Ident {
	switch fun := unwrappedOperationCallee(expr).(type) {
	case *ast.SelectorExpr:
		return fun.Sel
	case *ast.Ident:
		return fun
	}
	return nil
}

func (survey *callSurvey) receipt(b protocol.Binding, evidence *[]protocol.Evidence, sites []protocol.ReceiverInventory) *protocol.CallCoverage {
	indices := make([]int, 0, len(survey.scope))
	for _, location := range survey.scope {
		indices = append(indices, len(*evidence))
		*evidence = append(*evidence, location)
	}
	return &protocol.CallCoverage{Module: b.Module, Package: b.Package, Symbol: b.Symbol,
		Packages: survey.packages, Scope: indices, CallsComplete: true, StatesComplete: true, Sites: sites}
}

// Inspect typed sources including initializers and imported packages. An
// importer of an importer can use a method without importing its owner (type
// inference or promotion). An audited receiver also has to stay inside the
// inspected clients; receiver_inventory verifies every external owner-member
// use against the modeled allocations and uses before issuing a receipt.
func surveyCalls(ctx context.Context, session *program.Session, all map[string]*packages.Package, target *types.Func, auditedReceiver bool) (out callSurvey) {
	owner := target.Pkg().Path()
	method := target.Signature().Recv() != nil
	mayHaveReceiver := sync.OnceValue(func() bool { return receiverReferenced(all, target) })
	if !method && (target.Name() == "init" || target.Name() == "main" && target.Pkg().Name() == "main") {
		out.gap = "The Go runtime can invoke the selected entry implicitly"
		return
	}
	relevant := map[string]bool{}
	var importsOwner func(*packages.Package) bool
	importsOwner = func(pkg *packages.Package) bool {
		if known, ok := relevant[pkg.PkgPath]; ok {
			return known
		}
		matches := pkg.PkgPath == owner
		for _, dependency := range pkg.Imports {
			if !matches && importsOwner(dependency) {
				matches = true
			}
		}
		relevant[pkg.PkgPath] = matches
		return matches
	}
	for _, path := range slices.Sorted(maps.Keys(all)) {
		if err := ctx.Err(); err != nil {
			out.gap = err.Error()
			return
		}
		pkg := all[path]
		if pkg.Imports["plugin"] != nil || pkg.Module != nil && (len(pkg.OtherFiles) > 0 || pkg.Imports["unsafe"] != nil && !importsOwner(pkg)) {
			out.gap = "Native code, unsafe access or runtime-loaded packages in " + path + " prevent closing the Go invocation inventory"
			return
		}
		check := importsOwner(pkg) || pkg.Module != nil && pkg.Module.Main
		if !check {
			// An opaque client of a reflected or interface method can invoke it
			// without any reference to the owner's package. The inventory's
			// separately audited allocation boundary rules out that transfer.
			if method && !auditedReceiver {
				if _, ok := pkg.Imports["reflect"]; ok && mayHaveReceiver() {
					out.gap = "Receiver flow to reflective code in " + path + " is not established"
					return
				}
				if pkg.TypesInfo != nil {
					for _, sel := range pkg.TypesInfo.Selections {
						if fn, ok := sel.Obj().(*types.Func); ok && fn.Id() == target.Id() && interfaceDispatch(fn) && mayHaveReceiver() {
							out.gap = "Interface selection of " + target.Name() + " in " + path + " has an unresolved receiver"
							return
						}
					}
				}
			}
			continue
		}
		if pkg.TypesInfo == nil || len(pkg.Syntax) == 0 || len(pkg.Syntax) != len(pkg.CompiledGoFiles) {
			out.gap = "Incomplete typed source for " + path
			return
		}
		for _, name := range []string{"reflect", "unsafe", "plugin", "C"} {
			if _, ok := pkg.Imports[name]; ok {
				if name == "reflect" && (!method || auditedReceiver && path != owner || !mayHaveReceiver()) {
					// Ordinary reflection needs an actual receiver or function
					// value. Both must cross the audited boundary to be invoked.
					continue
				}
				out.gap = "Calls or receiver values through " + name + " in " + path + " are not accounted for"
				return
			}
		}
		if len(pkg.OtherFiles) != 0 {
			out.gap = "Non-Go sources in " + path + " can contain uninspected calls"
			return
		}
		out.packages = append(out.packages, path)
		for _, file := range pkg.Syntax {
			ev, err := session.Evidence(pkg.Fset, file.Pos(), "Inspected compiled source for all references to "+target.FullName())
			if err != nil {
				out.gap = err.Error()
				return
			}
			ev.Function = path + ".<source-scope>"
			out.scope = append(out.scope, ev)
			for _, decl := range file.Decls {
				caller := propertyFunction{pkg: pkg}
				if f, ok := decl.(*ast.FuncDecl); ok {
					caller.decl = f
					caller.fn, _ = pkg.TypesInfo.Defs[f.Name].(*types.Func)
					if f.Body == nil {
						out.gap = "Missing Go body for " + path + "." + f.Name.Name
						return
					}
				}
				direct := map[*ast.Ident]bool{}
				ast.Inspect(decl, func(n ast.Node) bool {
					if out.gap != "" {
						return false
					}
					switch item := n.(type) {
					case *ast.CallExpr:
						f := typeutil.StaticCallee(pkg.TypesInfo, item)
						if f != nil && f.Origin() == target {
							direct[calleeIdent(item.Fun)] = true
							out.calls = append(out.calls, coveredCall{caller, item})
						}
						if auditedReceiver && path != owner && f != nil && f.Pkg() == target.Pkg() && f.Name() == policyconfig.Factory {
							out.factories = append(out.factories, coveredCall{caller, item})
						}
					case *ast.Ident:
						obj := pkg.TypesInfo.Uses[item]
						if obj == nil || obj.Pkg() == nil {
							return true
						}
						if auditedReceiver && path != owner && obj.Pkg().Path() == owner {
							out.externalUse = append(out.externalUse, memberUse{pkg, item})
						}
						if f, ok := obj.(*types.Func); ok && !direct[item] {
							if f.Origin() == target || method && interfaceDispatch(f) && f.Id() == target.Id() {
								out.gap = fmt.Sprintf("Unresolved function value or interface selection of %s at %s", f.Name(), pkg.Fset.PositionFor(item.Pos(), false))
							}
						}
					}
					return true
				})
				if out.gap != "" {
					return
				}
			}
		}
	}
	out.gap = linknameGap(all, target)
	return
}

// A linkname can bypass the language-level import graph.
func linknameGap(all map[string]*packages.Package, target *types.Func) string {
	return namedLinknameGap(all, target.Pkg().Path(), target.Name())
}

func namedLinknameGap(all map[string]*packages.Package, owner, name string) string {
	for _, pkg := range all {
		if pkg.Imports["unsafe"] == nil {
			continue
		}
		for _, file := range pkg.Syntax {
			for _, group := range file.Comments {
				for _, c := range group.List {
					if strings.HasPrefix(c.Text, "//go:linkname") && strings.Contains(c.Text, owner+".") && strings.Contains(c.Text, name) {
						return "A go:linkname directive may reference the selected declaration at " + pkg.Fset.PositionFor(c.Pos(), false).String()
					}
				}
			}
		}
	}
	return ""
}

// Without a use of the receiver type (outside method declarations) a
// reflective dependency cannot obtain a value of that type from this build.
func receiverReferenced(all map[string]*packages.Package, target *types.Func) bool {
	typ := types.Unalias(target.Signature().Recv().Type())
	if ptr, ok := typ.(*types.Pointer); ok {
		typ = types.Unalias(ptr.Elem())
	}
	named, ok := typ.(*types.Named)
	if !ok {
		return true
	}
	for _, pkg := range all {
		if pkg.TypesInfo == nil {
			continue
		}
		skip := map[*ast.Ident]bool{}
		if pkg.Types == target.Pkg() {
			for _, file := range pkg.Syntax {
				for _, d := range file.Decls {
					if fn, ok := d.(*ast.FuncDecl); ok && fn.Recv != nil {
						ast.Inspect(fn.Recv, func(n ast.Node) bool {
							if id, ok := n.(*ast.Ident); ok {
								skip[id] = true
							}
							return true
						})
					}
				}
			}
		}
		for id, obj := range pkg.TypesInfo.Uses {
			if obj == named.Obj() && !skip[id] {
				return true
			}
		}
	}
	return false
}

// Close a separate allocation only when every use of its local variable is
// discarded, a discarded setter, or a direct, audited read on that receiver.
func (survey *callSurvey) accountOtherPolicies(accounted map[*ast.Ident]bool, setter *types.Func) {
	for _, allocation := range survey.factories {
		factory := calleeIdent(allocation.call.Fun)
		if accounted[factory] || allocation.caller.decl == nil {
			continue
		}
		info := allocation.caller.pkg.TypesInfo
		body := allocation.caller.decl.Body
		var local *types.Var
		safe := map[*ast.Ident]bool{}
		discarded := false
		ast.Inspect(body, func(n ast.Node) bool {
			switch stmt := n.(type) {
			case *ast.ExprStmt:
				discarded = discarded || stmt.X == allocation.call
			case *ast.AssignStmt:
				if len(stmt.Rhs) == 1 && stmt.Rhs[0] == allocation.call && len(stmt.Lhs) == 1 {
					if id, ok := stmt.Lhs[0].(*ast.Ident); ok {
						discarded = discarded || id.Name == "_"
						if stmt.Tok == token.DEFINE {
							local, _ = info.Defs[id].(*types.Var)
						}
					}
				}
			}
			return true
		})
		if discarded {
			accounted[factory] = true
			continue
		}
		if local == nil {
			continue
		}
		var members []*ast.Ident
		ast.Inspect(body, func(n ast.Node) bool {
			var call *ast.CallExpr
			switch stmt := n.(type) {
			case *ast.AssignStmt:
				if len(stmt.Lhs) == 1 && len(stmt.Rhs) == 1 {
					lhs, _ := stmt.Lhs[0].(*ast.Ident)
					id, _ := stmt.Rhs[0].(*ast.Ident)
					if lhs != nil && lhs.Name == "_" && id != nil && info.Uses[id] == local {
						safe[id] = true
					}
				}
			case *ast.ExprStmt:
				if expr, ok := stmt.X.(*ast.CallExpr); ok && typeutil.StaticCallee(info, expr) == setter {
					call = expr
				}
			case *ast.CallExpr:
				if auditedPolicyReader(typeutil.StaticCallee(info, stmt), setter) {
					call = stmt
				}
			}
			if call != nil {
				if ref, ok := call.Fun.(*ast.SelectorExpr); ok {
					if id, ok := ref.X.(*ast.Ident); ok && info.Uses[id] == local {
						safe[id] = true
						members = append(members, ref.Sel)
					}
				}
			}
			return true
		})
		closed := true
		for id, obj := range info.Uses {
			if obj == local && !safe[id] {
				closed = false
				break
			}
		}
		if closed {
			accounted[factory] = true
			for _, id := range members {
				accounted[id] = true
			}
		}
	}
}

func (survey *callSurvey) unaccountedMember(accounted map[*ast.Ident]bool) string {
	for _, use := range survey.externalUse {
		if !accounted[use.id] {
			return fmt.Sprintf("Use of %s at %s is outside the inspected receiver allocations; an indirect invocation is not ruled out", use.id.Name, use.pkg.Fset.PositionFor(use.id.Pos(), false))
		}
	}
	return ""
}

// Resolve an unlinked package independently, without adding it to the selected
// graph. The last result identifies an ordinary Go body in the exact requested
// package; an alias can resolve to a declaration in a different package.
func unlinkedDeclaration(ctx context.Context, req protocol.ConditionRequest, linked map[string]*packages.Package, allowMain bool) (operationSymbol, *protocol.Evidence, bool) {
	ref, b := req.ProjectRef, req.Condition.Binding
	if linked[b.Package] != nil {
		return operationSymbol{}, nil, false
	}
	ref.Package = b.Package
	declaration := program.NewSession(ref)
	initial, packagesByName, err := declaration.Load(ctx)
	if err != nil || len(initial) != 1 || initial[0].PkgPath != b.Package {
		return operationSymbol{}, nil, false
	}
	module := initial[0].Module
	if module == nil || module.Replace != nil || module.Main && !allowMain {
		return operationSymbol{}, nil, false
	}
	target := resolveOperationSymbol(initial[0], b)
	if target.fn == nil || target.specialized || target.openAlias {
		return operationSymbol{}, nil, false
	}
	owner, why := target.declaringPackage(packagesByName, b.Module)
	if why != "" || linked[owner.PkgPath] != nil {
		return operationSymbol{}, nil, false
	}
	ev, err := declaration.Evidence(owner.Fset, target.fn.Pos(), "Verified the declaration in its exact package outside the selected package graph")
	if err != nil {
		return operationSymbol{}, nil, false
	}
	ev.Function = target.fn.FullName()
	return target, &ev, owner.PkgPath == b.Package && ordinaryGoBody(owner, target.fn)
}

// A bodyless declaration or linker alias can execute code supplied under
// another name. A Wasm export can be called directly by the host.
func ordinaryGoBody(pkg *packages.Package, target *types.Func) bool {
	found := false
	for _, file := range pkg.Syntax {
		for _, group := range file.Comments {
			for _, c := range group.List {
				if strings.HasPrefix(c.Text, "//go:linkname") {
					fields := strings.Fields(c.Text)
					if len(fields) >= 2 && fields[1] == target.Name() {
						return false
					}
				}
			}
		}
		for _, decl := range file.Decls {
			f, ok := decl.(*ast.FuncDecl)
			if !ok || f.Body == nil || pkg.TypesInfo.Defs[f.Name] != target {
				continue
			}
			found = true
			if f.Doc != nil {
				for _, c := range f.Doc.List {
					if strings.HasPrefix(c.Text, "//go:wasmexport") {
						return false
					}
				}
			}
		}
	}
	return found
}

func provenCallAbsence(ctx context.Context, s *program.Session, req protocol.ConditionRequest, all map[string]*packages.Package, target operationSymbol) *protocol.ConditionResponse {
	if !s.CallCoverage || s.HTTPInstance != nil || target.specialized || target.openAlias {
		return nil
	}
	roots, _, err := s.Load(ctx)
	if err != nil || !executableRoot(roots) {
		return nil
	}
	b := req.Condition.Binding
	execution := req.Condition.State == "executed"
	if execution && (all["plugin"] != nil || all["runtime/cgo"] != nil) {
		return nil
	}
	var outside *protocol.Evidence
	var exactBody bool
	name := b.Symbol
	ownerPath := b.Package
	if target.fn == nil {
		if all[b.Package] == nil && (execution || req.Condition.State == "reachable") {
			outside = s.UnlinkedFunction(ctx, b, execution)
			exactBody = outside != nil
		}
		if outside == nil {
			target, outside, exactBody = unlinkedDeclaration(ctx, req, all, execution)
			if outside != nil {
				name = target.fn.Name()
				ownerPath = target.fn.Pkg().Path()
			}
		}
		if outside == nil || execution && !exactBody {
			return nil
		}
	}
	if outside != nil {
		if execution || req.Condition.State == "reachable" && exactBody {
			// Only its declaring package compiles this Go body. Unrelated
			// assembly or dynamic calls in linked packages cannot supply it.
			if all["plugin"] != nil || all["runtime/cgo"] != nil || namedLinknameGap(all, ownerPath, name) != "" {
				return nil
			}
			survey := callSurvey{}
			for _, root := range roots {
				if len(root.Syntax) == 0 {
					return nil
				}
				ev, err := s.Evidence(root.Fset, root.Syntax[0].Pos(), "Root of the loaded executable package graph")
				if err != nil {
					return nil
				}
				ev.Function = root.PkgPath + ".<source-scope>"
				survey.scope = append(survey.scope, ev)
				survey.packages = append(survey.packages, root.PkgPath)
			}
			reply := protocol.Result(req, "FALSE", "declaring_package_absent",
				fmt.Sprintf("The complete executable graph (%d packages) excludes %s, which declares %s; this build cannot execute its Go body", len(all), b.Package, outside.Function), *outside)
			reply.Basis.CallCoverage = survey.receipt(b, &reply.Basis.Evidence, []protocol.ReceiverInventory{})
			return &reply
		}
		survey := surveyCalls(ctx, s, all, target.fn.Origin(), true)
		if survey.gap != "" || len(survey.scope) == 0 || len(survey.calls) != 0 {
			return nil
		}
		reply := protocol.Result(req, "FALSE", "typed_call_absent", "The declaring package of "+target.fn.FullName()+" is not linked into this executable build", *outside)
		reply.Basis.CallCoverage = survey.receipt(b, &reply.Basis.Evidence, []protocol.ReceiverInventory{})
		return &reply
	}
	owner, why := target.declaringPackage(all, b.Module)
	if why != "" || execution && (owner.Module.Replace != nil || !ordinaryGoBody(owner, target.fn)) {
		return nil
	}
	audited := b.Module == protocol.PolicyModule && b.Package == protocol.PolicyModule && protocol.IsPolicyReader(b.Symbol) &&
		policyconfig.For(s, []*packages.Package{owner}).OK
	survey := surveyCalls(ctx, s, all, target.fn.Origin(), audited)
	if survey.gap != "" && (req.Condition.State == "reachable" || execution) {
		return unreferencedLinkedFunction(ctx, s, req, all, target.fn.Origin())
	}
	if survey.gap != "" || len(survey.calls) != 0 || len(survey.scope) == 0 {
		return nil
	}
	// The server-role model additionally requires the normal linked executable,
	// even when the source-only invocation inventory closed without a gap.
	if execution && b.Package == "golang.org/x/crypto/ssh" && b.Symbol == "NewServerConn" {
		if linked := unreferencedLinkedFunction(ctx, s, req, all, target.fn.Origin()); linked != nil {
			return linked
		}
	}
	if audited {
		setter, _, _ := types.LookupFieldOrMethod(target.fn.Signature().Recv().Type(), true, owner.Types, policyconfig.Setter)
		accounted := map[*ast.Ident]bool{}
		mutator, _ := setter.(*types.Func)
		if mutator == nil {
			return nil
		}
		survey.accountOtherPolicies(accounted, mutator)
		if survey.unaccountedMember(accounted) != "" {
			return nil
		}
	}
	r := protocol.Result(req, "FALSE", "typed_call_absent", "Every applicable source use in this build was checked; there is no invocation of "+target.fn.FullName())
	r.Basis.CallCoverage = survey.receipt(req.Condition.Binding, &r.Basis.Evidence, []protocol.ReceiverInventory{})
	return &r
}
