package handlers

import (
	"context"
	"go/ast"
	"go/token"
	"go/types"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
	"golang.org/x/tools/go/packages"
)

// OperationPresent establishes typed call presence independently of execution.
// Negotiated sessions also inspect the dependency bodies those packages call.
type OperationPresent struct{}

func (OperationPresent) Capabilities() []protocol.Capability {
	var result []protocol.Capability
	for _, form := range []string{"go_function", "go_value_method", "go_pointer_method"} {
		result = append(result, protocol.Capability{HandlerID: "operation.present", Kind: "operation", State: "present",
			Binding: protocol.CapabilityBinding{Symbol: protocol.SymbolSelector{Form: form}}})
	}
	return result
}

func (handler OperationPresent) Check(ctx context.Context, session *program.Session, req protocol.ConditionRequest) protocol.ConditionResponse {
	if !slices.ContainsFunc(handler.Capabilities(), func(c protocol.Capability) bool { return c.Matches(req.Condition) }) {
		return protocol.Result(req, "UNKNOWN", "unsupported", "No registered handler supports this complete condition combination")
	}
	if !session.Matches(req.ProjectRef) {
		return protocol.Result(req, "ERROR", "invalid_session", "The program session must match request.project_ref")
	}
	loaded, byPath, err := session.Load(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return protocol.Result(req, "ERROR", "cancelled", ctx.Err().Error())
		}
		return protocol.Result(req, "ERROR", "package_load_error", err.Error())
	}
	binding := req.Condition.Binding
	target := resolveOperationSymbol(byPath[binding.Package], binding)
	targetDescription := binding.Package + "." + binding.Symbol + " in module " + binding.Module
	if target.fn != nil {
		owner, reason := target.declaringPackage(byPath, binding.Module)
		if reason != "" {
			return protocol.Result(req, "UNKNOWN", "unsupported", reason)
		}
		if owner.PkgPath != binding.Package {
			targetDescription += " (resolves to " + target.fn.FullName() + ")"
		}
	}
	matched, scope, uncertain := []protocol.Evidence{}, []protocol.Evidence{}, []protocol.Evidence{}
	var dependencies *dependencyCalls
	if session.CallCoverage && target.fn != nil && !target.specialized && !target.openAlias {
		dependencies = newDependencyCalls(loaded, byPath)
	}
	for _, pkg := range loaded {
		if pkg.TypesInfo == nil || len(pkg.Syntax) == 0 || len(pkg.Syntax) != len(pkg.CompiledGoFiles) || pkg.Module == nil || !pkg.Module.Main {
			return protocol.Result(req, "UNKNOWN", "incomplete_project_scope", "The selected packages must have typed source in the main Go module")
		}
		for _, file := range pkg.Syntax {
			if err := ctx.Err(); err != nil {
				return protocol.Result(req, "ERROR", "cancelled", err.Error())
			}
			location, evidenceErr := session.Evidence(pkg.Fset, file.Pos(), "Inspected all typed calls in this selected package source file")
			if evidenceErr != nil {
				return protocol.Result(req, "ERROR", "source_snapshot_missing", evidenceErr.Error())
			}
			location.Function = pkg.PkgPath + ".<source-scope>"
			scope = append(scope, location)
			for _, imported := range file.Imports {
				path, _ := strconv.Unquote(imported.Path.Value)
				if path == "reflect" || path == "unsafe" {
					loc, err := session.Evidence(pkg.Fset, imported.Pos(), "Reflection or unsafe behavior is outside this direct-call collector")
					if err != nil {
						return protocol.Result(req, "ERROR", "source_snapshot_missing", err.Error())
					}
					loc.Function = pkg.PkgPath + ".<source-scope>"
					uncertain = append(uncertain, loc)
				}
			}
			ast.Inspect(file, func(node ast.Node) bool {
				if evidenceErr != nil {
					return false
				}
				var callee ast.Expr
				var anchor token.Pos
				callKind := "Typed direct call to"
				uncertainty := "Call through a computed function value with an unresolved target"
				switch site := node.(type) {
				case *ast.CallExpr:
					callee, anchor = site.Fun, site.Lparen
				case *ast.RangeStmt:
					// A typed range over an iterator invokes X with a synthesized
					// yield callback. Merely evaluating the method value does not.
					if !canRangeOverFunction(pkg.TypesInfo.TypeOf(site.X)) {
						return true
					}
					callee, anchor = site.X, site.Range
					callKind = "Typed range invocation of iterator"
					uncertainty = "The function-valued range expression has an unresolved iterator target"
				default:
					return true
				}
				fun := unwrappedOperationCallee(callee)
				if info, ok := pkg.TypesInfo.Types[fun]; ok && info.IsType() {
					return true // type conversion, not a function call
				}
				var object types.Object
				switch target := fun.(type) {
				case *ast.Ident:
					object = pkg.TypesInfo.ObjectOf(target)
				case *ast.SelectorExpr:
					object = pkg.TypesInfo.ObjectOf(target.Sel)
				case *ast.FuncLit:
					return true // its body is still traversed, including any matching calls
				}
				if _, builtin := object.(*types.Builtin); builtin {
					return true
				}
				fn, direct := object.(*types.Func)
				if direct && interfaceDispatch(fn) {
					// An interface invokes a method with this identity, even when its
					// concrete implementation is unknown. Other method names cannot match.
					if member, ok := methodName(binding.Symbol); ok && types.Id(fn.Pkg(), fn.Name()) != types.Id(targetPackage(byPath, binding.Package), member) {
						return true
					}
					uncertainty = "Interface dispatch of " + fn.Name() + " has no established concrete receiver at this call"
					direct = false
				}
				if direct {
					if dependencies != nil {
						dependencies.enqueue(fn)
					}
					if target.fn == nil || fn.Origin() != target.fn.Origin() {
						return true
					}
					if target.specialized && !types.Identical(fn.Signature().Recv().Type(), target.fn.Signature().Recv().Type()) {
						if !target.openAlias && !typeParameterInScope(pkg.Types.Scope(), anchor) {
							return true
						}
						uncertainty = "The iterator or call has the right method declaration but its generic receiver substitution is unresolved"
						direct = false
					}
				}
				if !direct {
					loc, err := operationCallEvidence(session, pkg, file, anchor, uncertainty)
					if err != nil {
						evidenceErr = err
						return false
					}
					uncertain = append(uncertain, loc)
					return true
				}
				loc, err := operationCallEvidence(session, pkg, file, anchor, callKind+" "+targetDescription)
				if err != nil {
					evidenceErr = err
					return false
				}
				matched = append(matched, loc)
				return true
			})
			if evidenceErr != nil {
				return protocol.Result(req, "ERROR", "source_snapshot_missing", evidenceErr.Error())
			}
		}
	}
	if dependencies != nil {
		sites, err := dependencies.find(ctx, session, target.fn.Origin())
		if ctx.Err() != nil {
			return protocol.Result(req, "ERROR", "cancelled", ctx.Err().Error())
		}
		if err != nil {
			return protocol.Result(req, "ERROR", "source_snapshot_missing", err.Error())
		}
		matched = append(matched, sites...)
	}
	for _, list := range [][]protocol.Evidence{matched, scope, uncertain} {
		sort.Slice(list, func(i, j int) bool {
			if list[i].File != list[j].File {
				return list[i].File < list[j].File
			}
			if list[i].Line != list[j].Line {
				return list[i].Line < list[j].Line
			}
			return list[i].Column < list[j].Column
		})
	}
	if len(matched) > 0 {
		return protocol.Result(req, "TRUE", "typed_call_present", "The typed invocation resolves to the declaration selected by the profile in this module", matched...)
	}
	if absence := provenCallAbsence(ctx, session, req, byPath, target); absence != nil {
		return *absence
	}
	if len(uncertain) > 0 {
		return protocol.Result(req, "UNKNOWN", "dynamic_call_target", "No exact direct call was found, but dynamic calls, reflection or unsafe behavior prevent establishing absence", uncertain...)
	}
	if session.CallCoverage && byPath[binding.Package] == nil {
		// A library can account for its own calls without accounting for callers
		// outside the selection. Only a closed executable can issue call coverage.
		var declaration *protocol.Evidence
		if !executableRoot(loaded) {
			_, declaration, _ = unlinkedDeclaration(ctx, req, byPath, true)
		}
		if declaration == nil {
			return protocol.Result(req, "UNKNOWN", "unresolved_declaration", "The profiled declaration or its absence from the selected build could not be verified", scope...)
		}
	}
	return protocol.Result(req, "FALSE", "typed_call_absent", "No call to the selected declaration occurs in the fully inspected initial packages for this build", scope...)
}

func methodName(symbol string) (string, bool) {
	_, member, method := strings.Cut(symbol, ").")
	return member, method
}

func targetPackage(byPath map[string]*packages.Package, path string) *types.Package {
	if pkg := byPath[path]; pkg != nil {
		return pkg.Types
	}
	return nil
}

func interfaceDispatch(fn *types.Func) bool {
	recv := fn.Signature().Recv()
	return recv != nil && types.IsInterface(recv.Type())
}

// Resolve the profile in the snapshot's package scope. Named.Methods contains
// only declared methods; a promoted method still belongs to its original type.
type operationSymbol struct {
	fn                     *types.Func
	specialized, openAlias bool
}

// For a resolved symbol, check the package that declares the function. The
// profile's selector can name a different package through a receiver type alias.
func (symbol operationSymbol) declaringPackage(closure map[string]*packages.Package, module string) (*packages.Package, string) {
	pkg := symbol.fn.Pkg()
	if pkg == nil {
		return nil, "The declaring Go package is unknown for " + symbol.fn.FullName()
	}
	owner := closure[pkg.Path()]
	if owner == nil || owner.Module == nil {
		return nil, "No module information for the declaring package " + pkg.Path()
	}
	if owner.Module.Path != module {
		return nil, "The declaration " + symbol.fn.FullName() + " belongs to module " + owner.Module.Path + " outside the profiled module " + module
	}
	return owner, ""
}

func resolveOperationSymbol(pkg *packages.Package, binding protocol.Binding) operationSymbol {
	if pkg == nil || pkg.Types == nil || pkg.Module == nil || pkg.Module.Path != binding.Module {
		return operationSymbol{}
	}
	receiver, name, method := strings.Cut(binding.Symbol, ").")
	if !method {
		fn, _ := pkg.Types.Scope().Lookup(binding.Symbol).(*types.Func)
		return operationSymbol{fn: fn}
	}
	typeName, explicitPointer := strings.CutPrefix(strings.TrimPrefix(receiver, "("), "*")
	obj, ok := pkg.Types.Scope().Lookup(typeName).(*types.TypeName)
	if !ok {
		return operationSymbol{}
	}
	t := obj.Type()
	if explicitPointer {
		t = types.NewPointer(t)
	}
	t = types.Unalias(t)
	ptr, pointer := t.(*types.Pointer)
	if pointer {
		t = types.Unalias(ptr.Elem())
	}
	named, ok := t.(*types.Named)
	if !ok {
		return operationSymbol{}
	}
	// An exported method of an aliased type may be declared in another
	// package. Unexported method identifiers include their package in Go.
	id := types.Id(pkg.Types, name)
	for fn := range named.Methods() {
		if fn.Id() == id {
			_, declaredPointer := types.Unalias(fn.Signature().Recv().Type()).(*types.Pointer)
			if pointer == declaredPointer {
				alias, _ := obj.Type().(*types.Alias)
				return operationSymbol{fn: fn, specialized: named.TypeArgs().Len() > 0,
					openAlias: alias != nil && alias.TypeParams().Len() > 0}
			}
		}
	}
	return operationSymbol{}
}

// Outside a parameterized scope two distinct instantiated receivers cannot
// become equal at execution. Inside one, call-site substitutions may be needed.
func typeParameterInScope(pkgScope *types.Scope, pos token.Pos) bool {
	for scope := pkgScope.Innermost(pos); scope != nil && scope != pkgScope; scope = scope.Parent() {
		for _, name := range scope.Names() {
			if obj, ok := scope.Lookup(name).(*types.TypeName); ok {
				if _, parameter := obj.Type().(*types.TypeParam); parameter {
					return true
				}
			}
		}
	}
	return false
}

func unwrappedOperationCallee(expr ast.Expr) ast.Expr {
	for {
		switch item := expr.(type) {
		case *ast.ParenExpr:
			expr = item.X
		case *ast.IndexExpr:
			expr = item.X
		case *ast.IndexListExpr:
			expr = item.X
		default:
			return expr
		}
	}
}

// The build has already type-checked: all members of a range operand's type
// set have a common underlying type (apart from channel direction). Inspect
// constraint terms as well as concrete types so generic iterators aren't lost.
// Embedded constraints intersect; the terms of a union are alternatives.
func canRangeOverFunction(t types.Type) bool {
	switch u := t.Underlying().(type) {
	case *types.Signature:
		return true
	case *types.Interface:
		for i := 0; i < u.NumEmbeddeds(); i++ {
			if !canRangeOverFunction(u.EmbeddedType(i)) {
				return false
			}
		}
		return !u.IsComparable()
	case *types.Union:
		for i := 0; i < u.Len(); i++ {
			if canRangeOverFunction(u.Term(i).Type()) {
				return true
			}
		}
	}
	return false
}

func operationCallEvidence(session *program.Session, pkg *packages.Package, file *ast.File, anchor token.Pos, detail string) (protocol.Evidence, error) {
	location, err := session.Evidence(pkg.Fset, anchor, detail)
	if err != nil {
		return protocol.Evidence{}, err
	}
	location.File = filepath.Clean(location.File)
	location.Function = pkg.PkgPath + ".<package-init>"
	for _, declaration := range file.Decls {
		if fn, ok := declaration.(*ast.FuncDecl); ok && fn.Pos() <= anchor && anchor < fn.End() {
			location.Function = pkg.PkgPath + "." + fn.Name.Name
			break
		}
	}
	return location, nil
}
