package handlers

import (
	"go/ast"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/types/typeutil"
)

// Field describes the value read at this call, after any changes the caller
// made to its request. It says nothing about the values admitted at entry.
type requestHostCaller struct {
	Field                  string            `json:"field"`
	CallSite               protocol.Evidence `json:"call_site"`
	FieldSite              protocol.Evidence `json:"field_site"`
	ParameterHostPreserved bool              `json:"parameter_host_preserved,omitempty"`
}

func directField(info *types.Info, expr ast.Expr, pkgPath, typeName, field string) *ast.SelectorExpr {
	sel, ok := ast.Unparen(expr).(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != field {
		return nil
	}
	selection := info.Selections[sel]
	if selection == nil || selection.Kind() != types.FieldVal || len(selection.Index()) != 1 {
		return nil
	}
	owner, ok := types.Unalias(selection.Recv()).(*types.Pointer)
	if !ok {
		return nil
	}
	named, ok := types.Unalias(owner.Elem()).(*types.Named)
	if !ok || named.Obj().Pkg() == nil || named.Obj().Pkg().Path() != pkgPath || named.Obj().Name() != typeName {
		return nil
	}
	return sel
}

func requestHostField(fn propertyFunction, expr ast.Expr, call *ast.CallExpr) (string, *ast.Ident) {
	info := fn.pkg.TypesInfo
	if h := directField(info, expr, "net/http", "Request", "Host"); h != nil && hostParameter(fn, h.X, call) != nil {
		return "http.Request.Host", h.Sel
	}
	if h := directField(info, expr, "net/url", "URL", "Host"); h != nil {
		if u := directField(info, h.X, "net/http", "Request", "URL"); u != nil && hostParameter(fn, u.X, call) != nil {
			return "http.Request.URL.Host", h.Sel
		}
	}
	return "", nil
}

func requestCallerLinked(fn *types.Func, image *executableInventory) bool {
	if fn.Signature().Recv() != nil {
		return linkedHostMethod(fn, image)
	}
	return image != nil && image.names[fn.FullName()]
}

// On this function's paths to the read, allow side-effect-free guards and
// fresh scalar locals. A return cannot continue to the later call. A call
// inside a return expression is therefore irrelevant to this invocation.
func readOnlyRequestPrefix(info *types.Info, root ast.Node) bool {
	safe := true
	ast.Inspect(root, func(n ast.Node) bool {
		if !safe || n == nil {
			return false
		}
		switch node := n.(type) {
		case *ast.BlockStmt, *ast.IfStmt, *ast.SwitchStmt, *ast.CaseClause, *ast.EmptyStmt:
		case *ast.ReturnStmt:
			return false
		case *ast.AssignStmt:
			if node.Tok != token.DEFINE || len(node.Lhs) != len(node.Rhs) {
				safe = false
				break
			}
			for i, lhs := range node.Lhs {
				id, ok := lhs.(*ast.Ident)
				if !ok || info.Defs[id] == nil || !requestScalar(info.TypeOf(node.Rhs[i])) {
					safe = false
					break
				}
			}
		case *ast.Ident, *ast.BasicLit, *ast.ParenExpr, *ast.BinaryExpr:
		case *ast.SelectorExpr:
			s := info.Selections[node]
			safe = s != nil && s.Kind() == types.FieldVal
		case *ast.UnaryExpr:
			safe = node.Op == token.NOT
		default:
			safe = false
		}
		return safe
	})
	return safe
}

func requestScalar(t types.Type) bool {
	if t == nil {
		return false
	}
	b, ok := t.Underlying().(*types.Basic)
	return ok && b.Info()&(types.IsBoolean|types.IsNumeric|types.IsString) != 0
}

// Called only for a direct read on a request parameter. Requiring a unique
// request parameter makes the entry reference unambiguous in the receipt.
func requestParameterHostPreserved(fn propertyFunction, call *ast.CallExpr) bool {
	requests := 0
	params := fn.fn.Signature().Params()
	for i := 0; i < params.Len(); i++ {
		if ptr, ok := types.Unalias(params.At(i).Type()).(*types.Pointer); ok && isHTTPNamedType(ptr.Elem(), "Request") {
			requests++
		}
	}
	if requests != 1 || hasHostGoto(fn.decl.Body) {
		return false
	}
	info := fn.pkg.TypesInfo
	for _, stmt := range fn.decl.Body.List {
		if hostStatementCall(stmt) == call {
			for _, arg := range call.Args {
				if !requestScalar(info.TypeOf(arg)) || !readOnlyRequestPrefix(info, arg) {
					return false
				}
			}
			return true
		}
		if !readOnlyRequestPrefix(info, stmt) {
			return false
		}
	}
	return false
}

// Each selected owner is a package-level function whose exact conversion call
// was already bound to this binary. Search its own package for ordinary typed
// calls in linked functions; a call through an interface or closure is not an edge.
func addRequestHostCallers(s *program.Session, pkg *packages.Package, subjects map[*types.Func][]*hostAuthority, image, control *executableInventory) {
	if len(subjects) == 0 {
		return
	}
	files := slices.Clone(pkg.Syntax)
	slices.SortFunc(files, func(a, b *ast.File) int {
		return strings.Compare(pkg.Fset.PositionFor(a.Pos(), false).Filename, pkg.Fset.PositionFor(b.Pos(), false).Filename)
	})
	for _, file := range files {
		if !slices.Contains(pkg.CompiledGoFiles, pkg.Fset.PositionFor(file.Pos(), false).Filename) {
			continue
		}
		for _, d := range file.Decls {
			decl, ok := d.(*ast.FuncDecl)
			if !ok || decl.Body == nil {
				continue
			}
			owner, ok := pkg.TypesInfo.Defs[decl.Name].(*types.Func)
			if !ok || !requestCallerLinked(owner, image) || !requestCallerLinked(owner, control) {
				continue
			}
			fn := propertyFunction{pkg, owner, decl}
			ast.Inspect(decl.Body, func(n ast.Node) bool {
				if _, nested := n.(*ast.FuncLit); nested {
					return false
				}
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				callee := typeutil.StaticCallee(pkg.TypesInfo, call)
				for _, authority := range subjects[callee] {
					if callee.Signature().Recv() != nil || len(authority.RequestHostCallers) >= 8 ||
						authority.Parameter < 0 || authority.Parameter >= len(call.Args) {
						continue
					}
					field, id := requestHostField(fn, call.Args[authority.Parameter], call)
					if id == nil || !ordinaryGoBody(pkg, owner) {
						continue
					}
					at, ok := hostPoint(s, fn, call.Lparen, "Direct call supplying the selected authority parameter")
					read, found := hostPoint(s, fn, id.Pos(), "Request host field read for this argument")
					if ok && found && authorityPointsOrdered(at, read) {
						authority.RequestHostCallers = append(authority.RequestHostCallers, requestHostCaller{
							Field: field, CallSite: at, FieldSite: read, ParameterHostPreserved: requestParameterHostPreserved(fn, call),
						})
					}
				}
				return true
			})
		}
	}
}
