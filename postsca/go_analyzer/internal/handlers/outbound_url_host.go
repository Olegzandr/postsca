package handlers

import (
	"cmp"
	"go/ast"
	"go/token"
	"go/types"
	"maps"
	"slices"

	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/types/typeutil"
)

// Host is retained between a shallow URL value copy and its serialization for
// a client method. No claim is made about the value at function entry, network
// reachability, redirects or what domain names the transport accepts.
type outboundURLHost struct {
	Parameter     int               `json:"parameter"`
	Field         string            `json:"field"`
	ClientMethod  string            `json:"client_method"`
	ChangedFields []string          `json:"changed_fields"`
	CopySite      protocol.Evidence `json:"copy_site"`
	URLSite       protocol.Evidence `json:"url_site"`
	SubmitSite    protocol.Evidence `json:"submit_site"`
}

func standardStruct(t types.Type, path, name string) bool {
	if p, ok := types.Unalias(t).(*types.Pointer); ok {
		t = p.Elem()
	}
	n, ok := types.Unalias(t).(*types.Named)
	return ok && n.Obj().Pkg() != nil && n.Obj().Pkg().Path() == path && n.Obj().Name() == name
}

func outboundMethod(info *types.Info, expr ast.Expr, pkg, typ string) (*ast.CallExpr, *ast.SelectorExpr, string) {
	call, ok := ast.Unparen(expr).(*ast.CallExpr)
	if !ok {
		return nil, nil, ""
	}
	sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	if !ok || info.Selections[sel] == nil || info.Selections[sel].Kind() != types.MethodVal {
		return nil, nil, ""
	}
	fn := typeutil.StaticCallee(info, call)
	if fn == nil || fn.Pkg() == nil || fn.Pkg().Path() != pkg || !standardStruct(fn.Signature().Recv().Type(), pkg, typ) {
		return nil, nil, ""
	}
	return call, sel, fn.Name()
}

// A freshly copied URL may subsequently escape through an implicit pointer
// receiver or closure even if no assignment to Host is visible. Accept only
// uses of this exact variable accounted for by the recognized statement.
func usesOnly(info *types.Info, stmt ast.Stmt, obj types.Object, allowed map[*ast.Ident]bool) bool {
	for n := range ast.Preorder(stmt) {
		if id, ok := n.(*ast.Ident); ok && info.ObjectOf(id) == obj && !allowed[id] {
			return false
		}
	}
	return true
}

func urlCopySource(fn propertyFunction, stmt ast.Stmt) (types.Object, int, string) {
	a, ok := stmt.(*ast.AssignStmt)
	if !ok || a.Tok != token.DEFINE || len(a.Lhs) != 1 || len(a.Rhs) != 1 {
		return nil, 0, ""
	}
	id, ok := a.Lhs[0].(*ast.Ident)
	ref, deref := ast.Unparen(a.Rhs[0]).(*ast.StarExpr)
	info := fn.pkg.TypesInfo
	if !ok || !deref || info.Defs[id] == nil || !standardStruct(info.Defs[id].Type(), "net/url", "URL") {
		return nil, 0, ""
	}
	if _, valueCopy := types.Unalias(info.Defs[id].Type()).(*types.Named); !valueCopy {
		return nil, 0, ""
	}
	base := ast.Unparen(ref.X)
	field := ""
	if sel, ok := base.(*ast.SelectorExpr); ok {
		selection := info.Selections[sel]
		if selection == nil || selection.Kind() != types.FieldVal || len(selection.Index()) != 1 {
			return nil, 0, ""
		}
		base, field = sel.X, sel.Sel.Name
	}
	obj := hostIdent(info, base)
	params := fn.fn.Signature().Params()
	for i := 0; i < params.Len(); i++ {
		if params.At(i) == obj {
			return info.Defs[id], i, field
		}
	}
	return nil, 0, ""
}

func pathOrQueryField(info *types.Info, expr ast.Expr, local types.Object) (*ast.Ident, string) {
	sel, ok := ast.Unparen(expr).(*ast.SelectorExpr)
	if !ok || hostIdent(info, sel.X) != local {
		return nil, ""
	}
	switch sel.Sel.Name {
	case "Path", "RawPath", "RawQuery":
		return ast.Unparen(sel.X).(*ast.Ident), sel.Sel.Name
	}
	return nil, ""
}

func outboundFromCopy(s *program.Session, fn propertyFunction, stmts []ast.Stmt, local types.Object, param int, field string) *outboundURLHost {
	info := fn.pkg.TypesInfo
	changed := map[string]bool{}
	for _, stmt := range stmts[1:] {
		allowed := map[*ast.Ident]bool{}
		if c := hostStatementCall(stmt); c != nil && len(c.Args) > 0 {
			_, _, method := outboundMethod(info, c, "net/http", "Client")
			if method == "Post" || method == "Get" || method == "Head" {
				stringer, sel, name := outboundMethod(info, c.Args[0], "net/url", "URL")
				if name == "String" && hostIdent(info, sel.X) == local {
					allowed[ast.Unparen(sel.X).(*ast.Ident)] = true
					if !usesOnly(info, stmt, local, allowed) {
						return nil
					}
					copyAt, ok1 := hostPoint(s, fn, stmts[0].Pos(), "URL value copied from the indicated parameter or field")
					urlAt, ok2 := hostPoint(s, fn, stringer.Lparen, "URL.String serializes the local copy after host-preserving edits")
					sentAt, ok3 := hostPoint(s, fn, c.Lparen, "The client method takes this serialized URL as its address")
					if ok1 && ok2 && ok3 && authorityPointsOrdered(copyAt, sentAt) && authorityPointsOrdered(sentAt, urlAt) {
						return &outboundURLHost{param, field, method, append([]string{}, slices.Sorted(maps.Keys(changed))...), copyAt, urlAt, sentAt}
					}
					return nil
				}
			}
		}
		a, ok := stmt.(*ast.AssignStmt)
		if ok && len(a.Lhs) == 1 && len(a.Rhs) == 1 {
			if a.Tok == token.ASSIGN {
				if id, key := pathOrQueryField(info, a.Lhs[0], local); id != nil {
					changed[key], allowed[id] = true, true
				}
			}
			if _, sel, name := outboundMethod(info, a.Rhs[0], "net/url", "URL"); name == "Query" && hostIdent(info, sel.X) == local {
				allowed[ast.Unparen(sel.X).(*ast.Ident)] = true
			}
			// A string field read cannot mutate the URL. This covers e.g.
			// u.Path = path.Join(u.Path, child) without allowing &u.Path.
			ast.Inspect(a.Rhs[0], func(n ast.Node) bool {
				if _, ok := n.(*ast.UnaryExpr); ok {
					return false
				}
				if _, ok := n.(*ast.FuncLit); ok {
					return false
				}
				if sel, ok := n.(*ast.SelectorExpr); ok {
					if id, _ := pathOrQueryField(info, sel, local); id != nil {
						allowed[id] = true
					}
				}
				return true
			})
		}
		if !usesOnly(info, stmt, local, allowed) {
			return nil
		}
	}
	return nil
}

func outboundURLHosts(s *program.Session, all map[string]*packages.Package, ops []protocol.Binding, blocked map[string]bool, image, control *executableInventory) []outboundURLHost {
	if blocked["net/http"] || blocked["net/url"] || !slices.ContainsFunc(ops, func(b protocol.Binding) bool {
		return hostConversion([3]string{b.Module, b.Package, b.Symbol}) && !blocked[b.Package]
	}) {
		return nil
	}
	var out []outboundURLHost
	for _, fn := range propertyFunctions(all) {
		if blocked[fn.pkg.PkgPath] || fn.pkg.Module.Replace != nil || len(fn.pkg.OtherFiles) > 0 || fn.decl.Type.TypeParams != nil {
			continue
		}
		name := fn.fn.FullName()
		if fn.pkg.Name == "main" {
			name = "main." + fn.fn.Name()
		}
		live := image.names[name] && control.names[name]
		if fn.fn.Signature().Recv() != nil {
			live = linkedHostMethod(fn.fn, image) && linkedHostMethod(fn.fn, control)
		}
		if !live {
			continue
		}
		for i, stmt := range fn.decl.Body.List {
			local, param, field := urlCopySource(fn, stmt)
			if local == nil || hasHostGoto(fn.decl.Body) {
				continue
			}
			if receipt := outboundFromCopy(s, fn, fn.decl.Body.List[i:], local, param, field); receipt != nil && ordinaryGoBody(fn.pkg, fn.fn) {
				out = append(out, *receipt)
			}
		}
	}
	slices.SortFunc(out, func(a, b outboundURLHost) int {
		return cmp.Or(cmp.Compare(a.SubmitSite.File, b.SubmitSite.File), cmp.Compare(a.SubmitSite.Line, b.SubmitSite.Line), cmp.Compare(a.SubmitSite.Column, b.SubmitSite.Column))
	})
	return out[:min(len(out), 64)]
}
