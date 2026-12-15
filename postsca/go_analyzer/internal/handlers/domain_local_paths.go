package handlers

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"slices"

	"example.org/postsca-go-analyzer/internal/protocol"
	"golang.org/x/tools/go/types/typeutil"
)

type domainLocal struct {
	value ast.Expr
	typed types.Type
	pos   token.Pos
}

func (s domainProgram) localObjectPaths() []DomainPath {
	var paths []DomainPath
	if s.main.decl == nil {
		return paths
	}
	locals := map[types.Object]domainLocal{}
	for _, stmt := range s.main.decl.Body.List {
		var expressions []ast.Expr
		var assignment *ast.AssignStmt
		switch st := stmt.(type) {
		case *ast.ExprStmt:
			expressions = []ast.Expr{st.X}
		case *ast.AssignStmt:
			expressions, assignment = st.Rhs, st
		case *ast.DeclStmt:
			decl := st.Decl.(*ast.GenDecl)
			for _, spec := range decl.Specs {
				if v, ok := spec.(*ast.ValueSpec); ok {
					expressions = append(expressions, v.Values...)
					s.recordLocals(locals, v.Names, v.Values)
				}
			}
		default:
			return paths // No path is projected across an unmodeled control or concurrency boundary.
		}
		for _, expression := range expressions {
			call, ok := ast.Unparen(expression).(*ast.CallExpr)
			if !ok {
				continue
			}
			for _, probe := range []func(*ast.CallExpr, map[types.Object]domainLocal) (DomainPath, bool){
				s.edwardsPoint, s.htmlNode, s.plainHTMLText, s.proxyProtocol, s.literalHTTPResponse, s.literalHTTPRequest, s.exclusiveEncoder,
			} {
				if path, ok := probe(call, locals); ok {
					paths = append(paths, path)
				}
			}
			if path, ok := s.dictionaryPath(call, locals, discardedResult(stmt, assignment, call)); ok {
				paths = append(paths, path)
			}
		}
		if assignment != nil && assignment.Tok == token.DEFINE && len(assignment.Lhs) == len(assignment.Rhs) {
			for i, expression := range assignment.Lhs {
				if id, ok := expression.(*ast.Ident); ok {
					s.recordLocals(locals, []*ast.Ident{id}, []ast.Expr{assignment.Rhs[i]})
				}
			}
		}
	}
	return paths
}

func discardedResult(stmt ast.Stmt, assignment *ast.AssignStmt, call *ast.CallExpr) bool {
	if _, ok := stmt.(*ast.ExprStmt); ok {
		return true
	}
	if assignment == nil || len(assignment.Lhs) != len(assignment.Rhs) {
		return false
	}
	for i, expression := range assignment.Rhs {
		if ast.Unparen(expression) == call {
			id, ok := assignment.Lhs[i].(*ast.Ident)
			return ok && id.Name == "_"
		}
	}
	return false
}

func (s domainProgram) recordLocals(locals map[types.Object]domainLocal, ids []*ast.Ident, expressions []ast.Expr) {
	if len(expressions) != 0 && len(ids) != len(expressions) {
		return
	}
	for i, id := range ids {
		v, ok := s.main.pkg.TypesInfo.Defs[id].(*types.Var)
		if !ok || id.Name == "_" {
			continue
		}
		local := domainLocal{typed: v.Type(), pos: id.Pos()}
		if len(expressions) != 0 {
			local.value = expressions[i]
		}
		locals[v] = local
	}
}

// Resolve a direct literal or a fresh local without previous reads, aliases,
// captures, or writes. A reference to another object cannot supply its value.
func (s domainProgram) localValue(expression ast.Expr, locals map[types.Object]domainLocal) (domainLocal, bool) {
	expression = ast.Unparen(expression)
	info := s.main.pkg.TypesInfo
	if id, ok := expression.(*ast.Ident); ok {
		object := info.Uses[id]
		local, known := locals[object]
		if !known {
			return domainLocal{}, false
		}
		for use, bound := range info.Uses {
			if bound == object && use.Pos() > local.pos && use.Pos() < id.Pos() {
				return domainLocal{}, false
			}
		}
		return local, true
	}
	return domainLocal{value: expression, typed: info.TypeOf(expression), pos: expression.Pos()}, true
}

func (s domainProgram) namedLiteral(expression ast.Expr, name string) *ast.CompositeLit {
	if expression == nil {
		return nil
	}
	expression = ast.Unparen(expression)
	if unary, ok := expression.(*ast.UnaryExpr); ok && unary.Op == token.AND {
		expression = ast.Unparen(unary.X)
	}
	literal, ok := expression.(*ast.CompositeLit)
	if !ok || types.TypeString(s.main.pkg.TypesInfo.TypeOf(literal), nil) != name {
		return nil
	}
	return literal
}

func (s domainProgram) stringValue(expression ast.Expr) (string, bool) {
	if expression == nil {
		return "", true
	}
	v := s.main.pkg.TypesInfo.Types[expression].Value
	if v == nil || v.Kind() != constant.String {
		return "", false
	}
	return constant.StringVal(v), true
}

func literalField(literal *ast.CompositeLit, name string) ast.Expr {
	for _, elt := range literal.Elts {
		if p, ok := elt.(*ast.KeyValueExpr); ok {
			if key, ok := p.Key.(*ast.Ident); ok && key.Name == name {
				return p.Value
			}
		}
	}
	return nil
}

func keyedFields(literal *ast.CompositeLit) bool {
	for _, elt := range literal.Elts {
		if _, ok := elt.(*ast.KeyValueExpr); !ok {
			return false
		}
	}
	return true
}

func (s domainProgram) makeLocalPath(model string, objectTypes []string, op protocol.Binding, properties map[string]any,
	call *ast.CallExpr, positions ...token.Pos) (DomainPath, bool) {
	evidence := make([]protocol.Evidence, 0, len(positions)+1)
	for _, pos := range append([]token.Pos{call.Lparen}, positions...) {
		point, ok := s.point(s.main, pos, "Typed invocation or the source of its bound value on the selected main path")
		if !ok {
			return DomainPath{}, false
		}
		evidence = append(evidence, point)
	}
	return DomainPath{model, objectTypes, op, properties, evidence}, true
}

func (s domainProgram) edwardsPoint(call *ast.CallExpr, locals map[types.Object]domainLocal) (DomainPath, bool) {
	const module = "filippo.io/edwards25519"
	const source = "cd82641c426a8c294e2b80d746116eb1b1707bfb980199599ef4cbb94cbb25b3"
	if !domainCallee(s.main.pkg, call, module, "MultiScalarMult") {
		return DomainPath{}, false
	}
	site, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	if !ok || s.main.pkg.TypesInfo.Selections[site] == nil || s.main.pkg.TypesInfo.Selections[site].Kind() != types.MethodVal {
		return DomainPath{}, false
	}
	op := domainBinding(module, module, "(*Point).MultiScalarMult")
	if target := s.declaration(op); target.fn != typeutil.StaticCallee(s.main.pkg.TypesInfo, call) {
		return DomainPath{}, false
	}
	local, ok := s.localValue(site.X, locals)
	if !ok {
		return DomainPath{}, false
	}
	var state string
	if local.value == nil {
		if types.TypeString(local.typed, nil) == module+".Point" {
			state = "uninitialized"
		}
	} else if lit := s.namedLiteral(local.value, module+".Point"); lit != nil && len(lit.Elts) == 0 {
		state = "uninitialized"
	} else if init, ok := ast.Unparen(local.value).(*ast.CallExpr); ok {
		switch {
		case s.isNew(init, module+".Point"):
			state = "uninitialized"
		case domainCallee(s.main.pkg, init, module, "NewIdentityPoint"):
			state = "identity"
		case domainCallee(s.main.pkg, init, module, "NewGeneratorPoint"):
			state = "nonidentity"
		}
	}
	if state == "" {
		return DomainPath{}, false
	}
	definition, ok := s.audited(domainBinding(module, module, "NewIdentityPoint"), source,
		"Audited Point representation and exact constructors in the selected dependency")
	if !ok {
		return DomainPath{}, false
	}
	path, ok := s.makeLocalPath("edwards-direct-receiver", []string{"edwards.point_receiver"}, op,
		map[string]any{"edwards.point.state": state}, call, local.pos)
	path.Evidence = append(path.Evidence, definition)
	return path, ok
}

func (s domainProgram) isNew(call *ast.CallExpr, typ string) bool {
	id, ok := ast.Unparen(call.Fun).(*ast.Ident)
	if !ok || len(call.Args) != 1 {
		return false
	}
	fn, ok := s.main.pkg.TypesInfo.Uses[id].(*types.Builtin)
	return ok && fn.Name() == "new" && types.TypeString(s.main.pkg.TypesInfo.TypeOf(call.Args[0]), nil) == typ
}

func (s domainProgram) htmlNode(call *ast.CallExpr, locals map[types.Object]domainLocal) (DomainPath, bool) {
	const source = "4b483d3c0629a7231e3bb54daca1f4441072bf792c6391f9eff29c59060a8a24"
	if !domainCallee(s.main.pkg, call, netHTML, "Render") || len(call.Args) != 2 {
		return DomainPath{}, false
	}
	// Narrow to the exact no-error writer and an unaliased, constructed root node.
	writer, ok := s.localValue(call.Args[0], locals)
	if !ok || s.namedLiteral(writer.value, "bytes.Buffer") == nil {
		return DomainPath{}, false
	}
	node, ok := s.localValue(call.Args[1], locals)
	if !ok {
		return DomainPath{}, false
	}
	lit := s.namedLiteral(node.value, netHTML+".Node")
	if lit == nil || !keyedFields(lit) || literalField(lit, "Parent") != nil || literalField(lit, "Attr") != nil {
		return DomainPath{}, false
	}
	selector, ok := literalField(lit, "Type").(*ast.SelectorExpr)
	if !ok {
		return DomainPath{}, false
	}
	tag := s.main.pkg.TypesInfo.Uses[selector.Sel]
	if tag == nil || tag.Pkg() == nil || tag.Pkg().Path() != netHTML || tag.Name() != "ElementNode" {
		return DomainPath{}, false
	}
	name, known := s.stringValue(literalField(lit, "Data"))
	namespace, namespaceKnown := s.stringValue(literalField(lit, "Namespace"))
	if !known || !namespaceKnown || name == "" || slices.Contains([]string{"area", "base", "br", "col", "command", "embed", "hr",
		"img", "input", "keygen", "link", "meta", "param", "source", "track", "wbr"}, name) {
		return DomainPath{}, false
	}
	op := domainBinding(netModule, netHTML, "childTextNodesAreLiteral")
	point, ok := s.audited(op, source, "Exact renderer namespace and text dispatch for this constructed node")
	if !ok {
		return DomainPath{}, false
	}
	decision := "escaped_text"
	if namespace == "" && slices.Contains([]string{"iframe", "noembed", "noframes", "noscript", "plaintext", "script", "style", "xmp"}, name) {
		decision = "literal_text"
	}
	path, ok := s.makeLocalPath("html-constructed-render-node", []string{"web.html.render", "web.html.node"}, op,
		map[string]any{"web.html.literal_children_decision": decision,
			"web.html.integration_point_has_fostered_foreign_ancestor": false}, call, node.pos)
	path.Evidence = append(path.Evidence, point)
	return path, ok
}
