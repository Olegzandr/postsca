package handlers

import (
	"fmt"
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

// Local observations supplement incomplete reachability. Never use these
// locations as a joint witness or as evidence of unrestricted input.
func handlerArgumentSites(s *program.Session, all map[string]*packages.Package, target *types.Func) []protocol.Evidence {
	var out []protocol.Evidence
	for _, path := range slices.Sorted(maps.Keys(all)) {
		p := all[path]
		if p.Module == nil || !p.Module.Main || p.TypesInfo == nil || p.IllTyped {
			continue
		}
		for _, file := range p.Syntax {
			for _, decl := range file.Decls {
				f, ok := decl.(*ast.FuncDecl)
				if !ok || f.Body == nil || f.Recv != nil {
					continue
				}
				fn, _ := p.TypesInfo.Defs[f.Name].(*types.Func)
				if fn == nil {
					continue
				}
				sig := fn.Signature()
				if sig.Params().Len() != 2 || sig.Results().Len() != 0 || !isHTTPNamedType(sig.Params().At(0).Type(), "ResponseWriter") {
					continue
				}
				req := sig.Params().At(1)
				ptr, ok := req.Type().(*types.Pointer)
				if !ok || !isHTTPNamedType(ptr.Elem(), "Request") {
					continue
				}
				for _, point := range localArgumentSites(p.TypesInfo, f.Body, req, target) {
					ev, err := s.Evidence(p.Fset, point.pos, point.detail)
					if err == nil {
						ev.Function = fn.FullName()
						out = append(out, ev)
					}
				}
			}
		}
	}
	return out
}

type argumentSite struct {
	pos    token.Pos
	detail string
}

func localArgumentSites(info *types.Info, body *ast.BlockStmt, req *types.Var, target *types.Func) []argumentSite {
	// Report a syntactic def/use observation, including its position. Avoid
	// inferring control-flow, byte identity or completeness from it.
	sources := map[types.Object]argumentSite{}
	uses := map[types.Object]int{}
	ast.Inspect(body, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok {
			uses[info.Uses[id]]++
		}
		return true
	})
	var sites []argumentSite
	for _, stmt := range body.List {
		ast.Inspect(stmt, func(n ast.Node) bool {
			if _, closure := n.(*ast.FuncLit); closure {
				return false
			}
			call, ok := n.(*ast.CallExpr)
			if !ok || typeutil.StaticCallee(info, call) != target {
				return true
			}
			for i, arg := range call.Args {
				id, ok := ast.Unparen(arg).(*ast.Ident)
				if !ok {
					continue
				}
				if origin, ok := sources[info.Uses[id]]; ok && uses[info.Uses[id]] == 1 {
					sites = append(sites, origin, argumentSite{arg.Pos(), fmt.Sprintf("Handler-local observation: the sole use of this initialized variable supplies argument[%d] of %s. Admission, input restrictions and joint feasibility are unverified.", i, target.FullName())})
				}
			}
			return true
		})
		a, ok := stmt.(*ast.AssignStmt)
		if !ok || a.Tok != token.DEFINE || len(a.Rhs) != 1 {
			continue
		}
		id, ok := a.Lhs[0].(*ast.Ident)
		if !ok || info.Defs[id] == nil {
			continue
		}
		if origin := requestRead(info, req, a.Rhs[0]); origin != "" {
			sources[info.Defs[id]] = argumentSite{a.Rhs[0].Pos(), origin}
		}
	}
	return sites
}

func requestRead(info *types.Info, req *types.Var, expr ast.Expr) string {
	call, ok := ast.Unparen(expr).(*ast.CallExpr)
	if !ok || len(call.Args) != 1 {
		return ""
	}
	fn := typeutil.StaticCallee(info, call)
	if fn == nil {
		return ""
	}
	fieldOfRequest := func(expr ast.Expr, name string) bool {
		field, ok := ast.Unparen(expr).(*ast.SelectorExpr)
		if !ok || field.Sel.Name != name {
			return false
		}
		id, ok := ast.Unparen(field.X).(*ast.Ident)
		return ok && info.Uses[id] == req
	}
	if fn.FullName() == "io.ReadAll" && fieldOfRequest(call.Args[0], "Body") {
		return "Local initializer reads the HTTP request body with io.ReadAll."
	}
	if fn.FullName() == "(net/url.Values).Get" {
		get, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
		if !ok {
			return ""
		}
		query, ok := ast.Unparen(get.X).(*ast.CallExpr)
		if ok && len(query.Args) == 0 {
			method, ok := ast.Unparen(query.Fun).(*ast.SelectorExpr)
			callee := typeutil.StaticCallee(info, query)
			if ok && callee != nil && callee.FullName() == "(*net/url.URL).Query" && fieldOfRequest(method.X, "URL") {
				return "Local initializer reads a decoded HTTP query parameter."
			}
		}
	}
	return ""
}

// Prove one path conditional on delivery to a registered callback. The router
// contains only verified simple path patterns: each pattern matches its own
// canonical path. Opaque wrappers and captures require their own state proof.
func (m *httpPath) registeredHandlerPath() *httpPath {
	remaining := 4096
	stops := []protocol.Evidence{m.serverWiring}
	for _, pattern := range slices.Sorted(maps.Keys(m.pendingMux.routes)) {
		handler := m.pendingMux.routes[pattern]
		f := handler.fn
		if !handler.handlerFunc || f == nil || f.body == nil || f.receiver != nil || len(f.captures) != 0 {
			if len(handler.steps) > 0 {
				point := handler.steps[len(handler.steps)-1]
				point.Detail = "Registered callback implementation or captured state is unresolved for route " + pattern
				stops = append(stops, point)
			}
			continue
		}
		if remaining <= 0 || m.ctx.Err() != nil {
			stops = append(stops, m.location(f, f.body.Pos(), "Registered route search interrupted or its step budget exhausted"))
			break
		}
		local := &httpPath{ctx: m.ctx, session: m.session, functions: m.functions, packages: m.packages,
			target: m.target, served: true, scope: "admitted_request", defaultMuxUnverified: true,
			maxSteps: remaining, classShapes: m.classShapes,
			initializedGlobals: make(map[*types.Var]program.InitialValue),
			domains:            make(map[string]*httpLengthDomain), chain: slices.Clone(handler.steps)}
		if m.cli != nil {
			local.chain = slices.Concat(m.cli.proof, local.chain)
		}
		local.defaultMux = local.newObject("mux")
		request := local.newObject("request")
		origin := "registered-handler-body/" + m.pendingMux.id + pattern
		entry := local.location(f, f.body.Pos(), "Registered handler entry: conditional on request delivery; Server startup and external network exposure are outside the proof")
		local.chain = append(local.chain, m.serverWiring, entry)
		local.route = protocol.HTTPSeedRoute{MuxID: m.pendingMux.id, Pattern: pattern, Handler: f.sourceID(f.pkg.Fset),
			RequestID: request.id, SourceID: origin, Serving: m.serverWiring}
		local.domains[origin] = &httpLengthDomain{}
		request.fields["Body"] = httpValue{kind: "reader", origin: origin, identity: true, reader: &httpReadState{}, steps: []protocol.Evidence{entry}}
		local.setRequestURL(request, origin, "")
		local.invoke(f, []httpValue{{kind: "writer"}, {kind: "object", object: request}})
		if local.hit != nil && local.blocked == "" {
			return local
		}
		if local.blocked != "" && len(local.chain) > 0 {
			point := local.chain[len(local.chain)-1]
			point.Detail = fmt.Sprintf("Registered handler %s: %s", f.name, local.blocked)
			stops = append(stops, point)
		}
		remaining -= local.steps
	}
	m.chain = stops
	m.blocked = "A path from the registered handlers to the selected operation could not be established; see handler-local evidence"
	return nil
}
