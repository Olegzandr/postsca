package handlers

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
)

func (s domainProgram) proxyProtocol(call *ast.CallExpr, locals map[types.Object]domainLocal) (DomainPath, bool) {
	plain := domainCallee(s.main.pkg, call, "net/http", "ListenAndServe")
	tls := domainCallee(s.main.pkg, call, "net/http", "ListenAndServeTLS")
	if !plain && !tls {
		return DomainPath{}, false
	}
	var proto any = "http1"
	var handler ast.Expr
	var points []token.Pos
	switch len(call.Args) {
	case 2:
		if plain { // Package-level ListenAndServe with Go's plain HTTP defaults.
			handler = call.Args[1]
			break
		}
		fallthrough
	case 0: // Server.ListenAndServe or Server.ListenAndServeTLS.
		site, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
		if !ok || s.main.pkg.TypesInfo.Selections[site] == nil || s.main.pkg.TypesInfo.Selections[site].Kind() != types.MethodVal {
			return DomainPath{}, false
		}
		server, ok := s.localValue(site.X, locals)
		if !ok {
			return DomainPath{}, false
		}
		literal := s.namedLiteral(server.value, "net/http.Server")
		if literal == nil || !keyedFields(literal) || literalField(literal, "TLSNextProto") != nil || literalField(literal, "TLSConfig") != nil {
			return DomainPath{}, false
		}
		handler = literalField(literal, "Handler")
		points = append(points, server.pos)
		if config := literalField(literal, "Protocols"); config != nil {
			var position token.Pos
			proto, position = s.explicitProtocol(config, tls, locals)
			points = append(points, position)
		} else if tls {
			return DomainPath{}, false // ALPN may choose either default protocol.
		}
	}
	if proto == nil || handler == nil {
		return DomainPath{}, false
	}
	proxy, ok := s.localValue(handler, locals)
	if !ok || types.TypeString(proxy.typed, nil) != "*net/http/httputil.ReverseProxy" {
		return DomainPath{}, false
	}
	literal := s.namedLiteral(proxy.value, "net/http/httputil.ReverseProxy")
	if literal == nil || !keyedFields(literal) {
		return DomainPath{}, false
	}
	rewrite, director := literalField(literal, "Rewrite"), literalField(literal, "Director")
	if rewrite == nil && director == nil || rewrite != nil && director != nil {
		return DomainPath{}, false
	}
	if rewrite == nil {
		rewrite = director
	}
	if _, ok := ast.Unparen(rewrite).(*ast.FuncLit); !ok {
		return DomainPath{}, false
	}
	op := domainBinding("stdlib", "net/http/httputil", "(*ReverseProxy).ServeHTTP")
	return s.makeLocalPath("reverse-proxy-bound-server-protocol", []string{"web.http.exchange"}, op,
		map[string]any{"web.http.forwarded_protocol": proto, "web.http.endpoint_role": "reverse_proxy"},
		call, append(points, proxy.pos)...)
}

func (s domainProgram) explicitProtocol(config ast.Expr, tls bool, locals map[types.Object]domainLocal) (any, token.Pos) {
	info := s.main.pkg.TypesInfo
	var bound *ast.Ident
	var knownZero bool
	switch ref := ast.Unparen(config).(type) {
	case *ast.Ident:
		bound = ref
	case *ast.UnaryExpr:
		if ref.Op != token.AND {
			return nil, 0
		}
		bound, _ = ast.Unparen(ref.X).(*ast.Ident)
		knownZero = true
	}
	if bound == nil {
		return nil, 0
	}
	object := info.Uses[bound]
	local, ok := locals[object]
	if !ok || knownZero && (local.value != nil || types.TypeString(local.typed, nil) != "net/http.Protocols") {
		return nil, 0
	}
	if !knownZero {
		init, ok := ast.Unparen(local.value).(*ast.CallExpr)
		lit := s.namedLiteral(local.value, "net/http.Protocols")
		if (lit == nil || len(lit.Elts) != 0) && (!ok || !s.isNew(init, "net/http.Protocols")) {
			return nil, 0
		}
	}
	knownUses := map[*ast.Ident]bool{}
	flags := map[string]any{"SetHTTP1": false, "SetHTTP2": false, "SetUnencryptedHTTP2": false}
	last := local.pos
	for _, stmt := range s.main.decl.Body.List {
		if stmt.Pos() <= local.pos || stmt.Pos() >= bound.Pos() {
			continue
		}
		expr, ok := stmt.(*ast.ExprStmt)
		if !ok {
			continue
		}
		call, ok := ast.Unparen(expr.X).(*ast.CallExpr)
		if !ok || len(call.Args) != 1 {
			continue
		}
		receiver, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
		if !ok {
			continue
		}
		id, ok := ast.Unparen(receiver.X).(*ast.Ident)
		if !ok || info.Uses[id] != object {
			continue
		}
		name := receiver.Sel.Name
		if _, recognized := flags[name]; !recognized || !domainCallee(s.main.pkg, call, "net/http", name) {
			return nil, 0
		}
		v := info.Types[call.Args[0]].Value
		if v == nil {
			ref, ok := s.embeddedConfigBool(call.Args[0], locals)
			if !ok {
				return nil, 0
			}
			flags[name] = ref
		} else if v.Kind() == constant.Bool {
			flags[name] = constant.BoolVal(v)
		} else {
			return nil, 0
		}
		knownUses[id], last = true, call.Lparen
	}
	for use, target := range info.Uses {
		if target == object && use.Pos() > local.pos && use != bound && !knownUses[use] {
			return nil, 0 // The configured value must not escape even after binding to the server.
		}
	}
	second := "SetUnencryptedHTTP2"
	if tls {
		second = "SetHTTP2"
	}
	http1, firstLiteral := flags["SetHTTP1"].(bool)
	http2, secondLiteral := flags[second].(bool)
	if !firstLiteral || !secondLiteral {
		return map[string]any{"http1": flags["SetHTTP1"], "http2": flags[second]}, last
	}
	if http1 == http2 {
		return nil, 0
	}
	if http2 {
		return "http2", last
	}
	return "http1", last
}
