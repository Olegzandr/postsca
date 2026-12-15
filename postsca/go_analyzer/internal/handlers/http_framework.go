package handlers

// Explicit standard API models. Successful admission/read are model
// preconditions, not observations of network exposure or execution.
import (
	"encoding/base64"
	"example.org/postsca-go-analyzer/internal/protocol"
	"fmt"
	"go/ast"
	"go/types"
	"golang.org/x/tools/go/types/typeutil"
	"net"
	"net/url"
	pathpkg "path"
	"slices"
	"strconv"
	"strings"
)

func (m *httpPath) standard(f *httpFrame, site *ast.CallExpr, fn *httpFunction, args []httpValue) (httpValue, bool) {
	unknown := httpValue{kind: "unknown"}
	if fn.fn == nil {
		return unknown, false
	}
	path, name := fn.fn.Pkg().Path(), fn.fn.Name()
	if path == "fmt" && name == "Printf" && fn.receiver == nil {
		// Operands have already been evaluated. With only built-in scalar
		// arguments formatting cannot dispatch to user-defined methods.
		if len(site.Args) == 0 || site.Ellipsis.IsValid() {
			return m.stop(f.function, site.Pos(), "Printf variadic arguments are unresolved"), true
		}
		format, ok := f.function.pkg.TypesInfo.TypeOf(site.Args[0]).Underlying().(*types.Basic)
		if !ok || format.Info()&types.IsString == 0 {
			return m.stop(f.function, site.Pos(), "Printf forwarded argument types are unresolved"), true
		}
		for _, arg := range site.Args[1:] {
			t := f.function.pkg.TypesInfo.TypeOf(arg)
			if _, ok := types.Unalias(t).(*types.Basic); !ok {
				return m.stop(f.function, arg.Pos(), "Printf argument may invoke a formatting method"), true
			}
		}
		point := m.location(f.function, site.Lparen, "Continue after normal return from fmt.Printf; byte count and write error are unknown")
		if !m.served && len(m.startupEvidence) < 128 {
			m.startupEvidence = append(m.startupEvidence, point)
		}
		return httpValue{kind: "tuple", items: []httpValue{unknown, unknown}}, true
	}
	if fn.receiver == nil && path == "crypto/aes" && name == "NewCipher" && len(args) == 1 {
		return m.aesCipher(f, site, args[0]), true
	}
	if fn.receiver == nil && path == "io" && name == "ReadFull" && len(args) == 2 {
		return m.readFull(f, site, args[0], args[1]), true
	}
	if path == "flag" {
		if v, ok := m.flagCall(f, site, fn, args); ok {
			return v, true
		}
	}
	if path == "context" && name == "Background" && fn.receiver == nil {
		return httpValue{kind: "non_nil"}, true
	}
	if path == "net/url" && fn.receiver != nil && fn.receiver.object != nil {
		obj := fn.receiver.object
		switch {
		case fn.fn.FullName() == "(*net/url.URL).Query" && obj.kind == "request_url" && len(args) == 0:
			values := m.newObject("decoded_query")
			values.fields["query"] = obj.fields["query"]
			return httpValue{kind: "object", object: values}, true
		case fn.fn.FullName() == "(net/url.Values).Get" && obj.kind == "decoded_query" && len(args) == 1:
			key := args[0]
			if key.kind != "text" || key.origin != "" {
				return m.stop(f.function, site.Lparen, "The query parameter name is unresolved"), true
			}
			query := obj.fields["query"]
			if query.origin == "" {
				fixed, _ := url.ParseQuery(query.text) // URL.Query retains the valid fields.
				return httpValue{kind: "text", text: fixed.Get(key.text), identity: true}, true
			}
			origin := query.origin + base64.RawURLEncoding.EncodeToString([]byte(key.text))
			if m.domains[origin] == nil {
				m.domains[origin] = &httpLengthDomain{}
			}
			point := m.location(f.function, site.Lparen, fmt.Sprintf("Read the first decoded URL query value for key %q from this request", key.text))
			return httpValue{kind: "text", origin: origin, identity: true, steps: []protocol.Evidence{point}}, true
		}
	}
	if path == "database/sql" && name == "Open" {
		return m.sqlOpen(f, site, fn, args), true
	}
	if path == "log" && name == "Println" && fn.receiver == nil {
		if next := m.pendingHTTPServer(f, site); next != nil {
			serving := typeutil.StaticCallee(f.function.pkg.TypesInfo, next)
			m.serverWiring = m.location(f.function, next.Pos(), serving.FullName()+" is configured to dispatch to the registered mux")
			m.startupEvidence = append(m.startupEvidence, m.serverWiring)
			return m.stop(f.function, site.Pos(), "Serving after logging is unverified"), true
		}
	}
	if path == "os" && name == "Getenv" {
		return httpValue{kind: "unknown"}, true
	}
	if (path == "os" || path == "io/ioutil") && name == "ReadFile" && fn.receiver == nil {
		if m.outcomes != nil && len(args) == 1 {
			return m.readFileOutcome(f, site, path, args[0]), true
		}
		return m.stop(f.function, site.Lparen, "The configured file's successful read and the external actor's write authority have not been established"), true
	}
	if (path == "os" || path == "io/ioutil") && name == "WriteFile" && fn.receiver == nil && len(args) == 3 {
		return m.writeFileOutcome(f, site, args[0]), true
	}
	if path == "io" && name == "ReadAll" && len(args) == 1 {
		reader := args[0]
		if reader.kind != "reader" || reader.reader == nil {
			return m.stop(f.function, site.Lparen, "ReadAll input is not the modeled request body or known reader"), true
		}
		point := m.location(f.function, site.Lparen, "io.ReadAll: complete body bytes on a normal, successful read; error branch remains separate")
		if reader.reader.exhausted {
			return httpValue{kind: "tuple", items: []httpValue{{kind: "bytes", identity: true, steps: append(slices.Clone(reader.reader.evidence), m.location(f.function, site.Lparen, "This exact reader was exhausted by the previous successful complete read"))}, {kind: "nil"}}}, true
		}
		reader.reader.exhausted = true
		reader.reader.evidence = []protocol.Evidence{point}
		reader.kind = "bytes"
		reader.steps = append(slices.Clone(reader.steps), point)
		return httpValue{kind: "tuple", items: []httpValue{reader, {kind: "nil"}}}, true
	}
	if (path == "strings" || path == "bytes") && name == "NewReader" && len(args) == 1 {
		v := args[0]
		if v.kind != "text" && v.kind != "bytes" {
			return m.stop(f.function, site.Lparen, "Reader contents are unknown"), true
		}
		v.kind = "reader"
		v.reader = &httpReadState{}
		return v, true
	}
	if path == "net/http/httptest" && name == "NewRecorder" {
		return httpValue{kind: "writer"}, true
	}
	if path == "net/http/httptest" && name == "NewRequest" && len(args) == 3 {
		body := args[2]
		if body.kind == "nil" {
			body = httpValue{kind: "reader", identity: true, reader: &httpReadState{}}
		}
		if body.kind != "reader" {
			return m.stop(f.function, site.Lparen, "The test request reader is unknown"), true
		}
		if args[1].kind != "text" || args[1].origin != "" {
			return m.stop(f.function, site.Lparen, "The concrete test request path is unknown"), true
		}
		parsed, err := url.ParseRequestURI(args[1].text)
		if err != nil {
			return m.stop(f.function, site.Lparen, "Invalid test request URI"), true
		}
		if parsed.RawPath != "" || !canonicalHTTPPath(parsed.Path) {
			return m.stop(f.function, site.Lparen, "Escaped or noncanonical request paths need a separate routing/redirect model"), true
		}
		obj := m.newObject("request")
		obj.fields = map[string]httpValue{"Body": body, "Path": {kind: "text", text: parsed.Path, identity: true}}
		m.setRequestURL(obj, "", parsed.RawQuery)
		return httpValue{kind: "object", object: obj}, true
	}
	if path == "net" && name == "Listen" && len(args) == 2 {
		if args[0].kind != "text" || args[0].origin != "" || args[0].text != "tcp" || !validHTTPAddress(args[1]) {
			return m.stop(f.function, site.Lparen, "The listener network/address is not modeled"), true
		}
		return httpValue{kind: "tuple", items: []httpValue{{kind: "listener"}, {kind: "nil"}}}, true
	}
	if path != "net/http" {
		return unknown, false
	}
	if name == "NewServeMux" {
		return m.zero(m.packages["net/http"].Types.Scope().Lookup("ServeMux").Type()), true
	}
	if name == "Handle" || name == "HandleFunc" {
		mux := m.defaultMux
		if fn.receiver != nil {
			if fn.receiver.object == nil || fn.receiver.object.kind != "mux" {
				return m.stop(f.function, site.Lparen, "Unknown registration receiver"), true
			}
			mux = fn.receiver.object
		}
		if mux == m.defaultMux && m.defaultMuxUnverified {
			return m.stop(f.function, site.Lparen, "Imported initialization may have modified DefaultServeMux; its initial route state is unverified"), true
		}
		if len(args) != 2 || args[0].kind != "text" || args[0].origin != "" || !simpleHTTPPattern(args[0].text) || args[1].kind != "function" {
			return m.stop(f.function, site.Lparen, "Registration requires a known simple route and one typed callback"), true
		}
		if _, exists := mux.routes[args[0].text]; exists {
			return m.stop(f.function, site.Lparen, "Repeated route registration may panic"), true
		}
		v := args[1]
		if name == "HandleFunc" {
			// The standard API explicitly wraps its ordinary function
			// parameter in HandlerFunc; Handle accepts a Handler interface
			// and must preserve its concrete ServeHTTP implementation.
			v.handlerFunc = true
		}
		v.steps = append(slices.Clone(v.steps), m.location(f.function, site.Lparen, "Register callback on this exact ServeMux; registration does not execute it"))
		mux.routes[args[0].text] = v
		return httpValue{kind: "tuple"}, true
	}
	if name == "ListenAndServe" || name == "ListenAndServeTLS" || name == "Serve" || name == "ServeTLS" {
		var handler, address httpValue
		if fn.receiver != nil {
			if fn.receiver.object == nil || fn.receiver.object.kind != "server" {
				return m.stop(f.function, site.Lparen, "Unknown HTTP Server receiver"), true
			}
			handler = fn.receiver.object.fields["Handler"]
			address = fn.receiver.object.fields["Addr"]
			if address.kind == "" {
				address = httpValue{kind: "text", text: ":80"}
			}
		} else {
			// For all four package functions the handler is the final parameter.
			if len(args) < 2 {
				return m.stop(f.function, site.Lparen, "Serving handler argument is unavailable"), true
			}
			handler, address = args[len(args)-1], args[0]
		}
		if handler.kind == "nil" || handler.kind == "" {
			handler = httpValue{kind: "object", object: m.defaultMux}
		}
		mux := handler.object
		registered := mux != nil && mux.kind == "mux" && (mux != m.defaultMux || !m.defaultMuxUnverified) && len(mux.routes) > 0
		if name == "ListenAndServeTLS" || name == "ServeTLS" {
			if registered {
				m.pendingMux = mux
				m.serverWiring = m.location(f.function, site.Lparen, "Configured TLS serving operation for this registered mux")
			}
			return m.stop(f.function, site.Lparen, "TLS startup is unverified"), true
		}
		if name == "ListenAndServe" {
			if !registered && !validHTTPAddress(address) {
				return m.stop(f.function, site.Lparen, "No verified registered route and no modeled listener address"), true
			}
			if registered && !m.instanceMode && len(mux.routes) > 1 {
				m.pendingMux = mux
				m.serverWiring = m.location(f.function, site.Lparen, "Configured HTTP serving operation for this registered mux")
				return m.stop(f.function, site.Lparen, "Inspecting the registered callback paths"), true
			}
		}
		if name == "Serve" && (len(args) < 1 || args[0].kind != "listener") {
			return m.stop(f.function, site.Lparen, "A non-nil successfully acquired listener has not been established"), true
		}
		m.requestID++
		body := httpValue{kind: "reader", origin: fmt.Sprintf("admitted-http-body/%d", m.requestID), identity: true, reader: &httpReadState{}, steps: []protocol.Evidence{m.location(f.function, site.Lparen, "http-admitted-body/1: conditional on delivery to the handler, the request supplies finite client body bytes; server startup, network exposure and actual execution are outside this proof")}}
		if m.instanceMode {
			body.origin += fmt.Sprintf("/route-plan/%v", m.routePlan)
		}
		m.domains[body.origin] = &httpLengthDomain{}
		obj := m.newObject("request")
		if m.instanceMode {
			obj.id += fmt.Sprintf("/route-plan/%v", m.routePlan)
		}
		obj.fields["Body"] = body
		m.setRequestURL(obj, body.origin, "")
		req := httpValue{kind: "object", object: obj}
		m.dispatch(f, site, handler, httpValue{kind: "writer"}, req)
		if m.enumerateAll && name == "ListenAndServe" && !validHTTPAddress(address) {
			// Handler entry proves an existential path. The continuation after
			// a listen error is outside that search and may contain more calls.
			m.stop(f.function, site.Lparen, "Registered request paths inspected; the continuation on listener failure was not examined")
		}
		// Enumeration ends this finite model after one admitted request.
		// It never invents an ordinary return from a running server.
		if m.instanceMode && m.hit == nil && m.blocked == "" {
			m.terminal = true
		}
		// A serving call cannot be crossed as an ordinary successful return.
		if !m.instanceMode && m.hit == nil && m.blocked == "" {
			m.stop(f.function, site.Lparen, "No verified selected call on the served handler path")
		}
		return unknown, true
	}
	if name == "ServeHTTP" && fn.receiver != nil && len(args) == 2 {
		m.dispatch(f, site, *fn.receiver, args[0], args[1])
		return unknown, true
	}
	return unknown, false
}

// Describe the next straight-line serving statement without stepping over an
// opaque logger (its writer can be replaced) or assuming valid credentials.
func (m *httpPath) pendingHTTPServer(f *httpFrame, logging *ast.CallExpr) *ast.CallExpr {
	if f.function.body == nil {
		return nil
	}
	body := f.function.body.List
	if len(body) < 2 {
		return nil
	}
	prev, ok := body[len(body)-2].(*ast.ExprStmt)
	if !ok || prev.X != logging {
		return nil
	}
	last, ok := body[len(body)-1].(*ast.ExprStmt)
	if !ok {
		return nil
	}
	call, ok := last.X.(*ast.CallExpr)
	if !ok {
		return nil
	}
	info := f.function.pkg.TypesInfo
	if fn := typeutil.StaticCallee(info, call); fn != nil && fn.FullName() == "log.Fatal" && len(call.Args) == 1 {
		call, ok = call.Args[0].(*ast.CallExpr)
		if !ok {
			return nil
		}
	}
	fn := typeutil.StaticCallee(info, call)
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || fn == nil || (fn.FullName() != "(*net/http.Server).ListenAndServe" && fn.FullName() != "(*net/http.Server).ListenAndServeTLS") {
		return nil
	}
	id, ok := sel.X.(*ast.Ident)
	if !ok {
		return nil
	}
	cell := f.env[info.Uses[id]]
	if cell == nil || cell.value.object == nil || cell.value.object.kind != "server" {
		return nil
	}
	mux := cell.value.object.fields["Handler"].object
	if mux == nil || mux.kind != "mux" {
		return nil
	}
	if mux == m.defaultMux && m.defaultMuxUnverified {
		return nil
	}
	// Evaluating the arguments must not replace the mux before serving.
	for _, arg := range call.Args {
		if _, ok := ast.Unparen(arg).(*ast.Ident); !ok && info.Types[arg].Value == nil {
			return nil
		}
	}
	m.pendingMux = mux
	return call
}

func (m *httpPath) dispatch(f *httpFrame, site *ast.CallExpr, handler, writer, request httpValue) {
	route := protocol.HTTPSeedRoute{MuxID: "direct-handler", Handler: "", Pattern: "<direct-handler>", Serving: m.location(f.function, site.Lparen, "Serving operation for this admitted handler")}
	if request.object != nil {
		route.RequestID = request.object.id
		route.SourceID = request.object.fields["Body"].origin
	}
	if handler.kind == "object" && handler.object != nil && handler.object.kind == "mux" {
		route.MuxID = handler.object.id
		if handler.object == m.defaultMux && m.defaultMuxUnverified {
			m.stop(f.function, site.Lparen, "Imported initialization may have modified DefaultServeMux; its served state is unverified")
			return
		}
		if m.instanceMode {
			patterns := make([]string, 0, len(handler.object.routes))
			for pattern := range handler.object.routes {
				patterns = append(patterns, pattern)
			}
			slices.Sort(patterns)
			if request.object != nil {
				if path, ok := request.object.fields["Path"]; ok {
					selected := ""
					for _, pattern := range patterns {
						if (path.text == pattern || strings.HasSuffix(pattern, "/") && strings.HasPrefix(path.text, pattern)) && len(pattern) > len(selected) {
							selected = pattern
						}
					}
					if selected == "" {
						return
					} // verified default 404; no application callback
					patterns = []string{selected}
				}
			}
			if len(patterns) == 0 {
				return
			} // empty served mux has no application callback
			choice := 0
			depth := m.routeDepth
			if depth < len(m.routePlan) {
				choice = m.routePlan[depth]
			}
			if choice < 0 || choice >= len(patterns) {
				m.stop(f.function, site.Lparen, "The selected route plan no longer resolves")
				return
			}
			if m.enumerateAll && depth >= len(m.routePlan) {
				for i := 1; i < len(patterns); i++ {
					plan := append(slices.Clone(m.routePlan), make([]int, depth-len(m.routePlan))...)
					m.pendingPlans = append(m.pendingPlans, append(plan, i))
				}
			}
			m.routeDepth++
			route.Pattern = patterns[choice]
			handler = handler.object.routes[route.Pattern]
		} else {
			// Legacy single-observation sessions retain their original boundary.
			if len(handler.object.routes) != 1 {
				m.stop(f.function, site.Lparen, "The bounded model requires one unambiguous registered route on the served mux")
				return
			}
			for pattern, callback := range handler.object.routes {
				if request.object != nil {
					if path, ok := request.object.fields["Path"]; ok && !(path.text == pattern || strings.HasSuffix(pattern, "/") && strings.HasPrefix(path.text, pattern)) {
						m.stop(f.function, site.Lparen, "The concrete request does not match the registered route")
						return
					}
				}
				route.Pattern = pattern
				handler = callback
			}
		}
	}
	if handler.kind != "function" || handler.fn == nil || request.kind != "object" || request.object == nil || request.object.kind != "request" {
		m.stop(f.function, site.Lparen, "Served handler/request identity could not be resolved")
		return
	}
	if !handler.handlerFunc {
		m.stop(f.function, site.Lparen, "HTTP Handler dynamic type is not verified as net/http.HandlerFunc; custom ServeHTTP behavior requires a separate model")
		return
	}
	route.Handler = handler.fn.sourceID(f.function.pkg.Fset)
	oldRoute := m.route
	m.route = route
	defer func() { m.route = oldRoute }()
	if handler.fn.params == nil || handler.fn.fn != nil && handler.fn.fn.Signature().Params().Len() != 2 {
		m.stop(f.function, site.Lparen, "HTTP callback signature is not verified")
		return
	}
	m.chain = append(slices.Clone(m.chain), handler.steps...)
	m.chain = append(m.chain, m.location(f.function, site.Lparen, "Framework dispatch to the selected callback on this served handler/mux instance"))
	oldServed, oldScope := m.served, m.scope
	defer func() { m.served, m.scope = oldServed, oldScope }()
	m.served = true
	m.scope = "test_request"
	if body := request.object.fields["Body"]; body.origin != "" {
		m.scope = "admitted_request"
	}
	m.invoke(handler.fn, []httpValue{writer, request})
}

// Only requests created by the model acquire a URL source. Concrete test
// requests retain their parsed query, independently of their body reader.
func (m *httpPath) setRequestURL(request *httpObject, bodySource, raw string) {
	query := httpValue{kind: "text", text: raw}
	if bodySource != "" {
		route := protocol.HTTPSeedRoute{RequestID: request.id, SourceID: bodySource}
		query.origin = route.QuerySourcePrefix()
	}
	u := m.newObject("request_url")
	u.fields["query"] = query
	request.fields["URL"] = httpValue{kind: "object", object: u}
}

func simpleHTTPPattern(pattern string) bool {
	if !strings.HasPrefix(pattern, "/") {
		return false
	}
	for _, r := range pattern {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("/_-.", r)) {
			return false
		}
	}
	return canonicalHTTPPath(pattern)
}

func canonicalHTTPPath(value string) bool {
	if !strings.HasPrefix(value, "/") {
		return false
	}
	clean := pathpkg.Clean(value)
	if strings.HasSuffix(value, "/") && !strings.HasSuffix(clean, "/") {
		clean += "/"
	}
	return clean == value
}

func validHTTPAddress(v httpValue) bool {
	if v.kind != "text" || v.origin != "" {
		return false
	}
	if v.text == "" {
		return true
	} // net/http's default :http service
	host, port, err := net.SplitHostPort(v.text)
	if err != nil {
		return false
	}
	if host != "" && host != "localhost" && net.ParseIP(host) == nil {
		return false
	}
	n, err := strconv.Atoi(port)
	return err == nil && n >= 0 && n <= 65535
}
