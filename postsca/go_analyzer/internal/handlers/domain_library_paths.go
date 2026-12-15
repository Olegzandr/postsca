package handlers

import (
	"go/ast"
	"go/constant"
	"go/types"
	"slices"
	"strings"

	"example.org/postsca-go-analyzer/internal/protocol"
)

// These audited source snapshots establish implementation behavior. API and
// module names alone do not establish accounting, dispatch, or state updates.
const http2ServerSource = "77ddffdc2cd5f2fb9f605faa3454448a53ca0e147fe8bdcbfe6e64b6583e3048"
const http2ClientSource = "ba974b716cb9e05d6260258eccec9fa2576115c430d6633132f8c139db1e0ae0"
const http2WriteSource = "619ff0a2b2ffab783f076eb315116babefbe24a59063b7b5d60c7f72ecef29ea"

func (s domainProgram) httpStages() []DomainPath {
	var paths []DomainPath
	for _, stage := range []struct {
		symbol, source, role, object, part string
		extra                              map[string]any
	}{
		{"(*stream).processTrailerHeaders", http2ServerSource, "server", "web.http.exchange", "request_trailers", nil},
		{"(*clientConnReadLoop).processTrailers", http2ClientSource, "client", "web.http.exchange", "response_trailers", nil},
		{"(*clientConnReadLoop).handleResponse", http2ClientSource, "client", "web.http.exchange", "response_headers",
			map[string]any{"web.http.input_form": "response"}},
		{"(*serverConn).newWriterAndRequestNoBody", http2ServerSource, "server", "web.http.exchange", "",
			map[string]any{"web.http.trailer_entries_count_toward_header_limits": false}},
		{"(*serverConn).processSettingInitialWindowSize", http2ServerSource, "server", "web.http.connection", "",
			map[string]any{"web.http.initial_window_update_visits_each_stream": true}},
	} {
		op := domainBinding(netModule, netHTTP2, stage.symbol)
		definition, ok := s.audited(op, stage.source, "Audited implementation of this exact HTTP/2 stage in the selected source")
		if !ok {
			continue
		}
		evidence := s.reachable(op)
		if len(evidence) == 0 && stage.part == "" {
			// These two properties describe the selected server implementation.
			// The separate observation about receiving/processing a frame stays open.
			entry := domainBinding(netModule, netHTTP2, "(*Server).ServeConn")
			if receipt, ok := s.audited(entry, http2ServerSource, "Server entry selects the same audited parser and settings handler"); ok {
				if entryPath := s.reachable(entry); len(entryPath) > 0 {
					evidence = append(entryPath, receipt)
				}
			}
		}
		if len(evidence) == 0 {
			continue
		}
		facts := map[string]any{"web.http.endpoint_role": stage.role, "web.http.implementation_module": netModule,
			"web.http.version": "http2"}
		if stage.part != "" {
			facts["web.http.message_part_processed"] = stage.part
		}
		for name, value := range stage.extra {
			facts[name] = value
		}
		// Accounting is a property of this parser. Presence of a Trailer
		// declaration in a particular request remains a separate observation.
		paths = append(paths, DomainPath{"http2-typed-stage", []string{stage.object}, op, facts, append(evidence, definition)})
	}
	if path, ok := s.responseHeaderEncoder(); ok {
		paths = append(paths, path)
	}
	if path, ok := s.quicTrailerStage(); ok {
		paths = append(paths, path)
	}
	return paths
}

func (s domainProgram) responseHeaderEncoder() (DomainPath, bool) {
	// writeFrame also writes trailers. Require the particular typed HPACK call
	// for the response status in its body, rather than the writer's name alone.
	writer := domainBinding(netModule, netHTTP2, "(*writeResHeaders).writeFrame")
	point, ok := s.audited(writer, http2WriteSource, "Audited HTTP/2 response frame writer")
	if !ok {
		return DomainPath{}, false
	}
	op := domainBinding(netModule, netHTTP2, "encKV")
	evidence := s.reachable(op)
	if len(evidence) == 0 {
		return DomainPath{}, false
	}
	callSite := evidence[len(evidence)-1]
	if callSite.Function != "(*"+netHTTP2+".writeResHeaders).writeFrame" || callSite.SHA256 != point.SHA256 {
		return DomainPath{}, false
	}
	fn := s.declaration(writer)
	status := false
	ast.Inspect(fn.decl.Body, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok || len(call.Args) != 3 || !domainCallee(fn.pkg, call, netHTTP2, "encKV") {
			return !status
		}
		pos := fn.pkg.Fset.PositionFor(call.Lparen, false)
		v := fn.pkg.TypesInfo.Types[call.Args[1]].Value
		status = pos.Line == callSite.Line && pos.Column == callSite.Column && v != nil &&
			v.Kind() == constant.String && constant.StringVal(v) == ":status"
		return !status
	})
	return DomainPath{"http2-hpack-status-field", []string{"web.http.encoder"}, op,
		map[string]any{"web.hpack.encode_frame": "response_headers"}, append(evidence, point)}, status
}

func (s domainProgram) quicTrailerStage() (DomainPath, bool) {
	const module = "github.com/quic-go/quic-go"
	const pkg = module + "/http3"
	op := domainBinding(module, pkg, "parseTrailers")
	fn := s.declaration(op)
	if fn.decl == nil {
		return DomainPath{}, false
	}
	// Confirm a typed trailer decoder rather than an unrelated same-name helper.
	sig := fn.fn.Signature()
	if sig.Results().Len() != 2 || types.TypeString(sig.Results().At(0).Type(), nil) != "net/http.Header" ||
		sig.Params().Len() == 0 || !strings.HasPrefix(types.TypeString(sig.Params().At(0).Type(), nil), "github.com/quic-go/qpack.") {
		return DomainPath{}, false
	}
	evidence := s.reachable(op)
	var role, part string
	for _, e := range evidence {
		switch e.Function {
		case "(*" + pkg + ".Server).Serve", "(*" + pkg + ".Server).ServeListener", "(*" + pkg + ".Server).ServeQUICConn":
			role, part = "server", "request_trailers"
		case "(*" + pkg + ".Transport).RoundTrip", "(*" + pkg + ".ClientConn).RoundTrip":
			role, part = "client", "response_trailers"
		}
	}
	point, ok := s.point(fn, fn.decl.Pos(), "Typed HTTP/3 trailer decoding stage on this request or response path")
	if !ok || role == "" {
		return DomainPath{}, false
	}
	return DomainPath{"http3-typed-trailer-stage", []string{"web.http.exchange"}, op,
		map[string]any{"web.http.message_part_processed": part, "web.http.version": "http3", "web.http.endpoint_role": role,
			"web.http.implementation_module": module}, append(evidence, point)}, true
}

func (s domainProgram) otelPaths() []DomainPath {
	const common = "748918141b4a4164f76af5f0db58368f93624610bff846038759a9c4ce67902a"
	const darwin = "b6b54557c6a935a714ed05e777394109c51931db2a5241372f11a7230fa6a813"
	const windows = "17c8cf4b97d865ef15b8dca2ee2f435cedf6fe73aeeff98bc57e6490e7037a6e"
	op := domainBinding(otelSDK, otelResource, "(hostIDDetector).Detect")
	detect, ok := s.audited(op, common, "Audited use of the platform host-ID reader by this detector")
	if !ok {
		return nil
	}
	fn := s.declaration(op)
	provider := fn.pkg.Types.Scope().Lookup("platformHostIDReader")
	if provider == nil {
		return nil
	}
	platform, ok := s.point(fn, provider.Pos(), "Provider selected by the compiled platform-specific initializer")
	if !ok {
		return nil
	}
	var value string
	points := []protocol.Evidence{detect, platform}
	switch platform.SHA256 {
	case darwin:
		exec, ok := s.audited(domainBinding(otelSDK, otelResource, "execCommand"),
			"018fa0d1e1832f0f870a97c0457d6e508cf6343a0b5a84c840d3d22c12675af2", "Platform adapter uses an external process")
		if !ok {
			return nil
		}
		points = append(points, exec)
		value = "external_tool"
	case windows:
		value = "platform_api"
	default:
		return nil // A fallback on file availability in the target is a runtime choice.
	}
	// No other selected file can reassign or take the address of these cells.
	vars := []types.Object{provider, fn.pkg.Types.Scope().Lookup("hostID"), fn.pkg.Types.Scope().Lookup("defaultHostIDProvider")}
	for ident, used := range fn.pkg.TypesInfo.Uses {
		if slices.Contains(vars, used) {
			site, ok := s.point(fn, ident.Pos(), "Provider reference")
			if !ok || site.SHA256 != common && site.SHA256 != platform.SHA256 {
				return nil
			}
		}
	}
	evidence := s.reachable(op)
	if len(evidence) == 0 {
		evidence = s.otelHostIDOption()
		if len(evidence) == 0 {
			return nil
		}
	}
	return []DomainPath{{"otel-audited-platform-provider", []string{"system.resource_detection"}, op,
		map[string]any{"system.resource_detection.provider": value, "go.operation.implementation_module": otelSDK}, append(evidence, points...)}}
}

func (s domainProgram) otelHostIDOption() []protocol.Evidence {
	if s.main.decl == nil {
		return nil
	}
	var receipts []protocol.Evidence
	for _, source := range []struct{ name, sha string }{
		{"New", "38fe62632be83e9dac9146530a86efa4e00f9edc7a5b20c52fdf6c6656ff0a98"},
		{"WithHostID", "d8ab92c6dc7f7c6bcd0a762c4f53ce0ad0315d22743de7fa27565a8439747366"},
		{"detect", "85d6866c4f53818ab1a20c9f5f82b43f66c039ec5b2c3eba6ce30545310e9752"},
	} {
		point, ok := s.audited(domainBinding(otelSDK, otelResource, source.name), source.sha,
			"Audited resource option is applied to the detector in this call")
		if !ok {
			return nil
		}
		receipts = append(receipts, point)
	}
	for _, st := range s.main.decl.Body.List {
		var expr ast.Expr
		switch st := st.(type) {
		case *ast.ExprStmt:
			expr = st.X
		case *ast.AssignStmt:
			if len(st.Rhs) == 1 {
				expr = st.Rhs[0]
			}
		case *ast.DeclStmt:
			continue
		default:
			return nil
		}
		call, ok := expr.(*ast.CallExpr)
		if !ok || !domainCallee(s.main.pkg, call, otelResource, "New") || len(call.Args) != 2 || call.Ellipsis.IsValid() {
			continue
		}
		option, ok := ast.Unparen(call.Args[1]).(*ast.CallExpr)
		if !ok || !domainCallee(s.main.pkg, option, otelResource, "WithHostID") || len(option.Args) != 0 {
			continue
		}
		point, ok := s.point(s.main, call.Lparen, "The exact WithHostID option is passed directly to this resource constructor")
		if !ok {
			return nil
		}
		return append([]protocol.Evidence{point}, receipts...)
	}
	return nil
}
