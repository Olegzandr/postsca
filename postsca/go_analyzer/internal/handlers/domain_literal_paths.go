package handlers

import (
	"bufio"
	"go/ast"
	"go/constant"
	"go/types"
	"io"
	"net/http"
	"strings"

	"example.org/postsca-go-analyzer/internal/protocol"
)

func (s domainProgram) literalStringReader(expression ast.Expr, locals map[types.Object]domainLocal) (string, bool) {
	local, ok := s.localValue(expression, locals)
	if !ok || local.value == nil {
		return "", false
	}
	newReader, ok := ast.Unparen(local.value).(*ast.CallExpr)
	if !ok || !domainCallee(s.main.pkg, newReader, "strings", "NewReader") || len(newReader.Args) != 1 {
		return "", false
	}
	return s.stringValue(newReader.Args[0])
}

func (s domainProgram) plainHTMLText(call *ast.CallExpr, locals map[types.Object]domainLocal) (DomainPath, bool) {
	if !domainCallee(s.main.pkg, call, netHTML, "Parse") || len(call.Args) != 1 {
		return DomainPath{}, false
	}
	text, ok := s.literalStringReader(call.Args[0], locals)
	if !ok || len(text) == 0 || len(text) >= 256 || strings.ContainsFunc(text, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z')
	}) {
		return DomainPath{}, false
	}
	op := domainBinding(netModule, netHTML, "(*parser).addText")
	parser, ok := s.audited(op, "853f334017c5b37c282635101af5a5e1483c2bb07b7cfac90f195fa7676c596d",
		"Audited parser creates one text node for the single plain text token")
	if !ok {
		return DomainPath{}, false
	}
	tokenizer, ok := s.audited(domainBinding(netModule, netHTML, "(*Tokenizer).Next"),
		"e0167fa69083f5c525f217f15aba048c722d3eaffdc6ab561bfcdbaa8419d1b8", "Selected tokenizer yields one token for this literal")
	if !ok {
		return DomainPath{}, false
	}
	path, ok := s.makeLocalPath("html-single-text-token", []string{"web.html.parse", "web.html.node"}, op,
		map[string]any{"web.html.coalescing_appends": 0}, call)
	path.Evidence = append(path.Evidence, parser, tokenizer)
	return path, ok
}

func (s domainProgram) literalHTTPResponse(call *ast.CallExpr, locals map[types.Object]domainLocal) (DomainPath, bool) {
	if !domainCallee(s.main.pkg, call, "net/http", "ReadResponse") || len(call.Args) != 2 ||
		!s.main.pkg.TypesInfo.Types[call.Args[1]].IsNil() {
		return DomainPath{}, false
	}
	raw, reader, ok := s.literalBufferedReader(call.Args[0], locals)
	if !ok || !strings.HasPrefix(raw, "HTTP/1.1 200 ") {
		return DomainPath{}, false
	}
	// This reads analyzer-owned bytes from a proven code constant. It never
	// runs target code or consults a socket. Restrict to finite length framing.
	facts := map[string]any{"web.input.origin": "application", "web.http.version": "http1"}
	response, err := http.ReadResponse(bufio.NewReader(strings.NewReader(raw)), nil)
	if err == nil {
		defer response.Body.Close()
		head, body, separate := strings.Cut(raw, "\r\n\r\n")
		if separate && finiteLengthHeaders(head) && len(response.TransferEncoding) == 0 && response.ContentLength >= 0 {
			read, err := io.Copy(io.Discard, response.Body)
			facts["web.http.message_part_processed"] = "response_headers"
			facts["web.http.response_framing_valid"] = err == nil && read == int64(len(body)) && read == response.ContentLength
		}
	}
	return s.makeLocalPath("http1-bound-constant-response", []string{"web.http.exchange"},
		domainBinding("stdlib", "net/http", "ReadResponse"), facts, call, reader.pos)
}

func (s domainProgram) literalHTTPRequest(call *ast.CallExpr, locals map[types.Object]domainLocal) (DomainPath, bool) {
	if !domainCallee(s.main.pkg, call, "net/http", "ReadRequest") || len(call.Args) != 1 {
		return DomainPath{}, false
	}
	raw, reader, ok := s.literalBufferedReader(call.Args[0], locals)
	if !ok {
		return DomainPath{}, false
	}
	request, err := http.ReadRequest(bufio.NewReader(strings.NewReader(raw)))
	if err != nil || request.Proto != "HTTP/1.1" {
		return DomainPath{}, false
	}
	part := "request_headers"
	if len(request.Trailer) > 0 {
		part = "request_trailer_declarations"
	}
	return s.makeLocalPath("http1-bound-constant-request", []string{"web.http.exchange"},
		domainBinding("stdlib", "net/http", "ReadRequest"), map[string]any{
			"web.http.message_part_processed": part, "web.input.origin": "application", "web.http.version": "http1",
		}, call, reader.pos)
}

func (s domainProgram) literalBufferedReader(expr ast.Expr, locals map[types.Object]domainLocal) (string, domainLocal, bool) {
	reader, ok := s.localValue(expr, locals)
	if !ok || reader.value == nil {
		return "", domainLocal{}, false
	}
	buffered, ok := ast.Unparen(reader.value).(*ast.CallExpr)
	if !ok || !domainCallee(s.main.pkg, buffered, "bufio", "NewReader") || len(buffered.Args) != 1 {
		return "", domainLocal{}, false
	}
	raw, ok := s.literalStringReader(buffered.Args[0], locals)
	return raw, reader, ok && len(raw) <= 32*1024
}

func finiteLengthHeaders(head string) bool {
	var lengths int
	for _, line := range strings.Split(head, "\r\n")[1:] {
		name, _, ok := strings.Cut(line, ":")
		if !ok || name == "" || strings.TrimSpace(name) != name || strings.ContainsAny(line, "\r\n") {
			return false
		}
		if strings.EqualFold(name, "Content-Length") {
			lengths++
		}
	}
	return lengths == 1
}

func (s domainProgram) exclusiveEncoder(call *ast.CallExpr, locals map[types.Object]domainLocal) (DomainPath, bool) {
	const pkg = netHTTP2 + "/hpack"
	if !domainCallee(s.main.pkg, call, pkg, "WriteField") {
		return DomainPath{}, false
	}
	site, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	if !ok || s.main.pkg.TypesInfo.Selections[site] == nil || s.main.pkg.TypesInfo.Selections[site].Kind() != types.MethodVal {
		return DomainPath{}, false
	}
	local, ok := s.localValue(site.X, locals)
	if !ok || local.value == nil {
		return DomainPath{}, false
	}
	init, ok := ast.Unparen(local.value).(*ast.CallExpr)
	if !ok || !domainCallee(s.main.pkg, init, pkg, "NewEncoder") || len(init.Args) != 1 {
		return DomainPath{}, false
	}
	writer, ok := s.localValue(init.Args[0], locals)
	if !ok || s.namedLiteral(writer.value, "bytes.Buffer") == nil {
		return DomainPath{}, false
	}
	op := domainBinding(netModule, pkg, "(*Encoder).WriteField")
	point, ok := s.audited(op, "a9c57bec32cdd84c8372aa9622c6d6c99a25d47133952b88a3f391f3e411bd4c",
		"Audited fresh encoder and nonescaping writer; this invocation is the first use of the encoder")
	if !ok {
		return DomainPath{}, false
	}
	path, ok := s.makeLocalPath("hpack-exclusive-first-write", []string{"web.http.encoder"}, op,
		map[string]any{"web.hpack.concurrent_table_size_update": false}, call, local.pos)
	path.Evidence = append(path.Evidence, point)
	if ok {
		if frame, found := s.headerFrameForBuffer(call, init.Args[0]); found {
			path.Model = "hpack-response-frame-same-buffer"
			path.Properties["web.hpack.encode_frame"] = "response_headers"
			path.Evidence = append(path.Evidence, frame)
		}
	}
	return path, ok
}

// A status field alone is only a header block. Follow the exact bytes into the
// typed frame writer before claiming the frame attached to this encoder.
func (s domainProgram) headerFrameForBuffer(write *ast.CallExpr, buffer ast.Expr) (protocol.Evidence, bool) {
	info := s.main.pkg.TypesInfo
	id, ok := ast.Unparen(buffer).(*ast.Ident)
	if !ok || len(write.Args) != 1 {
		return protocol.Evidence{}, false
	}
	obj := info.Uses[id]
	field := s.namedLiteral(write.Args[0], netHTTP2+"/hpack.HeaderField")
	if field == nil {
		return protocol.Evidence{}, false
	}
	name, nameKnown := s.stringValue(literalField(field, "Name"))
	value, valueKnown := s.stringValue(literalField(field, "Value"))
	if !nameKnown || !valueKnown || name != ":status" || len(value) != 3 || value[0] < '2' || value[0] > '5' ||
		value[1] < '0' || value[1] > '9' || value[2] < '0' || value[2] > '9' {
		return protocol.Evidence{}, false
	}
	for _, stmt := range s.main.decl.Body.List {
		if stmt.Pos() <= write.End() {
			continue
		}
		var expression ast.Expr
		switch st := stmt.(type) {
		case *ast.ExprStmt:
			expression = st.X
		case *ast.AssignStmt:
			if len(st.Rhs) == 1 {
				expression = st.Rhs[0]
			}
		default:
			return protocol.Evidence{}, false
		}
		call, ok := expression.(*ast.CallExpr)
		if !ok || len(call.Args) != 1 || !domainCallee(s.main.pkg, call, netHTTP2, "WriteHeaders") {
			continue
		}
		params := s.namedLiteral(call.Args[0], netHTTP2+".HeadersFrameParam")
		if params == nil || !keyedFields(params) {
			continue
		}
		endHeaders := info.Types[literalField(params, "EndHeaders")].Value
		streamID := info.Types[literalField(params, "StreamID")].Value
		if endHeaders == nil || !constant.BoolVal(endHeaders) || streamID == nil || constant.Sign(streamID) <= 0 {
			continue
		}
		bytes, ok := literalField(params, "BlockFragment").(*ast.CallExpr)
		if !ok || !domainCallee(s.main.pkg, bytes, "bytes", "Bytes") {
			continue
		}
		selector, ok := ast.Unparen(bytes.Fun).(*ast.SelectorExpr)
		if !ok {
			continue
		}
		used, ok := selector.X.(*ast.Ident)
		if !ok || info.Uses[used] != obj {
			continue
		}
		encoder := ast.Unparen(write.Fun).(*ast.SelectorExpr)
		encoderID, ok := ast.Unparen(encoder.X).(*ast.Ident)
		for occurrence, bound := range info.Uses {
			if bound == obj && occurrence.Pos() > id.Pos() && occurrence.Pos() < used.Pos() {
				return protocol.Evidence{}, false
			}
			if ok && bound == info.Uses[encoderID] && occurrence.Pos() > encoderID.Pos() && occurrence.Pos() < used.Pos() {
				return protocol.Evidence{}, false
			}
		}
		return s.point(s.main, call.Lparen, "This frame receives the header block from the exact encoder buffer")
	}
	return protocol.Evidence{}, false
}
