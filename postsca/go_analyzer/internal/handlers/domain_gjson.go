package handlers

import (
	"strings"

	"example.org/postsca-go-analyzer/internal/protocol"
)

const gjsonModule = "github.com/tidwall/gjson"

func (s domainProgram) gjsonPaths() []DomainPath {
	op := domainBinding(gjsonModule, gjsonModule, "Get")
	if s.declaration(op).decl == nil {
		return nil
	}
	path := analyzeHTTPPath(s.ctx, s.session, op)
	if path.blocked != "" || path.hit == nil || path.hit.scope != "admitted_request" ||
		len(path.hit.arguments) != 2 || len(path.hit.argumentPoints) != 2 {
		return nil
	}
	// In this implementation ordinary keys fall through to the scan of the
	// first argument. Custom modifiers/subselectors can return before the scan.
	scan, audited := s.audited(op, "6e2eacf611dc2f9bd7bf841f7121c77f9927e6081b369f51cd102ba9b5a29cb6",
		"Get reads the first string as JSON on the ordinary key lookup path")
	req := protocol.ConditionRequest{ProtocolVersion: protocol.Version, RequestID: "domain-static-paths", ProjectRef: s.ref,
		Condition: protocol.Condition{ID: "document_origin", Kind: "data_control", Binding: op}}
	frame := path.gjsonDocument(req, scan, audited)
	if len(frame.Properties) == 0 {
		return nil
	}
	return []DomainPath{frame}
}

// Keep both observations on the same captured call. Another call to Get, or
// the second argument of this call, cannot supply the document's provenance.
func (m *httpPath) gjsonDocument(req protocol.ConditionRequest, scan protocol.Evidence, audited bool) DomainPath {
	controlAt := func(index int, extent string) protocol.ConditionResponse {
		req.Condition.Control = &protocol.FiniteControl{Index: index, Extent: extent, Actor: "actor.untrusted", SourceModel: "http_request_input"}
		return m.argumentControl(req)
	}
	control := controlAt(0, "choose") // Get(document, path): document is argument zero.
	facts := map[string]any{}
	frame := DomainPath{Model: "gjson-get-http-document", Types: []string{"gjson.processing"},
		Operation: req.Condition.Binding, Properties: facts, Evidence: control.Basis.Evidence}
	doc, key := m.hit.arguments[0], m.hit.arguments[1]
	route := m.hit.seed.Route
	ownsInput := func(origin string) bool {
		return origin != "" && (origin == route.SourceID || route.OwnsQuerySource(origin))
	}
	switch control.Basis.Code {
	case "http_argument_independent":
		facts["gjson.processing.document_origin"] = "application_fixed"
	case "http_argument_identity":
		if !ownsInput(doc.origin) {
			return frame
		}
		facts["gjson.processing.document_origin"] = "externally_chosen_unrestricted"
	case "http_argument_unknown":
		// Appending a known nonempty suffix keeps the source's influence but
		// excludes documents not ending in that suffix. Other transforms stay open.
		if doc.kind == "text" && ownsInput(doc.origin) && doc.suffix != "" && controlAt(0, "influence").Basis.Code == "http_argument_influence" {
			facts["gjson.processing.document_origin"] = "externally_influenced_restricted"
		}
	}
	if !audited || doc.kind != "text" || key.kind != "text" {
		return frame
	}
	// Prove a nonempty document can reach the scan. An unknown restriction
	// can constrain the document to empty, so it cannot supply this witness.
	if control.Basis.Code != "http_argument_identity" && !(control.Basis.Code == "http_argument_independent" && doc.text != "") {
		return frame
	}
	if key.origin == "" {
		if strings.HasPrefix(key.text, "@") || strings.HasPrefix(key.text, "[") || strings.HasPrefix(key.text, "{") || strings.HasPrefix(key.text, "..") {
			return frame
		}
		frame.Evidence = append(frame.Evidence, m.hit.argumentPoints[1])
	} else {
		// An independently selectable key can be an ordinary field name while
		// preserving the proved domain of the document in the same request.
		if !ownsInput(key.origin) || key.origin == doc.origin || controlAt(1, "choose").Basis.Code != "http_argument_identity" {
			return frame
		}
		frame.Evidence = append(frame.Evidence, m.hit.argumentPoints[1])
		frame.Evidence = append(frame.Evidence, key.steps...)
	}
	frame.Evidence = append(frame.Evidence, scan)
	facts["gjson.processing.document_consumed"] = true
	return frame
}
