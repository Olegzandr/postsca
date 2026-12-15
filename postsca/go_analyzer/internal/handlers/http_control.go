package handlers

import (
	"context"
	"fmt"
	"slices"

	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
)

// HTTPArgumentControl applies the explicit admitted-request model. It is
// deliberately distinct from FiniteTrials: no recording is promoted to a
// universal choice claim and no filesystem authority is inferred.
type HTTPArgumentControl struct{}

func (HTTPArgumentControl) Capabilities() []protocol.Capability {
	var out []protocol.Capability
	for _, form := range []string{"go_function", "go_value_method", "go_pointer_method"} {
		for _, extent := range []string{"influence", "choose"} {
			for _, source := range []string{"http_request_body", "http_request_input"} {
				out = append(out, protocol.Capability{HandlerID: "data_control.http_argument", Kind: "data_control", Extent: extent,
					Binding: protocol.CapabilityBinding{Symbol: protocol.SymbolSelector{Form: form}, Subject: "argument", At: "same_operation", Source: source, Actor: "actor.untrusted"}})
			}
		}
	}
	return out
}

func (HTTPArgumentControl) Check(ctx context.Context, session *program.Session, req protocol.ConditionRequest) protocol.ConditionResponse {
	return analyzeHTTPPath(ctx, session, req.Condition.Binding).argumentControl(req)
}

func (m *httpPath) argumentControl(req protocol.ConditionRequest) protocol.ConditionResponse {
	if m.hit == nil {
		why := m.blocked
		if why == "" {
			why = "No argument of the selected operation has a verified served-request path"
		}
		evidence := slices.Clone(m.chain)
		return protocol.Result(req, "UNKNOWN", "http_argument_unknown", why, evidence...)
	}
	if m.hit.scope == "local_main" {
		return protocol.Result(req, "UNKNOWN", "http_argument_unknown", "This selected local-main instance has no admitted HTTP-client source model", m.hit.chain...)
	}
	index := req.Condition.Control.Index
	if index < 0 || index >= len(m.hit.arguments) || index >= len(m.hit.argumentPoints) {
		return protocol.Result(req, "UNKNOWN", "http_argument_unknown", "The selected argument does not identify one evaluated argument expression", m.hit.chain...)
	}
	v := m.hit.arguments[index]
	params := m.target.Signature().Params()
	if index >= params.Len() || !isHTTPTextType(params.At(index).Type()) {
		return protocol.Result(req, "UNKNOWN", "http_argument_unknown",
			"The modeled control domain is one string or byte slice parameter. A collection, interface, or variadic collection must not be flattened into an arbitrary byte string", m.hit.chain...)
	}
	evidence := []protocol.Evidence{m.hit.chain[len(m.hit.chain)-1]}
	evidence = append(evidence, m.hit.argumentPoints[index])
	evidence = append(evidence, slices.Clone(m.hit.chain[:len(m.hit.chain)-1])...)
	evidence = append(evidence, v.steps...)
	chain := []int{}
	for i := 0; i < len(m.hit.chain)-1; i++ {
		chain = append(chain, i+2)
	}
	chain = append(chain, 0)
	result := func(status, code, reason string) protocol.ConditionResponse {
		out := protocol.Result(req, status, code, reason, evidence...)
		proof := m.proof(0, chain)
		proof.ArgumentIndex = &index
		argEvidence := 1
		proof.ArgumentEvidence = &argEvidence
		proof.ByteRelation = "unknown"
		if v.kind == "text" || v.kind == "bytes" {
			if v.origin == "" {
				proof.ByteRelation = "independent"
			} else if v.identity {
				proof.ByteRelation = "identity"
			} else {
				proof.ByteRelation = "influence"
			}
		}
		out.Basis.HTTPPath = proof
		return out
	}
	scope := fmt.Sprintf("At argument[%d] of the selected invocation, conditional on request delivery. ", index)
	source := "request body"
	if protocol.IsHTTPQuerySource(v.origin) {
		if req.Condition.Control.SourceModel != "http_request_input" || !m.hit.seed.Route.OwnsQuerySource(v.origin) {
			return protocol.Result(req, "UNKNOWN", "http_argument_unknown", scope+"The selected source does not cover this request parameter", evidence...)
		}
		source = "decoded URL query parameter"
	}
	if v.kind != "text" && v.kind != "bytes" {
		return result("UNKNOWN", "http_argument_unknown", scope+"The argument's byte origin is not established")
	}
	if v.origin == "" {
		return result("FALSE", "http_argument_independent", scope+"The argument is an independently known literal; the admitted client cannot vary it on this path")
	}
	if domain := m.domains[v.origin]; domain != nil && (domain.minimum != 0 || domain.maximum != nil) {
		// http-path/1's identity control proof means arbitrary admitted bytes.
		// Its schema cannot express a restricted domain, so preserve the exact
		// code evidence without attaching that stronger typed proof to UNKNOWN.
		return protocol.Result(req, "UNKNOWN", "http_argument_unknown", scope+"Same-path byte-length guards restrict the source domain; this collector does not promote the restricted set to unrestricted influence or choice", evidence...)
	}
	if v.identity {
		return result("TRUE", "http_argument_identity", scope+"The argument preserves the "+source+" byte for byte within the modeled handler path")
	}
	if req.Condition.Control.Extent == "influence" {
		return result("TRUE", "http_argument_influence", scope+"An injective known suffix preserves dependence on client input bytes while changing the contents")
	}
	return result("UNKNOWN", "http_argument_unknown", scope+"A transformation changes the byte domain; unrestricted choice has not been proved")
}
