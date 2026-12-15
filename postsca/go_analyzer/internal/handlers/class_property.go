package handlers

import (
	"context"
	"go/types"
	"slices"
	"strings"
	"unicode/utf8"

	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
	"example.org/postsca-go-analyzer/internal/values"
)

// checkClassProperty obtains values from a main-rooted execution context. It
// must not replace a missing invocation with a lexical walk of an unused body.
func checkClassProperty(ctx context.Context, session *program.Session, req protocol.ConditionRequest) protocol.ConditionResponse {
	p := req.Condition.Property
	unknown := func(reason string, evidence ...protocol.Evidence) protocol.ConditionResponse {
		return protocol.Result(req, "UNKNOWN", "class_property_unknown", reason, evidence...)
	}
	if p.Feature != "value.string" || p.Literal != "json.array_of_strings" || p.Expected != nil {
		return unknown("The selected feature and structural class have no registered independent predicate; HTTP origin alone does not establish a structural class")
	}
	m := analyzeArgumentPath(ctx, session, req.Condition.Binding, true)
	if m.hit == nil {
		reason := m.blocked
		if reason == "" {
			reason = "No invocation of the selected operation is established from the chosen main; lexical presence is not an actual argument value"
		}
		return unknown(reason, m.chain...)
	}
	index := p.Subject.Index
	if index < 0 || index >= len(m.hit.arguments) || index >= len(m.hit.argumentPoints) {
		return unknown("The selector does not identify one concrete argument expression", m.hit.chain...)
	}
	v := m.hit.arguments[index]
	domain := values.StringDomain{Kind: "unknown"}
	wireDomain := protocol.ClassDomain{Kind: "unknown"}
	constraints := []string{}
	domainReason := "The actual argument is not an established string or complete supported source domain"
	params := m.target.Signature().Params()
	stringParameter := false
	if index < params.Len() {
		basic, ok := params.At(index).Type().Underlying().(*types.Basic)
		stringParameter = ok && basic.Kind() == types.String
	}
	if stringParameter && v.kind == "text" && utf8.ValidString(v.text) && utf8.ValidString(v.suffix) {
		if v.origin == "" {
			domain = values.StringDomain{Kind: "singleton", Complete: true, Value: v.text}
			value := v.text
			wireDomain = protocol.ClassDomain{Kind: "singleton", Complete: true, Value: &value}
		} else if source := m.domains[v.origin]; source != nil && m.hit.scope == "admitted_request" && v.origin == m.hit.seed.Route.SourceID {
			domain = values.StringDomain{Kind: "http_body", Complete: true, MinBytes: source.minimum, MaxBytes: source.maximum, Suffix: v.suffix}
			wireDomain = protocol.ClassDomain{Kind: "http_body", Complete: true, MinBytes: int(source.minimum), Suffix: v.suffix}
			if source.maximum != nil {
				maximum := int(*source.maximum)
				wireDomain.MaxBytes = &maximum
			}
			constraints = append(constraints, source.reasons...)
		}
	} else if !stringParameter {
		domainReason = "value.string requires an actual Go string parameter; a byte slice or other type is not implicitly reinterpreted as text"
	} else if !utf8.ValidString(v.text) || !utf8.ValidString(v.suffix) {
		domainReason = "The argument contains non-UTF-8 Go bytes that this JSON string-domain proof cannot serialize without loss"
	}
	result := values.EvaluateStringClass("json.array_of_strings", p.Interpretation, domain)
	if domain.Kind == "unknown" {
		result.Reason = domainReason
	}
	evidence := []protocol.Evidence{m.hit.chain[len(m.hit.chain)-1], m.hit.argumentPoints[index]}
	evidence = append(evidence, slices.Clone(m.hit.chain[:len(m.hit.chain)-1])...)
	evidence = append(evidence, v.steps...)
	chain := []int{}
	for i := 0; i < len(m.hit.chain)-1; i++ {
		chain = append(chain, i+2)
	}
	chain = append(chain, 0)
	proof := &protocol.ClassPropertyProof{
		Model: "class-domain/1", ClassID: "json.array_of_strings", Interpretation: p.Interpretation,
		ArgumentIndex: index, PathID: m.pathID(), Scope: m.hit.scope, Domain: wireDomain,
		Constraints: constraints, Witness: result.Witness, TargetEvidence: 0, ArgumentEvidence: 1,
		ChainEvidence: chain, Reason: result.Reason,
	}
	if result.Witness != nil && domain.Kind == "http_body" {
		source := strings.TrimSuffix(*result.Witness, domain.Suffix)
		proof.WitnessSource = &source
	}
	code := "class_property_known"
	if result.Status == "UNKNOWN" {
		code = "class_property_unknown"
	}
	response := protocol.Result(req, result.Status, code, result.Reason, evidence...)
	response.Basis.ClassProperty = proof
	if m.hit.scope != "local_main" {
		httpProof := m.proof(0, chain)
		httpProof.ArgumentIndex = &index
		argumentEvidence := 1
		httpProof.ArgumentEvidence = &argumentEvidence
		httpProof.ByteRelation = "unknown"
		if v.kind == "text" {
			if v.origin == "" {
				httpProof.ByteRelation = "independent"
			} else if v.identity {
				httpProof.ByteRelation = "identity"
			} else {
				httpProof.ByteRelation = "influence"
			}
		}
		response.Basis.HTTPPath = httpProof
	}
	return response
}
