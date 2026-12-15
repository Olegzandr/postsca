package handlers

import (
	"context"
	"encoding/base64"
	"fmt"
	"path/filepath"
	"slices"
	"sort"

	"example.org/postsca-go-analyzer/internal/classmodels"
	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
)

type ParserClass struct{}

func (ParserClass) Capabilities() []protocol.Capability { return protocol.ParserClassCapabilities() }

// parserReceipt attests parsed package bytes, never current on-disk bytes.
func parserReceipt(ctx context.Context, session *program.Session, model classmodels.Model) (protocol.ParserDependency, []protocol.Evidence, error) {
	receipt := protocol.ParserDependency{Files: []protocol.ParserSourceFile{}}
	_, packages, err := session.Load(ctx)
	if err != nil {
		return receipt, nil, err
	}
	pkg := packages[model.Operation.Package]
	if pkg == nil || pkg.Module == nil {
		return receipt, nil, fmt.Errorf("the model's parser package has no module-owned source snapshot in this build")
	}
	receipt.Module, receipt.Version = pkg.Module.Path, pkg.Module.Version
	if replace := pkg.Module.Replace; replace != nil {
		receipt.Replacement = replace.Path
		if replace.Version != "" {
			receipt.Replacement += "@" + replace.Version
		}
		if receipt.Replacement == "" {
			receipt.Replacement = "<unidentified replacement>"
		}
	}
	points := []protocol.Evidence{}
	for _, file := range pkg.Syntax {
		point, err := session.Evidence(pkg.Fset, file.Pos(), "Parsed production source of the selected parser implementation; compared with the model's exact source pins")
		if err != nil {
			return receipt, points, err
		}
		receipt.Files = append(receipt.Files, protocol.ParserSourceFile{Path: filepath.Base(point.File), SHA256: point.SHA256})
		points = append(points, point)
	}
	sort.Slice(receipt.Files, func(i, j int) bool { return receipt.Files[i].Path < receipt.Files[j].Path })
	sort.Slice(points, func(i, j int) bool { return points[i].File < points[j].File })
	return receipt, points, nil
}

// ParserModelReceipts supplies the actual snapshot inventory for response
// validation. An unavailable package is represented by an empty receipt.
func ParserModelReceipts(ctx context.Context, session *program.Session) map[string]protocol.ParserDependency {
	out := map[string]protocol.ParserDependency{}
	for _, model := range classmodels.Registered() {
		receipt, _, _ := parserReceipt(ctx, session, model)
		out[model.ID] = receipt
	}
	return out
}

func (ParserClass) Check(ctx context.Context, session *program.Session, req protocol.ConditionRequest) protocol.ConditionResponse {
	unknown := func(reason string, evidence ...protocol.Evidence) protocol.ConditionResponse {
		return protocol.Result(req, "UNKNOWN", "parser_class_unknown", reason, evidence...)
	}
	p := req.Condition.Property
	if p == nil || p.Subject == nil || p.Subject.Kind != "argument" || p.Expected != nil {
		return unknown("The parser class requires one selected call argument")
	}
	classID, ok := p.Literal.(string)
	if !ok {
		return unknown("The class identifier is not a string")
	}
	model, ok := classmodels.Lookup(p.Feature, p.Operator, classID)
	if !ok {
		return unknown("There is no registered parser-dependent model for this feature/operator/class combination")
	}
	b := req.Condition.Binding
	if b.Module != model.Operation.Module || b.Package != model.Operation.Package || b.Symbol != model.Operation.Symbol || p.Subject.Index != model.Operation.ArgumentIndex || p.Interpretation != model.Interpretation {
		return unknown("The registered model covers the exact parser owner, operation and input argument described in its applicability declaration; this requested combination is outside that boundary")
	}
	receipt, dependencyEvidence, err := parserReceipt(ctx, session, model)
	if err != nil {
		return unknown(err.Error(), dependencyEvidence...)
	}
	files := make([]classmodels.SourceFile, len(receipt.Files))
	for i, f := range receipt.Files {
		files[i] = classmodels.SourceFile{Path: f.Path, SHA256: f.SHA256}
	}
	if err = model.VerifyDependency(receipt.Module, receipt.Version, receipt.Replacement, files); err != nil {
		return unknown(err.Error(), dependencyEvidence...)
	}
	m := analyzeArgumentPath(ctx, session, b, true)
	if m.hit == nil {
		reason := m.blocked
		if reason == "" {
			reason = "No selected parser invocation and argument were established from the chosen main"
		}
		return unknown(reason, append(slices.Clone(m.chain), dependencyEvidence...)...)
	}
	index := p.Subject.Index
	if index < 0 || index >= len(m.hit.arguments) || index >= len(m.hit.argumentPoints) {
		return unknown("The selected argument expression was not resolved", m.hit.chain...)
	}
	v := m.hit.arguments[index]
	domain := classmodels.ByteDomain{Kind: "unknown"}
	wireDomain := protocol.ParserDomain{Kind: "unknown"}
	constraints := []string{}
	if v.kind == "bytes" || v.kind == "text" {
		if v.origin == "" {
			domain = classmodels.ByteDomain{Kind: "singleton", Complete: true, Value: []byte(v.text)}
			encoded := base64.StdEncoding.EncodeToString(domain.Value)
			wireDomain = protocol.ParserDomain{Kind: "singleton", Complete: true, ValueBase64: &encoded}
		} else if source := m.domains[v.origin]; source != nil && m.hit.scope == "admitted_request" && v.origin == m.hit.seed.Route.SourceID {
			domain = classmodels.ByteDomain{Kind: "http_body", Complete: true, MinBytes: source.minimum, MaxBytes: source.maximum, Suffix: []byte(v.suffix)}
			wireDomain = protocol.ParserDomain{Kind: "http_body", Complete: true, MinBytes: int(source.minimum), SuffixBase64: base64.StdEncoding.EncodeToString(domain.Suffix)}
			if source.maximum != nil {
				maximum := int(*source.maximum)
				wireDomain.MaxBytes = &maximum
			}
			constraints = append(constraints, source.reasons...)
		}
	}
	result := model.Evaluate(p.Interpretation, domain)
	evidence := []protocol.Evidence{m.hit.chain[len(m.hit.chain)-1], m.hit.argumentPoints[index]}
	evidence = append(evidence, slices.Clone(m.hit.chain[:len(m.hit.chain)-1])...)
	evidence = append(evidence, v.steps...)
	evidence = append(evidence, dependencyEvidence...)
	chain := []int{}
	for i := 0; i < len(m.hit.chain)-1; i++ {
		chain = append(chain, i+2)
	}
	chain = append(chain, 0)
	modelSources := make([]protocol.ParserModelSource, len(model.Sources))
	for i, s := range model.Sources {
		modelSources[i] = protocol.ParserModelSource{ID: s.ID, Path: s.Path, SHA256: s.SHA256, Fragment: s.Fragment}
	}
	proof := &protocol.ParserClassProof{ModelID: model.ID, ModelSHA256: classmodels.ModelSHA256(), ModelSources: modelSources,
		Feature: p.Feature, ClassID: classID, Interpretation: p.Interpretation, ArgumentIndex: index, PathID: m.pathID(), Scope: m.hit.scope,
		Dependency: receipt, Domain: wireDomain, Constraints: constraints, TargetEvidence: 0, ArgumentEvidence: 1, ChainEvidence: chain, Reason: result.Reason}
	if w := result.Witness; w != nil {
		proof.Witness = &protocol.ParserWitness{RecipeID: w.RecipeID, ByteLength: w.ByteLength, SHA256: w.SHA256, SourceByteLength: w.SourceByteLength, SourceSHA256: w.SourceSHA256}
	}
	code := "parser_class_known"
	if result.Status == "UNKNOWN" {
		code = "parser_class_unknown"
	}
	out := protocol.Result(req, result.Status, code, result.Reason, evidence...)
	out.Basis.ParserClass = proof
	if m.hit.scope != "local_main" {
		httpProof := m.proof(0, chain)
		httpProof.ArgumentIndex = &index
		argumentEvidence := 1
		httpProof.ArgumentEvidence = &argumentEvidence
		httpProof.ByteRelation = "unknown"
		if v.kind == "bytes" || v.kind == "text" {
			if v.origin == "" {
				httpProof.ByteRelation = "independent"
			} else if v.identity {
				httpProof.ByteRelation = "identity"
			} else {
				httpProof.ByteRelation = "influence"
			}
		}
		out.Basis.HTTPPath = httpProof
	}
	return out
}
