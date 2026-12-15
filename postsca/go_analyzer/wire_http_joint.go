package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"

	"example.org/postsca-go-analyzer/internal/handlers"
	"example.org/postsca-go-analyzer/internal/protocol"
)

const httpJointModel = "http-admitted-joint/1"

type httpObservedCase struct {
	proof     *protocol.HTTPCaseProof
	request   wireObject
	response  wireObject
	projected OperationRequest
}
type httpJointReceipt struct {
	CaseRef   string     `json:"case_ref"`
	RequestID string     `json:"request_id"`
	Request   wireObject `json:"request"`
	Response  wireObject `json:"response"`
}
type httpJointProof struct {
	Model         string                      `json:"model"`
	CaseRefs      []string                    `json:"case_refs"`
	Cases         []httpJointReceipt          `json:"cases"`
	Bindings      wireObject                  `json:"bindings"`
	Constraints   []any                       `json:"constraints"`
	Seed          *protocol.HTTPExecutionSeed `json:"seed"`
	ArgumentIndex *int                        `json:"argument_index"`
	OutcomeCode   string                      `json:"outcome_code"`
	Witness       *protocol.HTTPJointWitness  `json:"common_witness"`
}

func frozenObject(value any) wireObject {
	raw, _ := json.Marshal(value)
	var out wireObject
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	_ = decoder.Decode(&out)
	return out
}
func jsonSame(a, b any) bool {
	canonical := func(value any) []byte {
		raw, _ := json.Marshal(value)
		var decoded any
		d := json.NewDecoder(bytes.NewReader(raw))
		d.UseNumber()
		_ = d.Decode(&decoded)
		raw, _ = json.Marshal(decoded)
		return raw
	}
	x := canonical(a)
	y := canonical(b)
	return bytes.Equal(x, y)
}

func httpCaseKind(projected OperationRequest, response OperationResponse) (string, *int) {
	c := projected.Condition
	if c.Kind == "operation" && c.State == "reachable" {
		return "reachable", nil
	}
	if c.Kind == "data_control" && c.Control != nil && c.Control.SourceModel == "http_request_input" {
		v := c.Control.Index
		return "control", &v
	}
	if c.Kind == "data_property" && c.Property != nil && c.Property.Subject != nil {
		v := c.Property.Subject.Index
		if response.Basis.ClassProperty != nil {
			return "json_class", &v
		}
		if response.Basis.ParserClass != nil {
			return "parser_class", &v
		}
	}
	return "", nil
}
func (s *wireSnapshot) recordHTTPCase(request wireObject, projected OperationRequest, response *OperationResponse) {
	// An unsupported predicate may intentionally withhold a byte relation even
	// when replay knows the underlying value. Do not reinterpret that UNKNOWN
	// observation as a stronger joint case. Independent definite cases remain.
	if !s.httpJoint || response.Status == "UNKNOWN" || response.Basis.HTTPPath == nil || response.Basis.HTTPPath.Scope != "admitted_request" {
		return
	}
	kind, index := httpCaseKind(projected, *response)
	if kind == "" {
		return
	}
	seed := handlers.HTTPJointSeed(context.Background(), s.program, projected.Condition.Binding)
	if seed == nil || seed.PathID != response.Basis.HTTPPath.PathID {
		return
	}
	p := &protocol.HTTPCaseProof{Model: httpJointModel, CaseRef: fmt.Sprintf("%s/%s/http/0", s.id, projected.RequestID), RequestID: projected.RequestID, SnapshotID: s.id, Kind: kind, ArgumentIndex: index, Seed: seed}
	response.Basis.HTTPCase = p
	if s.httpCases == nil {
		s.httpCases = map[string]httpObservedCase{}
	}
	s.httpCases[p.CaseRef] = httpObservedCase{p, frozenObject(request), frozenObject(wireResult(request, response.Status, response.Basis)), projected}
}

func requestedHTTPBindings(cases []httpObservedCase) wireObject {
	bindings := wireObject{}
	for _, c := range cases {
		op := c.projected.Condition.Binding.ID
		bindings[op] = "shared_http_call"
		if c.proof.ArgumentIndex != nil {
			params := wireMap(wireMap(c.request["condition"])["parameters"])
			subject := wireText(params["subject"])
			bindings[subject] = "shared_http_argument"
		}
	}
	return bindings
}

func (s *wireSnapshot) checkHTTPJoint(request wireObject) wireObject {
	selected := []httpObservedCase{}
	p := &httpJointProof{Model: httpJointModel, CaseRefs: []string{}, Cases: []httpJointReceipt{}, Bindings: wireMap(request["bindings"]), Constraints: wireItems(request["constraints"])}
	for _, value := range wireItems(request["cases"]) {
		ref := wireText(value)
		c, ok := s.httpCases[ref]
		if !ok || c.proof.SnapshotID != s.id {
			return wireResult(request, "ERROR", emptyWireBasis("invalid_request", fmt.Sprintf("HTTP case %q is missing or belongs to another snapshot", ref)))
		}
		selected = append(selected, c)
		p.CaseRefs = append(p.CaseRefs, ref)
		p.Cases = append(p.Cases, httpJointReceipt{ref, c.proof.RequestID, c.request, c.response})
	}
	result := func(status, code, why string) wireObject {
		p.OutcomeCode = code
		evidence := []protocol.Evidence{}
		for _, c := range selected {
			evidence = append(evidence, c.proof.Seed.Call)
		}
		out := wireResult(request, status, protocol.Basis{Code: "http_joint_" + code, Reason: why, Evidence: evidence})
		out["basis"] = wireObject{"code": "http_joint_" + code, "reason": why, "evidence": evidence, "http_joint": p}
		return out
	}
	if len(selected) < 2 || len(wireItems(request["external_refs"])) != 0 {
		return result("UNKNOWN", "unsupported_combination", "The HTTP slice requires two or more session cases without external observations")
	}
	if !jsonSame(requestedHTTPBindings(selected), p.Bindings) {
		return wireResult(request, "ERROR", emptyWireBasis("invalid_request", "HTTP joint bindings must select precisely the recorded operation and argument bindings using shared_http_call/shared_http_argument"))
	}
	if len(p.Constraints) != 1 || wireMap(p.Constraints[0])["kind"] != "same_path" || !jsonSame(wireMap(p.Constraints[0])["cases"], request["cases"]) {
		return result("UNKNOWN", "unsupported_combination", "The bounded HTTP joint check supports exactly the same_path constraint over all selected cases")
	}
	status, code, why, seed, index, witness := evaluateHTTPJoint(selected)
	p.Seed, p.ArgumentIndex, p.Witness = seed, index, witness
	return result(status, code, why)
}

func httpArgumentDomain(seed *protocol.HTTPExecutionSeed, index int) (protocol.ParserDomain, bool) {
	if index < 0 || index >= len(seed.Arguments) || index >= len(seed.ArgumentSites) {
		return protocol.ParserDomain{}, false
	}
	a := seed.Arguments[index]
	if a.Kind != "text" && a.Kind != "bytes" {
		return protocol.ParserDomain{}, false
	}
	if a.SourceID == "" {
		value := a.ValueBase64
		return protocol.ParserDomain{Kind: "singleton", Complete: true, ValueBase64: &value}, true
	}
	kind := "http_body"
	if seed.Model == "http-request-input/1" && seed.Route.OwnsQuerySource(a.SourceID) {
		kind = "http_query"
	} else if a.SourceID != seed.Route.SourceID {
		return protocol.ParserDomain{}, false
	}
	for _, d := range seed.Domains {
		if d.SourceID == a.SourceID {
			return protocol.ParserDomain{Kind: kind, Complete: true, MinBytes: d.MinBytes, MaxBytes: d.MaxBytes, SuffixBase64: a.SuffixBase64}, true
		}
	}
	return protocol.ParserDomain{}, false
}
func domainContains(d protocol.ParserDomain, value []byte) ([]byte, bool) {
	if !d.Complete {
		return nil, false
	}
	if d.Kind == "singleton" && d.ValueBase64 != nil {
		v, e := base64.StdEncoding.Strict().DecodeString(*d.ValueBase64)
		return v, e == nil && bytes.Equal(v, value)
	}
	if d.Kind != "http_body" && d.Kind != "http_query" {
		return nil, false
	}
	suffix, e := base64.StdEncoding.Strict().DecodeString(d.SuffixBase64)
	if e != nil || !bytes.HasSuffix(value, suffix) {
		return nil, false
	}
	source := value[:len(value)-len(suffix)]
	return source, len(source) >= d.MinBytes && (d.MaxBytes == nil || len(source) <= *d.MaxBytes)
}
func digestJoint(value []byte) string { d := sha256.Sum256(value); return hex.EncodeToString(d[:]) }

func evaluateHTTPJoint(cases []httpObservedCase) (status, code, why string, seed *protocol.HTTPExecutionSeed, index *int, witness *protocol.HTTPJointWitness) {
	unknown := func(code, why string) (string, string, string, *protocol.HTTPExecutionSeed, *int, *protocol.HTTPJointWitness) {
		return "UNKNOWN", code, why, nil, nil, nil
	}
	negative := func(code, why string) (string, string, string, *protocol.HTTPExecutionSeed, *int, *protocol.HTTPJointWitness) {
		return "FALSE", code, why, nil, nil, nil
	}
	if len(cases) == 0 {
		return unknown("unsupported_combination", "No selected cases")
	}
	for _, c := range cases {
		if c.response["status"] != "TRUE" {
			return unknown("indeterminate_case", "A selected observation is not confirmed TRUE; its false/unknown predicate is not a proof of joint path incompatibility")
		}
	}
	first := cases[0].proof.Seed
	for _, c := range cases {
		if c.proof.ArgumentIndex != nil {
			if index != nil && *index != *c.proof.ArgumentIndex {
				return negative("incompatible_argument", "The selected cases designate different argument slots but require one shared argument")
			}
			v := *c.proof.ArgumentIndex
			index = &v
		}
		if c.proof.Seed == nil || (c.proof.Seed.Model != "http-admitted-body/1" && c.proof.Seed.Model != "http-request-input/1") || c.proof.Seed.Scope != "admitted_request" {
			return unknown("context_not_established", "A case has no established admitted-request context")
		}
	}
	if index == nil {
		return unknown("unsupported_combination", "This slice requires a selected argument")
	}
	domains := []protocol.ParserDomain{}
	for _, c := range cases {
		x := c.proof.Seed
		if x.ReceiverID != nil && *x.ReceiverID == "unknown" || first.ReceiverID != nil && *first.ReceiverID == "unknown" {
			return unknown("context_not_established", "The selected method receiver identity is unestablished")
		}
		if !reflect.DeepEqual(first.Declaration, x.Declaration) || !sameCall(first.Call, x.Call) || first.ReceiverID != nil && x.ReceiverID != nil && !reflect.DeepEqual(first.ReceiverID, x.ReceiverID) {
			return negative("incompatible_context", "The explicit shared-call assignment refers to different declarations, physical calls or receiver objects")
		}
		if x.ReceiverID != nil && *x.ReceiverID == "unknown" {
			return unknown("context_not_established", "The selected method receiver identity is unestablished")
		}
		if *index >= len(x.Arguments) || *index >= len(first.Arguments) {
			return unknown("context_not_established", "The argument has no evaluated slot")
		}
		d, ok := httpArgumentDomain(x, *index)
		if !ok {
			return unknown("context_not_established", "The shared argument has no complete supported byte domain")
		}
		domains = append(domains, d)
	}
	// Domains are checked before context equality. Only explicit empty
	// intersections justify FALSE; failed witness construction is UNKNOWN.
	minimum := 0
	var maximum *int
	var singleton []byte
	hasSingleton := false
	for _, d := range domains {
		if d.Kind == "singleton" {
			v, _ := base64.StdEncoding.DecodeString(*d.ValueBase64)
			if hasSingleton && !bytes.Equal(singleton, v) {
				return negative("incompatible_domain", "The same argument cannot equal two distinct established singleton values")
			}
			singleton = v
			hasSingleton = true
		} else {
			suffix, _ := base64.StdEncoding.Strict().DecodeString(d.SuffixBase64)
			lower := d.MinBytes + len(suffix)
			if lower > minimum {
				minimum = lower
			}
			if d.MaxBytes != nil && (maximum == nil || *d.MaxBytes+len(suffix) < *maximum) {
				v := *d.MaxBytes + len(suffix)
				maximum = &v
			}
		}
	}
	if maximum != nil && *maximum < minimum {
		return negative("incompatible_domain", "The selected output byte-length intervals, after their known suffixes, have an empty intersection")
	}
	if hasSingleton {
		for _, d := range domains {
			if _, ok := domainContains(d, singleton); !ok {
				return negative("incompatible_domain", "The exact singleton is excluded by another complete same-value domain")
			}
		}
	}
	for _, c := range cases {
		x := c.proof.Seed
		if (first.ReceiverID == nil) != (x.ReceiverID == nil) || first.Arguments[*index].SourceID != x.Arguments[*index].SourceID {
			return unknown("context_not_established", "Receiver or source provenance differs; no common execution assignment is established, but value equality has not been disproved")
		}
		if !reflect.DeepEqual(first.Chain, x.Chain) || !reflect.DeepEqual(first.Frames, x.Frames) || !reflect.DeepEqual(first.Route, x.Route) || !reflect.DeepEqual(first.Arguments, x.Arguments) || !reflect.DeepEqual(first.ArgumentSites, x.ArgumentSites) || !reflect.DeepEqual(first.Domains, x.Domains) {
			return unknown("context_not_established", "The complete typed invocation, route, captures, source transformations and constraints are not the same established execution variant; matching path IDs or coordinates is insufficient")
		}
	}
	// Every candidate value is checked against every property and every domain.
	// Independent existential witnesses are never just concatenated into TRUE.
	values := [][]byte{}
	hasParser := false
	hasJSON := false
	for _, c := range cases {
		basis := wireMap(c.response["basis"])
		if c.proof.Kind == "parser_class" {
			hasParser = true
			v, e := protocol.ParserWitnessBytes()
			if e == nil {
				values = append(values, v)
			}
		}
		if c.proof.Kind == "json_class" {
			hasJSON = true
			p := wireMap(basis["class_property"])
			if v, ok := p["witness_value"].(string); ok {
				values = append(values, []byte(v))
			} else if v, ok := wireMap(p["domain"])["value"].(string); ok {
				values = append(values, []byte(v))
			}
		}
	}
	if hasSingleton {
		values = append(values, singleton)
	}
	if !hasParser && !hasJSON {
		values = append(values, []byte{})
	}
	for _, value := range values {
		var preimage []byte
		valid := true
		for _, d := range domains {
			source, ok := domainContains(d, value)
			if !ok {
				valid = false
				break
			}
			if preimage != nil && !bytes.Equal(preimage, source) {
				valid = false
				break
			}
			preimage = source
		}
		if !valid {
			continue
		}
		for _, c := range cases {
			if c.proof.Kind == "json_class" && !protocol.ClassMember(string(value)) {
				valid = false
			}
			if c.proof.Kind == "parser_class" {
				p, _ := protocol.ParserWitnessBytes()
				if !bytes.Equal(p, value) {
					valid = false
				}
			}
		}
		if !valid {
			continue
		}
		w := &protocol.HTTPJointWitness{Kind: "admitted_bytes", ByteLength: len(value), SHA256: digestJoint(value), SourceByteLength: len(preimage), SourceSHA256: digestJoint(preimage)}
		if hasParser {
			w.Kind = "parser_recipe"
			w.RecipeID = protocol.ParserModel().Recipe.ID
		} else {
			encoded := base64.StdEncoding.EncodeToString(value)
			w.ValueBase64 = &encoded
			if hasJSON {
				w.Kind = "json"
			}
		}
		return "TRUE", "witness_valid", "One concrete admitted source preimage satisfies the same typed HTTP invocation, selected argument, every established transformation/guard and every selected property; this is conditional static feasibility, not observed execution or network exposure", first, index, w
	}
	return unknown("no_common_witness", "No single verified value/preimage satisfies every selected property and domain; separate feasible witnesses are not a common witness")
}

func (contract wireContract) validateHTTPJointResult(request, response wireObject, snapshot *wireSnapshot) error {
	basis := wireMap(response["basis"])
	if raw, ok := basis["http_case"]; ok {
		if snapshot == nil || !snapshot.httpJoint || request["query"] != "condition" {
			return fmt.Errorf("http_case requires a negotiated HTTP joint condition session")
		}
		if err := contract.httpCase.Validate(raw); err != nil {
			return err
		}
		ref := wireText(wireMap(raw)["case_ref"])
		c, ok := snapshot.httpCases[ref]
		if !ok || !jsonSame(c.request, request) || !jsonSame(c.response, response) {
			return fmt.Errorf("HTTP case does not resolve to the exact recorded request and response")
		}
	}
	if raw, ok := basis["http_joint"]; ok {
		if snapshot == nil || !snapshot.httpJoint || request["query"] != "joint_feasibility" {
			return fmt.Errorf("http_joint requires a negotiated joint session")
		}
		if err := contract.httpJoint.Validate(raw); err != nil {
			return err
		}
		proof := wireMap(raw)
		if !jsonSame(proof["case_refs"], request["cases"]) || !jsonSame(proof["bindings"], request["bindings"]) || !jsonSame(proof["constraints"], request["constraints"]) {
			return fmt.Errorf("HTTP joint proof differs from requested cases, bindings or constraints")
		}
		refs := wireItems(request["cases"])
		if len(refs) != len(wireItems(proof["cases"])) {
			return fmt.Errorf("HTTP joint case receipt count differs")
		}
		for i, item := range wireItems(proof["cases"]) {
			r := wireMap(item)
			c, ok := snapshot.httpCases[wireText(refs[i])]
			if !ok || r["case_ref"] != refs[i] || r["request_id"] != c.proof.RequestID || !jsonSame(r["request"], c.request) || !jsonSame(r["response"], c.response) {
				return fmt.Errorf("HTTP joint receipt is missing, foreign or altered")
			}
		}
		// Re-evaluate from the immutable session records, not from receipt claims.
		expected := snapshot.checkHTTPJoint(request)
		if expected["status"] != response["status"] || wireMap(expected["basis"])["code"] != basis["code"] || !jsonSame(wireMap(expected["basis"])["http_joint"], raw) {
			return fmt.Errorf("HTTP joint outcome/witness differs from the established session cases")
		}
	}
	return nil
}
