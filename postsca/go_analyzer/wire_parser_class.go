package main

import (
	"encoding/json"
	"fmt"
	"reflect"

	"example.org/postsca-go-analyzer/internal/classmodels"
	"example.org/postsca-go-analyzer/internal/protocol"
)

func parserCatalog(original wireObject) wireObject {
	// Copy only the affected maps; the persisted catalog remains byte-identical.
	out := wireObject{}
	for k, v := range original {
		out[k] = v
	}
	features := wireObject{}
	for k, v := range wireMap(original["features"]) {
		features[k] = v
	}
	classes := wireObject{}
	for k, v := range wireMap(original["classes"]) {
		classes[k] = v
	}
	m := protocol.ParserModel()
	features[m.Feature] = wireObject{"condition_kinds": []any{"data_property"}, "subject_kinds": []any{"value"}, "value_type": "string", "operators": []any{"matches_class"}, "meaning": m.Meaning}
	classes[m.ClassID] = wireObject{"feature": m.Feature, "meaning": m.Meaning, "definition": wireObject{"parser_model": m.ID, "sha256": classmodels.ModelSHA256()}}
	out["features"], out["classes"] = features, classes
	return out
}

func parserRequest(request wireObject) *protocol.ConditionRequest {
	condition, ok := projectWireCondition(request)
	if !ok || !protocol.MatchesParserClass(condition.Condition) {
		return nil
	}
	return &condition
}

func (contract wireContract) validateParserResult(request, response wireObject, snapshot *wireSnapshot) error {
	basis := wireMap(response["basis"])
	value, present := basis["parser_class"]
	selected := parserRequest(request)
	negotiated := snapshot != nil && snapshot.program.ParserClasses
	if !present {
		if negotiated && selected != nil && (response["status"] == "TRUE" || response["status"] == "FALSE") {
			return fmt.Errorf("definite parser-class result requires a parser-class/1 proof")
		}
		return nil
	}
	if !negotiated {
		return fmt.Errorf("parser-class proof requires negotiated parser-class/1")
	}
	if _, both := basis["class_property"]; both {
		return fmt.Errorf("parser-class and shape proofs are mutually exclusive")
	}
	if err := contract.parserClass.Validate(value); err != nil {
		return err
	}
	if selected == nil {
		return fmt.Errorf("parser-class proof belongs to a different request")
	}
	expectedCode := "parser_class_unknown"
	if response["status"] == "TRUE" || response["status"] == "FALSE" {
		expectedCode = "parser_class_known"
	}
	if basis["code"] != expectedCode {
		return fmt.Errorf("parser-class basis code disagrees with status")
	}
	var proof protocol.ParserClassProof
	raw, _ := json.Marshal(value)
	if err := json.Unmarshal(raw, &proof); err != nil {
		return err
	}
	var points []protocol.Evidence
	raw, _ = json.Marshal(basis["evidence"])
	if err := json.Unmarshal(raw, &points); err != nil {
		return err
	}
	if !reflect.DeepEqual(proof.Dependency, snapshot.parserReceipts[proof.ModelID]) {
		return fmt.Errorf("parser dependency differs from the open snapshot receipt")
	}
	if err := protocol.ValidateParserClassProof(&proof, selected.Condition, wireText(response["status"]), points); err != nil {
		return err
	}
	http, hasHTTP := basis["http_path"]
	if proof.Scope == "local_main" {
		if hasHTTP {
			return fmt.Errorf("local parser-class proof cannot claim HTTP scope")
		}
	} else {
		if !hasHTTP {
			return fmt.Errorf("parser-class proof has no correlated HTTP path")
		}
		for _, key := range []string{"path_id", "scope", "target_evidence", "argument_evidence", "argument_index", "chain_evidence"} {
			if !reflect.DeepEqual(wireMap(http)[key], wireMap(value)[key]) {
				return fmt.Errorf("parser-class HTTP proof differs at %s", key)
			}
		}
	}
	return nil
}
