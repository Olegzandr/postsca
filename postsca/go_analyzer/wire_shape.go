package main

import (
	"encoding/json"
	"fmt"
	"reflect"

	"example.org/postsca-go-analyzer/internal/protocol"
)

func classRequest(request wireObject) *protocol.PropertyCheck {
	condition, ok := projectWireCondition(request)
	if !ok || condition.Condition.Kind != "data_property" {
		return nil
	}
	p := condition.Condition.Property
	if p == nil || p.Subject == nil || p.Subject.Kind != "argument" || p.Feature != "value.string" ||
		p.Operator != "matches_class" || p.Expected != nil || p.Literal != "json.array_of_strings" {
		return nil
	}
	return p
}

func (contract wireContract) validateClassResult(request, response wireObject, snapshot *wireSnapshot) error {
	basis := wireMap(response["basis"])
	value, present := basis["class_property"]
	p := classRequest(request)
	negotiated := snapshot != nil && snapshot.program.ClassShapes
	if !present {
		if negotiated && p != nil && (response["status"] == "TRUE" || response["status"] == "FALSE") {
			return fmt.Errorf("a definite class result requires its shape/1 proof")
		}
		return nil
	}
	if !negotiated {
		return fmt.Errorf("class-property proof requires negotiated shape/1")
	}
	if err := contract.classProperty.Validate(value); err != nil {
		return err
	}
	if p == nil {
		return fmt.Errorf("class-property proof belongs to a different request")
	}
	var proof protocol.ClassPropertyProof
	raw, _ := json.Marshal(value)
	if err := json.Unmarshal(raw, &proof); err != nil {
		return err
	}
	var points []protocol.Evidence
	raw, _ = json.Marshal(basis["evidence"])
	if err := json.Unmarshal(raw, &points); err != nil {
		return err
	}
	if err := protocol.ValidateClassPropertyProof(&proof, p, wireText(response["status"]), points); err != nil {
		return err
	}
	httpValue, hasHTTP := basis["http_path"]
	if proof.Scope == "local_main" {
		if hasHTTP {
			return fmt.Errorf("local class proof must not claim an HTTP scope")
		}
	} else {
		if !hasHTTP {
			return fmt.Errorf("class property has no correlated HTTP proof")
		}
		http, shape := wireMap(httpValue), wireMap(value)
		for _, key := range []string{"path_id", "scope", "target_evidence", "argument_evidence", "argument_index", "chain_evidence"} {
			if !reflect.DeepEqual(http[key], shape[key]) {
				return fmt.Errorf("class property HTTP proof differs at %s", key)
			}
		}
	}
	return nil
}
