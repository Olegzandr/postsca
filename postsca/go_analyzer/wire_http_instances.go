package main

import (
	"context"
	"encoding/json"
	"example.org/postsca-go-analyzer/internal/handlers"
	"example.org/postsca-go-analyzer/internal/protocol"
	"fmt"
)

type wireHTTPInstance struct {
	requestID string
	binding   protocol.Binding
	instance  handlers.HTTPInstance
}

func instanceBaseRequest(request wireObject, snapshot *wireSnapshot) (wireObject, error) {
	base := frozenObject(request)
	enumeration := request["query"] == "http_instances"
	ref, present := request["instance_ref"]
	if enumeration || present {
		if snapshot == nil || !snapshot.httpInstances {
			return nil, fmt.Errorf("http-instances/1 was not negotiated")
		}
	}
	if enumeration {
		if present {
			return nil, fmt.Errorf("enumeration must not select an instance")
		}
		base["query"] = "condition"
		delete(base, "limits")
		p := wireMap(wireMap(base["condition"])["parameters"])
		if wireMap(base["condition"])["kind"] != "operation" || p["state"] != "reachable" {
			return nil, fmt.Errorf("http_instances requires an operation/reachable condition template")
		}
		if len(wireItems(base["external_refs"])) != 0 {
			return nil, fmt.Errorf("instance search does not consume external observations")
		}
		if _, _, err := instanceLimits(request); err != nil {
			return nil, err
		}
	} else if _, ok := request["limits"]; ok {
		return nil, fmt.Errorf("limits are only accepted by http_instances")
	}
	if present {
		text, ok := ref.(string)
		if !ok || text == "" {
			return nil, fmt.Errorf("instance_ref must be a nonempty recorded reference")
		}
		record, ok := snapshot.instances[text]
		if !ok {
			return nil, fmt.Errorf("instance_ref is missing or belongs to another snapshot")
		}
		if request["query"] != "condition" {
			return nil, fmt.Errorf("instance_ref requires a condition request")
		}
		delete(base, "instance_ref")
		b, ok := instanceRequestedBinding(base)
		if !ok {
			return nil, fmt.Errorf("selected instance condition has no unambiguous operation binding")
		}
		if b.Module != record.binding.Module || b.Package != record.binding.Package || b.Symbol != record.binding.Symbol {
			return nil, fmt.Errorf("selected instance belongs to a different operation selector")
		}
	}
	return base, nil
}
func instanceLimits(request wireObject) (int, int, error) {
	steps, instances := 4096, 128
	raw, ok := request["limits"]
	if !ok {
		return steps, instances, nil
	}
	obj, ok := raw.(map[string]any)
	if !ok {
		return 0, 0, fmt.Errorf("limits must be an object")
	}
	for key, value := range obj {
		if key != "max_steps" && key != "max_instances" {
			return 0, 0, fmt.Errorf("unknown instance limit %q", key)
		}
		var n int
		switch x := value.(type) {
		case json.Number:
			v, e := x.Int64()
			if e != nil {
				return 0, 0, fmt.Errorf("limit must be an integer")
			}
			n = int(v)
		case float64:
			n = int(x)
			if float64(n) != x {
				return 0, 0, fmt.Errorf("limit must be an integer")
			}
		case int:
			n = x
		default:
			return 0, 0, fmt.Errorf("limit must be an integer")
		}
		max := 4096
		if key == "max_instances" {
			max = 128
		}
		if n < 1 || n > max {
			return 0, 0, fmt.Errorf("%s must be between 1 and %d", key, max)
		}
		if key == "max_steps" {
			steps = n
		} else {
			instances = n
		}
	}
	return steps, instances, nil
}
func (s *wireSnapshot) enumerateHTTPInstances(request wireObject) (wireObject, error) {
	template := frozenObject(request)
	template["query"] = "condition"
	delete(template, "limits")
	projected, ok := projectWireCondition(template)
	if !ok {
		return nil, fmt.Errorf("instance search needs a supported operation symbol")
	}
	steps, limit, err := instanceLimits(request)
	if err != nil {
		return nil, err
	}
	result := handlers.EnumerateHTTPInstances(context.Background(), s.program, projected.Condition.Binding, steps, limit)
	rows := []any{}
	for ordinal, item := range result.Instances {
		ref := fmt.Sprintf("%s/%s/instance/%d", s.id, wireText(request["request_id"]), ordinal)
		s.instances[ref] = wireHTTPInstance{wireText(request["request_id"]), projected.Condition.Binding, item}
		rows = append(rows, wireObject{"instance_ref": ref, "ordinal": ordinal, "scope": item.Scope, "call": item.Call, "chain": item.Chain, "seed": item.Seed})
	}
	proof := wireObject{"model": "http-instances/1", "binding_id": projected.Condition.Binding.ID, "scope": "bounded_main_and_admitted_http/1",
		"search_complete": result.SearchComplete, "states_complete": result.StatesComplete, "reasons": result.Reasons, "instances": rows,
		"inspected_scope": wireObject{"entry_point": "main", "package": projected.ProjectRef.Package, "model": "http-request-input/1", "limits": wireObject{"max_steps": steps, "max_instances": limit}}}
	return wireObject{"protocol_version": wireVersion, "request_id": request["request_id"], "snapshot_id": s.id, "status": "OK", "basis": wireObject{"code": "http_instances", "reason": "Finite typed execution from selected main through direct calls and one successfully admitted request per served route; each route starts from its own identical pre-dispatch state. Unknown continuations and exhausted budgets remain incomplete.", "evidence": result.Evidence, "instances": proof}}, nil
}

func (contract wireContract) validateInstanceResult(request, response wireObject, snapshot *wireSnapshot) error {
	proof := wireMap(wireMap(response["basis"])["instance"])
	selected := wireText(request["instance_ref"])
	if selected == "" {
		if proof != nil {
			return fmt.Errorf("unsolicited selected-instance receipt")
		}
		return nil
	}
	if snapshot == nil || !snapshot.httpInstances {
		return fmt.Errorf("selected instance requires its negotiated snapshot")
	}
	record, ok := snapshot.instances[selected]
	if !ok {
		return fmt.Errorf("selected instance is absent from this snapshot")
	}
	if err := contract.httpInstance.Validate(proof); err != nil {
		return err
	}
	if proof["instance_ref"] != selected || proof["enumeration_request_id"] != record.requestID || proof["snapshot_id"] != snapshot.id {
		return fmt.Errorf("instance receipt differs from its exact enumeration record")
	}
	basis := wireMap(response["basis"])
	if c := wireMap(basis["http_case"]); c != nil && !jsonSame(c["seed"], record.instance.Seed) {
		return fmt.Errorf("HTTP condition seed differs from its enumerated instance")
	}
	if response["status"] == "TRUE" || response["status"] == "FALSE" {
		found := false
		for _, item := range wireItems(basis["evidence"]) {
			e := wireMap(item)
			call := frozenObject(record.instance.Call)
			if e["file"] == call["file"] && jsonSame(e["line"], call["line"]) && jsonSame(e["column"], call["column"]) && e["sha256"] == call["sha256"] {
				found = true
			}
		}
		if !found {
			return fmt.Errorf("definite selected condition has no evidence at the enumerated call")
		}
	}
	return nil
}

// Resolve the operation selector structurally even when no executor supports
// the requested predicate. Unsupported predicates remain ordinary UNKNOWNs.
func instanceRequestedBinding(request wireObject) (protocol.Binding, bool) {
	bindings, err := wireIndex(wireItems(request["bindings"]))
	if err != nil {
		return protocol.Binding{}, false
	}
	components, err := wireIndex(wireItems(request["components"]))
	if err != nil {
		return protocol.Binding{}, false
	}
	condition := wireMap(request["condition"])
	params := wireMap(condition["parameters"])
	target := wireText(params["at"])
	if condition["kind"] == "operation" {
		target = wireText(params["subject"])
	}
	if target == "" {
		current := wireText(params["subject"])
		seen := map[string]bool{}
		for current != "" && !seen[current] {
			seen[current] = true
			b := bindings[current]
			if b["kind"] == "operation" {
				target = current
				break
			}
			current = wireText(wireMap(b["selector"])["of"])
		}
	}
	return wireSymbol(bindings[target], components)
}
