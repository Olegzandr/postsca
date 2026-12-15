package main

import (
	"slices"

	"example.org/postsca-go-analyzer/internal/protocol"
)

// Resolve literal field/key selections in the validated graph relative to the
// exact context binding chosen by "at". A similarly named root is independent.
func projectEnvironment(p wireObject, bindings map[string]wireObject) (*protocol.EnvironmentCheck, bool) {
	at := wireText(p["at"])
	root := wireMap(bindings[at]["selector"])
	if root["kind"] != "root_context" {
		return nil, false
	}
	path := func(id string) ([]string, bool) {
		var reverse []string
		for id != at {
			s := wireMap(bindings[id]["selector"])
			switch s["kind"] {
			case "member":
				for _, step := range slices.Backward(wireItems(s["path"])) {
					reverse = append(reverse, wireText(step))
				}
			case "element":
				key, ok := wireMap(s["key"])["literal"].(string)
				if !ok {
					return nil, false
				}
				reverse = append(reverse, key)
			default:
				return nil, false
			}
			id = wireText(s["of"])
		}
		slices.Reverse(reverse)
		return reverse, len(reverse) != 0
	}
	subject, ok := path(wireText(p["subject"]))
	if !ok {
		return nil, false
	}
	expected := wireMap(p["expected"])
	check := &protocol.EnvironmentCheck{Root: wireText(root["name"]), Path: subject,
		Feature: wireText(p["feature"]), Operator: wireText(p["operator"]), Literal: expected["literal"]}
	if id, ok := expected["binding"].(string); ok {
		check.ExpectedPath, ok = path(id)
		if !ok {
			return nil, false
		}
		check.ExpectedFeature = wireText(expected["feature"])
	}
	return check, true
}
