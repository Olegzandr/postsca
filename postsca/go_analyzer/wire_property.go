package main

import "example.org/postsca-go-analyzer/internal/protocol"

// The wire validator has checked the graph for cycles. Reuse projections of
// shared nodes, including keys and right-hand feature operands.
func projectProperty(kind string, p wireObject, bindings map[string]wireObject) (*protocol.PropertyCheck, bool) {
	at := wireText(p["at"])
	type ref struct{ id, root string }
	memo := map[ref]*protocol.ValueSelector{}
	var selectValue func(string, string) *protocol.ValueSelector
	selectValue = func(id, root string) *protocol.ValueSelector {
		key := ref{id, root}
		if result, found := memo[key]; found {
			return result
		}
		memo[key] = nil
		s := wireMap(bindings[id]["selector"])
		form := wireText(s["kind"])
		var result *protocol.ValueSelector
		switch form {
		case "argument", "receiver":
			if form == root && s["of"] == at {
				result = &protocol.ValueSelector{Kind: form}
				if form == "argument" {
					result.Index = argumentIndex(s["index"])
				}
			}
		case "member", "element":
			base := selectValue(wireText(s["of"]), root)
			if base == nil {
				return nil
			}
			if form == "member" {
				for _, step := range wireItems(s["path"]) {
					base = &protocol.ValueSelector{Kind: form, Name: wireText(step), Of: base}
				}
				result = base
			} else {
				k := wireMap(s["key"])
				result = &protocol.ValueSelector{Kind: form, Of: base, Key: k["literal"]}
				if bound, ok := k["binding"].(string); ok {
					result.KeyRef = selectValue(bound, "argument")
					if result.KeyRef == nil && root != "argument" {
						result.KeyRef = selectValue(bound, root)
					}
					if result.KeyRef == nil {
						return nil
					}
				}
			}
		}
		memo[key] = result
		return result
	}
	root := "argument"
	if kind == "configuration" {
		root = "receiver"
	}
	expected := wireMap(p["expected"])
	check := &protocol.PropertyCheck{Feature: wireText(p["feature"]), Operator: wireText(p["operator"]),
		Interpretation: wireText(p["interpretation"]), Subject: selectValue(wireText(p["subject"]), root),
		Literal: expected["literal"], ExpectedFeature: wireText(expected["feature"])}
	if check.Subject == nil {
		return nil, false
	}
	if id, ok := expected["binding"].(string); ok {
		check.Expected = selectValue(id, root)
		if check.Expected == nil {
			check.Expected = selectValue(id, "argument")
		}
		if check.Expected == nil {
			return nil, false
		}
	}
	return check, true
}
