package main

import (
	"encoding/json"
	"maps"
	"slices"

	"example.org/postsca-go-analyzer/internal/exactjson"
)

type decisionNumber struct {
	coefficient, exponent string
}

// The decoder has checked JSON syntax. Compare finite decimals without
// constructing the power of ten: even a very large exponent fits in its
// own written digits. A separate Go type distinguishes numbers from strings.
func wireScalarKey(value any) any {
	k, _ := exactjson.ScalarKey(value)
	if n, ok := k.(exactjson.Number); ok {
		return decisionNumber{n.Coefficient, n.Exponent}
	}
	return k
}

func decisionSchemaCondition(value any) any {
	condition := wireMap(value)
	params := wireMap(condition["parameters"])
	source := wireMap(params["decision_source"])
	if condition["kind"] != "authorization" || source == nil {
		return value
	}
	// These two schema slots check scalar type and uniqueItems. The schema
	// library expands numbers as big.Rat for uniqueItems and cannot represent
	// all decimal exponents. A short integer per equivalence class preserves
	// both checks. All other fields and all non-number values pass through.
	view := maps.Clone(source)
	for _, name := range []string{"allowed", "denied"} {
		list, ok := source[name].([]any)
		if !ok {
			continue
		}
		classes := map[any]int{}
		items := slices.Clone(list)
		for i, item := range list {
			if number, numeric := item.(json.Number); numeric {
				key := wireScalarKey(number)
				id, known := classes[key]
				if !known {
					id = len(classes)
					classes[key] = id
				}
				items[i] = id
			}
		}
		view[name] = items
	}
	shapeParams, shapeCondition := maps.Clone(params), maps.Clone(condition)
	shapeParams["decision_source"] = view
	shapeCondition["parameters"] = shapeParams
	return shapeCondition
}

// Only JSON Schema sees the view. Semantic validation and execution receive
// the exact numbers decoded from stdin, including in related conditions.
func decisionSchemaRequest(request wireObject) wireObject {
	if request["query"] != "condition" {
		return request
	}
	view := maps.Clone(request)
	if item, ok := request["condition"]; ok {
		view["condition"] = decisionSchemaCondition(item)
	}
	if related, ok := request["related_conditions"].([]any); ok {
		items := slices.Clone(related)
		for i, item := range related {
			items[i] = decisionSchemaCondition(item)
		}
		view["related_conditions"] = items
	}
	return view
}
