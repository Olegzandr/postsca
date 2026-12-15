package main

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Validate the part of a profile condition retained in a wire projection.
// JSON shape has already been checked; feature signatures and registered
// classes, actions, mechanisms and effects come from the pinned catalog.
func wireLiteralType(value any, kind string) bool {
	switch kind {
	case "boolean":
		_, ok := value.(bool)
		return ok
	case "string":
		_, ok := value.(string)
		return ok
	case "integer", "number":
		n, ok := value.(json.Number)
		return ok && (kind == "number" || !strings.ContainsAny(n.String(), ".eE"))
	case "set_string":
		items, ok := value.([]any)
		seen := map[string]bool{}
		for _, item := range items {
			s, isString := item.(string)
			if !isString || seen[s] {
				return false
			}
			seen[s] = true
		}
		return ok
	}
	return false
}

func (c wireLinkChecker) comparison(par wireObject, kind, path string) error {
	features := wireMap(c.catalog["features"])
	feature := wireMap(features[wireText(par["feature"])])
	if !wireContains(feature["condition_kinds"], kind) {
		return fmt.Errorf("%s/feature: unknown feature or invalid for %s", path, kind)
	}
	operator := wireText(par["operator"])
	if !wireContains(feature["operators"], operator) || wireMap(c.catalog["operators"])[operator] == nil {
		return fmt.Errorf("%s/operator: operator %q is not supported by this feature", path, operator)
	}
	operand := wireMap(par["expected"])
	resultType := wireText(feature["value_type"])
	if _, isRef := operand["binding"]; isRef {
		if right := wireMap(features[wireText(operand["feature"])]); right["value_type"] != resultType {
			return fmt.Errorf("%s/expected/feature: compared feature types must match", path)
		}
		switch operator {
		case "in", "contains_all", "contains_any", "matches_class":
			return fmt.Errorf("%s/expected: this operator requires a literal", path)
		}
		return nil
	}
	literal := operand["literal"]
	expectedPath := path + "/expected/literal"
	switch operator {
	case "matches_class":
		class := wireMap(wireMap(c.catalog["classes"])[wireText(literal)])
		if class["feature"] != par["feature"] || wireText(class["meaning"]) == "" || class["definition"] == nil {
			return fmt.Errorf("%s: expected a defined class for the selected feature", expectedPath)
		}
	case "in":
		items := wireItems(literal)
		if len(items) == 0 {
			return fmt.Errorf("%s: expected a nonempty set of literals", expectedPath)
		}
		for _, item := range items {
			if !wireLiteralType(item, resultType) {
				return fmt.Errorf("%s: expected values of type %s", expectedPath, resultType)
			}
		}
	case "contains_all", "contains_any":
		if resultType != "set_string" || !wireLiteralType(literal, "set_string") || len(wireItems(literal)) == 0 {
			return fmt.Errorf("%s: expected a nonempty unique string set", expectedPath)
		}
	default:
		if !wireLiteralType(literal, resultType) {
			return fmt.Errorf("%s: expected literal of type %s", expectedPath, resultType)
		}
	}
	return nil
}

func (c wireLinkChecker) checkResult(binding, operation any, path string) error {
	selector := wireMap(c.bindings[wireText(binding)]["selector"])
	if selector["kind"] != "result" || selector["of"] != operation {
		return fmt.Errorf("%s: expected a result of this check operation", path)
	}
	return nil
}

func (c wireLinkChecker) authorization(par wireObject, path string) error {
	if wireMap(c.catalog["actions"])[wireText(par["action"])] == nil {
		return fmt.Errorf("%s/action: action is not registered", path)
	}
	source := wireMap(par["decision_source"])
	path += "/decision_source"
	if err := c.checkResult(source["result"], source["operation"], path+"/result"); err != nil {
		return err
	}
	slots := map[any]bool{}
	for _, field := range []string{"principal_argument", "resource_argument", "action_argument"} {
		slot := wireScalarKey(source[field])
		if slots[slot] {
			return fmt.Errorf("%s/%s: the three argument slots must be distinct", path, field)
		}
		slots[slot] = true
	}
	allowed := map[any]bool{}
	for _, value := range wireItems(source["allowed"]) {
		allowed[wireScalarKey(value)] = true
	}
	for index, value := range wireItems(source["denied"]) {
		if allowed[wireScalarKey(value)] {
			return fmt.Errorf("%s/denied/%d: the same result cannot mean both allowed and denied", path, index)
		}
	}
	return nil
}

func validateWireStream(par wireObject, path string) error {
	stream := wireMap(par["stream"])
	if stream == nil {
		return nil
	}
	if stream["context"] != par["context"] {
		return fmt.Errorf("%s/stream/context: expected the sequence context", path)
	}
	for i, event := range wireItems(par["events"]) {
		if !wireContains(stream["events"], wireText(event)) {
			return fmt.Errorf("%s/events/%d: sequence event is outside the stream", path, i)
		}
	}
	for i, event := range wireItems(wireMap(stream["intermediate"])["events"]) {
		if !wireContains(stream["events"], wireText(event)) {
			return fmt.Errorf("%s/stream/intermediate/events/%d: intermediate event is outside the stream", path, i)
		}
	}
	return nil
}

func (c wireLinkChecker) protection(par wireObject, conditions map[string]wireObject, path string) error {
	mechanism := wireMap(wireMap(c.catalog["mechanisms"])[wireText(par["mechanism"])])
	if mechanism == nil {
		return fmt.Errorf("%s/mechanism: unknown mechanism", path)
	}
	effects := mechanism["effects"]
	if effects == nil {
		effects = []any{mechanism["effect"]}
	}
	if effect := wireText(par["effect"]); !wireContains(c.catalog["effects"], effect) || !wireContains(effects, effect) {
		return fmt.Errorf("%s/effect: invalid effect for this mechanism", path)
	}
	predicate := wireMap(par["predicate"])
	if err := c.checkResult(predicate["binding"], par["check"], path+"/predicate/binding"); err != nil {
		return err
	}
	if err := c.comparison(predicate, "data_property", path+"/predicate"); err != nil {
		return err
	}
	if par["protected_operation"] != par["at"] {
		return fmt.Errorf("%s/protected_operation: protection must hold at this operation", path)
	}
	property := conditions[wireText(par["input_property"])]
	if property["kind"] != "data_property" {
		return fmt.Errorf("%s/input_property: expected a supplied data_property condition", path)
	}
	params := wireMap(property["parameters"])
	if params["at"] != par["protected_operation"] || !wireContains(par["protects"], wireText(params["subject"])) {
		return fmt.Errorf("%s/input_property: expected a protected binding at the protected operation", path)
	}
	return nil
}

func (c wireLinkChecker) conditionParameters(condition wireObject, conditions map[string]wireObject, path string) error {
	par := wireMap(condition["parameters"])
	path += "/parameters"
	switch kind := wireText(condition["kind"]); kind {
	case "data_property", "configuration", "environment":
		return c.comparison(par, kind, path)
	case "authorization":
		return c.authorization(par, path)
	case "sequence":
		return validateWireStream(par, path)
	case "protection":
		return c.protection(par, conditions, path)
	}
	return nil
}
