package main

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"example.org/postsca-go-analyzer/internal/protocol"
	"golang.org/x/mod/module"
)

// The caller has validated structural types with the pinned JSON schemas.
// Follow schema properties, never arbitrary keys in an opaque literal.
type wireObject = map[string]any

func wireMap(v any) wireObject { obj, _ := v.(map[string]any); return obj }
func wireItems(v any) []any    { list, _ := v.([]any); return list }
func wireText(v any) string    { text, _ := v.(string); return text }
func wireContains(values any, id string) bool {
	for _, value := range wireItems(values) {
		if value == id {
			return true
		}
	}
	return false
}

func wireIndex(rows []any) (map[string]wireObject, error) {
	index := make(map[string]wireObject, len(rows))
	for _, row := range rows {
		obj := wireMap(row)
		id := wireText(obj["id"])
		if index[id] != nil {
			return nil, fmt.Errorf("duplicate ID %q", id)
		}
		index[id] = obj
	}
	return index, nil
}

type wireLinkChecker struct {
	defs, catalog wireObject
	bindings      map[string]wireObject
	edges         map[string][]string
}

func matchesWireBranch(obj, branch wireObject) bool {
	for _, key := range wireItems(branch["required"]) {
		if _, ok := obj[wireText(key)]; !ok {
			return false
		}
	}
	for key, field := range wireMap(branch["properties"]) {
		if expected, ok := wireMap(field)["const"]; ok && obj[key] != expected {
			return false
		}
	}
	return true
}

func (c wireLinkChecker) refs(value any, shape, owner wireObject, ownerID, path string) error {
	if target := wireText(shape["$ref"]); target != "" {
		resolved := wireMap(c.defs[strings.TrimPrefix(target, "#/$defs/")])
		if resolved == nil {
			return fmt.Errorf("unknown schema reference %s", target)
		}
		return c.refs(value, resolved, owner, ownerID, path)
	}
	if choices := wireItems(shape["oneOf"]); choices != nil {
		for _, item := range choices {
			if branch := wireMap(item); matchesWireBranch(wireMap(value), branch) {
				return c.refs(value, branch, owner, ownerID, path)
			}
		}
		return fmt.Errorf("%s has no matching schema branch", path)
	}
	if sig, ok := shape["x-binding-ref"]; ok {
		ref := wireText(value)
		b := c.bindings[ref]
		if b == nil {
			return fmt.Errorf("%s references missing binding %q", path, ref)
		}
		signature := wireMap(sig)
		kinds := signature["kinds"]
		if group := wireText(signature["catalog"]); group != "" {
			name := wireText(owner[wireText(signature["name"])])
			entry := wireMap(wireMap(c.catalog[group])[name])
			if entry == nil {
				return fmt.Errorf("%s references unknown %s entry %q", path, group, name)
			}
			kinds = entry[wireText(signature["kind_field"])]
			if _, single := kinds.(string); single {
				kinds = []any{kinds}
			}
		}
		if kinds != nil && !wireContains(kinds, wireText(b["kind"])) {
			return fmt.Errorf("%s: binding %q has incompatible kind %v", path, ref, b["kind"])
		}
		if ownerID != "" {
			c.edges[ownerID] = append(c.edges[ownerID], ref)
		}
	}
	properties := wireMap(shape["properties"])
	obj := wireMap(value)
	for _, key := range slices.Sorted(maps.Keys(properties)) {
		if child, ok := obj[key]; ok {
			if err := c.refs(child, wireMap(properties[key]), obj, ownerID, path+"/"+key); err != nil {
				return err
			}
		}
	}
	if item := wireMap(shape["items"]); item != nil {
		for i, child := range wireItems(value) {
			if err := c.refs(child, item, owner, ownerID, fmt.Sprintf("%s/%d", path, i)); err != nil {
				return err
			}
		}
	}
	return nil
}

func acyclicWireRefs(edges map[string][]string) error {
	state := make(map[string]int)
	var visit func(string) error
	visit = func(id string) error {
		switch state[id] {
		case 1:
			return fmt.Errorf("binding cycle at %q", id)
		case 2:
			return nil
		}
		state[id] = 1
		for _, next := range edges[id] {
			if err := visit(next); err != nil {
				return err
			}
		}
		state[id] = 2
		return nil
	}
	for _, id := range slices.Sorted(maps.Keys(edges)) {
		if err := visit(id); err != nil {
			return err
		}
	}
	return nil
}

func (c wireLinkChecker) selector(b wireObject, components map[string]wireObject) error {
	sel := wireMap(b["selector"])
	kind, output := wireText(sel["kind"]), wireText(b["kind"])
	var valid bool
	switch kind {
	case "symbol":
		component := components[wireText(sel["component"])]
		if component == nil {
			return fmt.Errorf("unknown component %v", sel["component"])
		}
		if component["ecosystem"] == "Go" {
			pkg, mod := wireText(sel["package"]), wireText(component["name"])
			if module.CheckImportPath(pkg) != nil || (pkg != mod && !strings.HasPrefix(pkg, mod+"/")) {
				return fmt.Errorf("invalid package %q for module %q", pkg, mod)
			}
			for _, symbol := range wireItems(sel["names"]) {
				if protocol.GoSymbolForm(wireText(symbol)) == "" {
					return fmt.Errorf("invalid Go symbol %v", symbol)
				}
			}
		}
		valid = output == "operation"
	case "role":
		valid = wireMap(wireMap(c.catalog["roles"])[wireText(sel["role"])])["kind"] == output
	case "related":
		valid = wireMap(wireMap(c.catalog["relations"])[wireText(sel["relation"])])["to_kind"] == output
	case "root_context":
		valid = wireMap(wireMap(c.catalog["root_contexts"])[wireText(sel["name"])])["kind"] == output
	case "event":
		valid = output == "event"
	case "receiver":
		valid = output == "object"
	case "context":
		valid = output == "context"
	case "argument", "result", "element":
		valid = output == "value" || output == "object"
	case "member":
		valid = output == "value" || output == "object" || (output == "context" && c.bindings[wireText(sel["of"])]["kind"] == "context")
	}
	if !valid {
		return fmt.Errorf("selector %s cannot produce binding %v of kind %s", kind, b["id"], output)
	}
	return nil
}

func validateJointLinks(req wireObject) error {
	for _, item := range wireItems(req["constraints"]) {
		rule := wireMap(item)
		switch rule["kind"] {
		case "same_path":
			for _, id := range wireItems(rule["cases"]) {
				if !wireContains(req["cases"], wireText(id)) {
					return fmt.Errorf("unknown case %v", id)
				}
			}
		case "precedes":
			if rule["before"] == rule["after"] {
				return fmt.Errorf("a case cannot precede itself")
			}
			for _, key := range []string{"before", "after"} {
				if !wireContains(req["cases"], wireText(rule[key])) {
					return fmt.Errorf("unknown case %v", rule[key])
				}
			}
		case "same_instance":
			instance := ""
			for _, id := range wireItems(rule["bindings"]) {
				value, ok := wireMap(req["bindings"])[wireText(id)]
				if !ok {
					return fmt.Errorf("unassigned binding %v", id)
				}
				if instance != "" && instance != value {
					return fmt.Errorf("same_instance contradicts assignment for %v", id)
				}
				instance = wireText(value)
			}
		}
	}
	return nil
}

func validateWireLinks(req, profileSchema, catalog wireObject) error {
	if req["query"] == "joint_feasibility" {
		return validateJointLinks(req)
	}
	components, err := wireIndex(wireItems(req["components"]))
	if err != nil {
		return err
	}
	bindings, err := wireIndex(wireItems(req["bindings"]))
	if err != nil {
		return err
	}
	c := wireLinkChecker{wireMap(profileSchema["$defs"]), catalog, bindings, map[string][]string{}}
	for i, value := range wireItems(req["bindings"]) {
		b := wireMap(value)
		if err := c.selector(b, components); err != nil {
			return err
		}
		if err := c.refs(b["selector"], wireMap(c.defs["selector"]), b, wireText(b["id"]), fmt.Sprintf("/bindings/%d/selector", i)); err != nil {
			return err
		}
	}
	if err := acyclicWireRefs(c.edges); err != nil {
		return err
	}
	rows := append([]any{req["condition"]}, wireItems(req["related_conditions"])...)
	conditions, err := wireIndex(rows)
	if err != nil {
		return err
	}
	for i, row := range rows {
		obj := wireMap(row)
		path := "/condition"
		if i > 0 {
			path = fmt.Sprintf("/related_conditions/%d", i-1)
		}
		if err := c.conditionParameters(obj, conditions, path); err != nil {
			return err
		}
		if err := c.refs(obj, wireMap(c.defs["condition"]), obj, "", path); err != nil {
			return err
		}
	}
	return nil
}
