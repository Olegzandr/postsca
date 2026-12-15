package protocol

import (
	"fmt"
	"slices"
)

// ValueSelector is a projection of the validated binding graph for one call.
// A key literal stays distinct from a key selected by another binding.
type ValueSelector struct {
	Kind, Name string
	Index      int
	Of, KeyRef *ValueSelector
	Key        any
}

type PropertyCheck struct {
	Feature, Operator, Interpretation string
	Subject, Expected                 *ValueSelector
	Literal                           any
	ExpectedFeature                   string
}

func (p *PropertyCheck) operand() string {
	if p.Expected != nil {
		return "feature"
	}
	return "literal"
}

var comparisons = []struct {
	feature string
	ops     []string
}{
	{"value.boolean", []string{"eq", "ne", "in"}},
	{"value.integer", []string{"eq", "ne", "in", "lt", "le", "gt", "ge"}},
	{"value.string", []string{"eq", "ne", "in", "matches_class"}},
	{"value.length", []string{"eq", "ne", "in", "lt", "le", "gt", "ge"}},
	{"value.string_set", []string{"eq", "ne", "contains_all", "contains_any"}},
}

func propertyRoot(kind string) string {
	if kind == "configuration" {
		return "projected_receiver"
	}
	return "projected_argument"
}

func propertyOperands(operator string) []string {
	switch operator {
	case "eq", "ne", "lt", "le", "gt", "ge":
		return []string{"literal", "feature"}
	default:
		return []string{"literal"}
	}
}

func validatePropertyCapability(c Capability) error {
	if c.HandlerID == "" || c.Binding.At != "same_operation" || c.Binding.Source != "" || c.Binding.Actor != "" ||
		c.State != "" || c.Relation != "" || c.Extent != "" || c.Binding.Symbol.Names != nil ||
		c.Binding.Subject != propertyRoot(c.Kind) {
		return fmt.Errorf("invalid property selector capability")
	}
	form := c.Binding.Symbol.Form
	method := form == "go_value_method" || form == "go_pointer_method"
	if !(c.Kind == "data_property" && c.Interpretation == "actual" && (form == "go_function" || method) ||
		c.Kind == "configuration" && c.Interpretation == "" && method) {
		return fmt.Errorf("unsupported property point or interpretation")
	}
	for _, feature := range comparisons {
		if c.Feature == feature.feature && slices.Contains(feature.ops, c.Operator) && slices.Contains(propertyOperands(c.Operator), c.Operand) {
			return nil
		}
	}
	return fmt.Errorf("unsupported property comparison")
}

func PropertyCapabilities(id, kind string) []Capability {
	forms := []string{"go_value_method", "go_pointer_method"}
	interpretation := ""
	if kind == "data_property" {
		forms = append(forms, "go_function")
		interpretation = "actual"
	}
	var caps []Capability
	for _, f := range comparisons {
		for _, op := range f.ops {
			for _, operand := range propertyOperands(op) {
				for _, form := range forms {
					caps = append(caps, Capability{HandlerID: id, Kind: kind, Feature: f.feature, Operator: op, Operand: operand,
						Interpretation: interpretation, Binding: CapabilityBinding{Symbol: SymbolSelector{Form: form}, Subject: propertyRoot(kind), At: "same_operation"}})
				}
			}
		}
	}
	return caps
}
