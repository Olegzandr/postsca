package protocol

import (
	"fmt"
	"slices"
)

// Paths are relative to a single context root. ExpectedPath is empty for a literal operand.
type EnvironmentCheck struct {
	Root, Feature, Operator, ExpectedFeature string
	Path, ExpectedPath                       []string
	Literal                                  any
}

func EnvironmentCapabilities() []Capability {
	var out []Capability
	for _, f := range comparisons {
		for _, op := range f.ops {
			for _, operand := range propertyOperands(op) {
				out = append(out, Capability{HandlerID: "environment.context_value", Kind: "environment",
					Feature: f.feature, Operator: op, Operand: operand,
					Binding: CapabilityBinding{At: "same_root_context", Subject: "context_member"}})
			}
		}
	}
	return out
}

func ValidateEnvironmentCapability(c Capability) error {
	if c.Kind != "environment" || c.HandlerID == "" || c.Binding.Subject != "context_member" ||
		c.Binding.At != "same_root_context" || c.Binding.Symbol.Form != "" || c.Binding.Symbol.Names != nil ||
		c.Binding.Actor != "" || c.Binding.Source != "" || c.State != "" || c.Extent != "" ||
		c.Interpretation != "" || c.Relation != "" {
		return fmt.Errorf("invalid environment context selector capability")
	}
	for _, f := range comparisons {
		if c.Feature == f.feature && slices.Contains(f.ops, c.Operator) && slices.Contains(propertyOperands(c.Operator), c.Operand) {
			return nil
		}
	}
	return fmt.Errorf("unsupported environment comparison")
}

func (p *EnvironmentCheck) Matches(c Capability) bool {
	if p == nil || len(p.Path) == 0 || (p.Root != "build" && p.Root != "runtime" && p.Root != "deployment") {
		return false
	}
	operand := "literal"
	if len(p.ExpectedPath) != 0 {
		operand = "feature"
	}
	return p.Feature == c.Feature && p.Operator == c.Operator && operand == c.Operand
}
