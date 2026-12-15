package protocol

import "fmt"

type ProtectionCheck struct {
	Guard                            Binding
	GuardArg, ProtectedArg, Result   int
	Predicate, PropertyOperator      string
	Expected, RejectWhen, Hypothesis bool
	PropertyLiteral                  any
}

type ProtectionCase struct {
	Instance      string  `json:"instance_id"`
	Object        string  `json:"object_id"`
	Input         string  `json:"input"`
	Checked       *string `json:"checked_input,omitempty"`
	Outcome       *bool   `json:"outcome,omitempty"`
	Predicate     *bool   `json:"predicate,omitempty"`
	Rejected      bool    `json:"rejected"`
	Operation     *string `json:"operation_input,omitempty"`
	CheckStep     int     `json:"check_step,omitempty"`
	OperationStep int     `json:"operation_step,omitempty"`
	RejectStep    int     `json:"reject_step,omitempty"`
}

type ProtectionScope struct {
	ID       string           `json:"scope_id"`
	Run      string           `json:"run_id"`
	Domain   []string         `json:"domain"`
	Observed []string         `json:"observed_instances"`
	Blocked  []string         `json:"blocked_instances"`
	Reached  []string         `json:"reached_instances"`
	Cases    []ProtectionCase `json:"cases"`
}

func ProtectionCapabilities() []Capability {
	var out []Capability
	for _, form := range []string{"go_function", "go_pointer_method"} {
		for _, operator := range []string{"eq", "ne"} {
			out = append(out, Capability{HandlerID: "protection.finite_rejection", Kind: "protection",
				Feature: "value.boolean", Operator: operator, Operand: "literal", Binding: CapabilityBinding{
					Symbol: SymbolSelector{Form: form}, Subject: "check_string_argument", At: "protected_string_argument", Source: "finite_native_trials"}})
		}
	}
	return out
}

func ValidateProtectionCapability(c Capability) error {
	if c.HandlerID != "protection.finite_rejection" || c.Kind != "protection" || c.Feature != "value.boolean" ||
		(c.Operator != "eq" && c.Operator != "ne") || c.Operand != "literal" || c.Binding.Subject != "check_string_argument" ||
		c.Binding.At != "protected_string_argument" || c.Binding.Source != "finite_native_trials" || c.Binding.Actor != "" ||
		c.Binding.Symbol.Names != nil || c.State != "" || c.Interpretation != "" || c.Relation != "" || c.Extent != "" {
		return fmt.Errorf("unsupported observed protection capability")
	}
	switch c.Binding.Symbol.Form {
	case "go_function", "go_pointer_method":
		return nil
	}
	return fmt.Errorf("unsupported observed guard symbol form")
}

func MatchesProtectionCapability(c Capability, condition Condition) bool {
	p := condition.Protection
	return p != nil && c.Operator == p.Predicate && c.Binding.Symbol.Form == GoSymbolForm(p.Guard.Symbol) &&
		c.Binding.Symbol.Form == GoSymbolForm(condition.Binding.Symbol)
}
