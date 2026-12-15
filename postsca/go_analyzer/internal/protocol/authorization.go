package protocol

import "fmt"

type AuthorizationCheck struct {
	ScopePath                           []string
	Principal, Resource, Action, Result int
	ExpectedAction, Requested           string
	Allowed, Denied                     []any
}

type ObservedDecision struct {
	RunID      string `json:"run_id"`
	InstanceID string `json:"instance_id"`
	Principal  string `json:"principal"`
	Resource   string `json:"resource"`
	Action     string `json:"action"`
	Requested  string `json:"requested"`
	ResultJSON string `json:"result_json"`
	Mapped     string `json:"mapped,omitempty"`
}

func AuthorizationCapabilities() []Capability {
	var caps []Capability
	for _, form := range []string{"go_function", "go_value_method", "go_pointer_method"} {
		for _, state := range []string{"allowed", "denied"} {
			caps = append(caps, Capability{HandlerID: "authorization.observed_decision", Kind: "authorization", State: state,
				Binding: CapabilityBinding{Symbol: SymbolSelector{Form: form}, Subject: "role_and_related_runtime_member",
					At: "same_operation", Source: "observed_arguments_result"}})
		}
	}
	return caps
}

func validateAuthorizationCapability(c Capability) error {
	for _, item := range AuthorizationCapabilities() {
		if c.HandlerID == item.HandlerID && c.Kind == item.Kind && c.State == item.State &&
			c.Binding.Symbol.Form == item.Binding.Symbol.Form && c.Binding.Symbol.Names == nil &&
			c.Binding.Subject == item.Binding.Subject && c.Binding.Source == item.Binding.Source && c.Binding.At == item.Binding.At &&
			c.Binding.Actor == "" && c.Feature == "" && c.Extent == "" && c.Operand == "" && c.Relation == "" &&
			c.Interpretation == "" && c.Operator == "" {
			return nil
		}
	}
	return fmt.Errorf("unsupported authorization capability")
}

func matchesAuthorizationCapability(c Capability, condition Condition) bool {
	p := condition.Authorization
	return p != nil && c.State == p.Requested && c.Binding.Symbol.Form == GoSymbolForm(condition.Binding.Symbol)
}
