package protocol

import "fmt"

// SequenceCheck describes two event bindings and the operation at each event.
type SequenceCheck struct {
	Context, First, Second, Relation, Mode string
	Operations                             map[string]Binding
	Intermediate                           []string
}

type SequencePair struct {
	First          string   `json:"first"`
	Second         string   `json:"second"`
	FirstStream    string   `json:"first_stream"`
	SecondStream   string   `json:"second_stream"`
	FirstObjects   []string `json:"first_objects"`
	SecondObjects  []string `json:"second_objects"`
	Status         string   `json:"status"`
	Reason         string   `json:"reason"`
	SourcePointers []string `json:"source_pointers"`
}

type SequenceObservation struct {
	RunID          string         `json:"run_id"`
	ContextBinding string         `json:"context_binding"`
	FirstBinding   string         `json:"first_binding"`
	SecondBinding  string         `json:"second_binding"`
	TraceSHA256    string         `json:"trace_sha256"`
	RawSHA256      string         `json:"raw_sha256"`
	Pairs          []SequencePair `json:"pairs"`
}

func SequenceCapabilities() []Capability {
	base := Capability{HandlerID: "sequence.recorded_order", Kind: "sequence", Relation: "precedes",
		Binding: CapabilityBinding{Subject: "two_symbol_events", At: "runtime_trace", Source: "recorded_order"}}
	out := []Capability{base}
	for _, mode := range []string{"selected", "all_in_stream"} {
		c := base
		c.Relation, c.Operand = "immediately_precedes", mode
		out = append(out, c)
	}
	return out
}

func validateSequenceCapability(c Capability) error {
	if c.Kind == "sequence" && c.HandlerID == "sequence.recorded_order" && c.Binding.Subject == "two_symbol_events" &&
		c.Binding.At == "runtime_trace" && c.Binding.Source == "recorded_order" && c.Binding.Actor == "" &&
		c.Binding.Symbol.Form == "" && c.Binding.Symbol.Names == nil && c.State == "" && c.Operator == "" &&
		c.Interpretation == "" && c.Feature == "" && c.Extent == "" &&
		(c.Relation == "precedes" && c.Operand == "" || c.Relation == "immediately_precedes" && (c.Operand == "selected" || c.Operand == "all_in_stream")) {
		return nil
	}
	return fmt.Errorf("unsupported sequence capability")
}

func (p *SequenceCheck) Matches(c Capability) bool {
	return p != nil && p.Relation == c.Relation && p.Mode == c.Operand
}
