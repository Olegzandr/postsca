package protocol

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"
)

// ClassDomain describes established values, never a sample-derived input domain.
// http_body is {source+suffix | min_bytes <= len(source) <= max_bytes}.
// Missing max_bytes means unbounded finite source length.
type ClassDomain struct {
	Kind     string  `json:"kind"`
	Complete bool    `json:"complete"`
	Value    *string `json:"value,omitempty"`
	MinBytes int     `json:"min_bytes,omitempty"`
	MaxBytes *int    `json:"max_bytes,omitempty"`
	Suffix   string  `json:"suffix,omitempty"`
}

type ClassPropertyProof struct {
	Model            string      `json:"model"`
	ClassID          string      `json:"class_id"`
	Interpretation   string      `json:"interpretation"`
	ArgumentIndex    int         `json:"argument_index"`
	PathID           string      `json:"path_id"`
	Scope            string      `json:"scope"`
	Domain           ClassDomain `json:"domain"`
	Constraints      []string    `json:"constraints"`
	Witness          *string     `json:"witness_value,omitempty"`
	WitnessSource    *string     `json:"witness_source,omitempty"`
	TargetEvidence   int         `json:"target_evidence"`
	ArgumentEvidence int         `json:"argument_evidence"`
	ChainEvidence    []int       `json:"chain_evidence"`
	Reason           string      `json:"reason"`
}

func ShapeCapabilities() []Capability {
	var out []Capability
	for _, form := range []string{"go_function", "go_value_method", "go_pointer_method"} {
		out = append(out, Capability{HandlerID: "data_property.local_value", Kind: "data_property", Feature: "value.string",
			Operator: "matches_class", Interpretation: "feasible", Operand: "literal",
			Binding: CapabilityBinding{Symbol: SymbolSelector{Form: form}, Subject: "argument", At: "same_operation"}})
	}
	return out
}

func validateShapeCapability(c Capability) error {
	for _, want := range ShapeCapabilities() {
		if c.HandlerID == want.HandlerID && c.Kind == want.Kind && c.Feature == want.Feature && c.Operator == want.Operator &&
			c.Interpretation == want.Interpretation && c.Operand == want.Operand && c.Binding.Symbol.Form == want.Binding.Symbol.Form &&
			c.Binding.Symbol.Names == nil && c.Binding.Subject == want.Binding.Subject && c.Binding.At == want.Binding.At &&
			c.Binding.Source == "" && c.Binding.Actor == "" && c.State == "" && c.Relation == "" && c.Extent == "" {
			return nil
		}
	}
	return fmt.Errorf("unsupported class feasibility capability")
}

func ClassMember(text string) bool {
	var entries []any
	if !utf8.ValidString(text) || json.Unmarshal([]byte(text), &entries) != nil || entries == nil {
		return false
	}
	for _, e := range entries {
		if _, ok := e.(string); !ok {
			return false
		}
	}
	return true
}

// ClassDomainDisjoint is a complete exclusion for the registered JSON array
// class. Failure to find a witness is deliberately not an exclusion rule.
func ClassDomainDisjoint(d ClassDomain) bool {
	if d.MaxBytes != nil && *d.MaxBytes < 2-len(d.Suffix) {
		return true
	}
	tail := strings.TrimRight(d.Suffix, " \t\r\n")
	return tail != "" && tail[len(tail)-1] != ']'
}

func ValidateClassPropertyProof(proof *ClassPropertyProof, p *PropertyCheck, status string, points []Evidence) error {
	bad := func(reason string) error { return fmt.Errorf("class property proof: %s", reason) }
	if proof == nil || p == nil || p.Subject == nil || p.Subject.Kind != "argument" || p.Expected != nil ||
		p.Feature != "value.string" || p.Operator != "matches_class" || p.Literal != "json.array_of_strings" ||
		proof.ClassID != p.Literal || proof.Interpretation != p.Interpretation || proof.ArgumentIndex != p.Subject.Index ||
		proof.Model != "class-domain/1" {
		return bad("class, interpretation or argument differs from the requested property")
	}
	path, err := hex.DecodeString(proof.PathID)
	if err != nil || len(path) != 32 || hex.EncodeToString(path) != proof.PathID {
		return bad("path_id must be a canonical SHA-256")
	}
	if proof.Scope != "local_main" && proof.Scope != "admitted_request" && proof.Scope != "test_request" {
		return bad("unknown observation scope")
	}
	if strings.TrimSpace(proof.Reason) == "" || proof.Constraints == nil {
		return bad("missing reason or constraint list")
	}
	for _, constraint := range proof.Constraints {
		if strings.TrimSpace(constraint) == "" {
			return bad("empty constraint explanation")
		}
	}
	if proof.ArgumentIndex < 0 || proof.TargetEvidence == proof.ArgumentEvidence {
		return bad("argument must identify a distinct source expression")
	}
	seen := map[int]bool{}
	for _, ref := range proof.ChainEvidence {
		if seen[ref] {
			return bad("duplicate chain evidence reference")
		}
		seen[ref] = true
	}
	refs := append(append([]int{}, proof.ChainEvidence...), proof.TargetEvidence, proof.ArgumentEvidence)
	if len(proof.ChainEvidence) == 0 || proof.ChainEvidence[len(proof.ChainEvidence)-1] != proof.TargetEvidence {
		return bad("chain does not end at the selected call")
	}
	for _, i := range refs {
		if i < 0 || i >= len(points) || points[i].SHA256 == "" {
			return bad("unresolved source evidence")
		}
	}
	a, b := points[proof.TargetEvidence], points[proof.ArgumentEvidence]
	if a.File != b.File || a.SHA256 != b.SHA256 {
		return bad("argument and call refer to different source bytes")
	}
	d := proof.Domain
	if !utf8.ValidString(d.Suffix) || d.Value != nil && !utf8.ValidString(*d.Value) {
		return bad("the domain cannot be represented as lossless UTF-8 text")
	}
	if d.MinBytes < 0 || d.MaxBytes != nil && *d.MaxBytes < d.MinBytes {
		return bad("invalid byte domain bounds")
	}
	expected := "UNKNOWN"
	switch d.Kind {
	case "singleton":
		if !d.Complete || d.Value == nil || d.MinBytes != 0 || d.MaxBytes != nil || d.Suffix != "" {
			return bad("invalid singleton domain")
		}
		expected = "FALSE"
		if ClassMember(*d.Value) {
			expected = "TRUE"
		}
		if proof.Interpretation == "feasible" && expected == "TRUE" && (proof.Witness == nil || *proof.Witness != *d.Value) {
			return bad("witness differs from the singleton")
		}
		if proof.WitnessSource != nil {
			return bad("singleton has no variable source preimage")
		}
	case "all_strings", "http_body":
		if !d.Complete || d.Value != nil || proof.Scope != "admitted_request" {
			return bad("arbitrary source requires a complete admitted-request domain")
		}
		if d.Kind == "all_strings" && (d.MinBytes != 0 || d.MaxBytes != nil || d.Suffix != "") {
			return bad("all_strings has additional restrictions")
		}
		if proof.Interpretation == "feasible" {
			if ClassDomainDisjoint(d) {
				expected = "FALSE"
			} else if proof.Witness != nil && proof.WitnessSource != nil {
				source := *proof.WitnessSource
				if !utf8.ValidString(source) || len(source) < d.MinBytes || d.MaxBytes != nil && len(source) > *d.MaxBytes ||
					*proof.Witness != source+d.Suffix || !ClassMember(*proof.Witness) {
					return bad("witness is outside the established domain or class")
				}
				expected = "TRUE"
			}
		}
	case "unknown":
		if d.Complete || d.Value != nil || d.MinBytes != 0 || d.MaxBytes != nil || d.Suffix != "" {
			return bad("unknown domain must not claim complete bounds")
		}
	default:
		return bad("unknown domain kind")
	}
	if proof.Interpretation != "actual" && proof.Interpretation != "feasible" {
		return bad("unknown interpretation")
	}
	if proof.Interpretation != "feasible" || expected != "TRUE" {
		if proof.Witness != nil || proof.WitnessSource != nil {
			return bad("witness is only permitted for feasible TRUE")
		}
	}
	if status != expected {
		return bad("status disagrees with the established domain and witness")
	}
	return nil
}
