package values

import (
	"fmt"
	"strings"
)

// StringDomain describes one call argument on one established path. For
// http_body, the exact set is {body + Suffix | MinBytes <= len(body) <= MaxBytes}.
// A nil maximum is unbounded. Complete is never inferred from a finite sample.
type StringDomain struct {
	Kind     string
	Value    string
	Complete bool
	MinBytes int64
	MaxBytes *int64
	Suffix   string
}

type ClassEvaluation struct {
	Status, Reason string
	Witness        *string
}

// EvaluateStringClass separates actual membership from existential feasibility.
// A failed witness search is UNKNOWN; FALSE requires a complete disjoint domain.
func EvaluateStringClass(class, interpretation string, domain StringDomain) ClassEvaluation {
	unknown := func(why string) ClassEvaluation { return ClassEvaluation{Status: "UNKNOWN", Reason: why} }
	if class != "json.array_of_strings" {
		return unknown("The selected structural class has no registered independent predicate: " + class)
	}
	if interpretation != "actual" && interpretation != "feasible" {
		return unknown("The class interpretation is not supported")
	}
	member := func(text string) bool {
		yes, err := CompareLiteral("value.string", "matches_class", Value{Kind: "string", String: text}, class)
		return err == nil && yes
	}
	if !domain.Complete {
		return unknown("The argument's value domain has not been completely established on this path")
	}
	if domain.Kind == "singleton" {
		result := ClassEvaluation{Status: "FALSE", Reason: "The complete argument domain is one established string, and the full JSON array-of-strings predicate rejects it"}
		if member(domain.Value) {
			result.Status = "TRUE"
			result.Reason = "The complete argument domain is one established string that satisfies the full JSON array-of-strings predicate"
			if interpretation == "feasible" {
				value := domain.Value
				result.Witness = &value
			}
		}
		return result
	}
	if domain.Kind != "http_body" {
		return unknown("No exact string-domain model is registered for this source")
	}
	if domain.MinBytes < 0 || domain.MaxBytes != nil && *domain.MaxBytes < domain.MinBytes {
		return unknown("The source length constraints are inconsistent; no candidate path has been established")
	}
	if interpretation == "actual" {
		return unknown("An admitted HTTP body is a domain of possible strings, not an established actual input")
	}
	if domain.MaxBytes != nil && *domain.MaxBytes < 2-int64(len(domain.Suffix)) {
		return ClassEvaluation{Status: "FALSE", Reason: "Every possible argument on this path is shorter than two bytes; even the shortest member of the class, [], needs two"}
	}
	if tail := strings.TrimRight(domain.Suffix, " \t\r\n"); tail != "" && tail[len(tail)-1] != ']' {
		return ClassEvaluation{Status: "FALSE", Reason: "Every argument ends with the known suffix whose last non-JSON-whitespace byte is not ]; no complete top-level JSON array can have that suffix"}
	}
	// Each success below is checked constructively against both the predicate
	// and the preimage's byte-length interval. The search is not a disjointness
	// proof and has a documented, finite witness materialization budget.
	candidates := []string{"[]", `[""]`, "[]" + domain.Suffix, "[" + domain.Suffix, `["` + domain.Suffix}
	for _, target := range candidates {
		if !strings.HasSuffix(target, domain.Suffix) {
			continue
		}
		source := strings.TrimSuffix(target, domain.Suffix)
		padding := domain.MinBytes - int64(len(source))
		if padding > 65536 {
			continue
		}
		if padding > 0 {
			source = strings.Repeat(" ", int(padding)) + source
			target = source + domain.Suffix
		}
		if domain.MaxBytes != nil && int64(len(source)) > *domain.MaxBytes || !member(target) {
			continue
		}
		return ClassEvaluation{Status: "TRUE", Reason: fmt.Sprintf("A concrete class member has an admitted body preimage of %d bytes, satisfies all established same-path length constraints, and is transformed into exactly the shown argument", len(source)), Witness: &target}
	}
	return unknown("No member with a verified preimage was constructed within the supported witness search; this does not prove that the class is impossible")
}
