package main

import "example.org/postsca-go-analyzer/internal/values"

// ClassQuery is the class and interpretation selected by the legacy profile.
type ClassQuery struct {
	Class          string `json:"class"`
	Interpretation string `json:"interpretation"`
}

func evaluateObservedClass(query ClassQuery, fact Fact, call string, constraints []string, location Evidence) Fact {
	const class = "yaml.scanner_pathological_nesting"
	observation := values.ClassObservation{Class: class, Interpretation: "feasible", Status: fact.Status, Reason: fact.Reason}
	match, err := values.MatchClass(query.Class, query.Interpretation, observation)
	switch {
	case err != nil:
		fact.Status, fact.Reason = "UNKNOWN", err.Error()
	case match:
		fact.Status = "TRUE"
	default:
		fact.Status = "FALSE"
	}
	if len(fact.Evidence) == 0 {
		fact.Evidence = []Evidence{location}
	}
	fact.ContextID = call + ":context"
	fact.Proof = map[string]any{"evaluator": "values.MatchClass", "provider": "yaml.input",
		"class": class, "interpretation": observation.Interpretation, "query": query,
		"call_binding": call, "argument_binding": call + ":argument"}
	if fact.Status == "TRUE" {
		fact.Proof["constraints"] = constraints
	}
	return fact
}
