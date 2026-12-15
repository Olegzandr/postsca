package values

import "testing"

func TestClassDomainActualAndFeasible(t *testing.T) {
	limit := func(n int64) *int64 { return &n }
	for _, tc := range []struct {
		name, interpretation, want string
		domain                     StringDomain
	}{
		{"actual-literal-member", "actual", "TRUE", StringDomain{Kind: "singleton", Complete: true, Value: `["x"]`}},
		{"actual-literal-other", "actual", "FALSE", StringDomain{Kind: "singleton", Complete: true, Value: `[1]`}},
		{"feasible-literal-member", "feasible", "TRUE", StringDomain{Kind: "singleton", Complete: true, Value: `[]`}},
		{"feasible-literal-other", "feasible", "FALSE", StringDomain{Kind: "singleton", Complete: true, Value: `null`}},
		{"actual-body-not-observation", "actual", "UNKNOWN", StringDomain{Kind: "http_body", Complete: true}},
		{"feasible-body-witness", "feasible", "TRUE", StringDomain{Kind: "http_body", Complete: true}},
		{"limited-sufficient", "feasible", "TRUE", StringDomain{Kind: "http_body", Complete: true, MaxBytes: limit(8)}},
		{"limited-impossible", "feasible", "FALSE", StringDomain{Kind: "http_body", Complete: true, MaxBytes: limit(1)}},
		{"minimum-length-witness", "feasible", "TRUE", StringDomain{Kind: "http_body", Complete: true, MinBytes: 10, MaxBytes: limit(10)}},
		{"suffix-whitespace", "feasible", "TRUE", StringDomain{Kind: "http_body", Complete: true, Suffix: " \n"}},
		{"suffix-impossible", "feasible", "FALSE", StringDomain{Kind: "http_body", Complete: true, Suffix: "!"}},
		{"suffix-unsupported-disjointness", "feasible", "UNKNOWN", StringDomain{Kind: "http_body", Complete: true, Suffix: "!]"}},
		{"unknown-source", "feasible", "UNKNOWN", StringDomain{Kind: "unknown"}},
		{"contradictory-path", "feasible", "UNKNOWN", StringDomain{Kind: "http_body", Complete: true, MinBytes: 2, MaxBytes: limit(1)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := EvaluateStringClass("json.array_of_strings", tc.interpretation, tc.domain)
			if got.Status != tc.want || got.Reason == "" {
				t.Fatalf("want %s, got %+v", tc.want, got)
			}
			if tc.interpretation == "feasible" && got.Status == "TRUE" && got.Witness == nil {
				t.Fatal("feasibility TRUE needs a constructive witness")
			}
		})
	}
	if got := EvaluateStringClass("yaml.scanner_pathological_nesting", "feasible", StringDomain{Kind: "http_body", Complete: true}); got.Status != "UNKNOWN" {
		t.Fatalf("unregistered class inferred from HTTP alone: %+v", got)
	}
}
