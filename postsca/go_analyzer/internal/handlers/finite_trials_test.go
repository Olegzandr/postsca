package handlers

import (
	"testing"

	"example.org/postsca-go-analyzer/internal/program"
)

func TestFiniteValueDomains(t *testing.T) {
	for _, tc := range []struct {
		name, extent string
		outputs      []string
		complete     bool
		status, code string
	}{
		{"influence", "influence", []string{"a", "b"}, true, "TRUE", "finite_trial_influence"},
		{"choice", "choose", []string{"a", "b"}, true, "TRUE", "finite_trial_choice"},
		{"suffix", "choose", []string{"a!", "b!"}, true, "FALSE", "finite_trial_uncovered_value"},
		{"suffix-influences", "influence", []string{"a!", "b!"}, true, "TRUE", "finite_trial_influence"},
		{"constant", "influence", []string{"a", "a"}, true, "FALSE", "finite_trial_no_influence"},
		{"incomplete-cannot-exclude-choice", "choose", []string{"a"}, false, "UNKNOWN", "finite_trial_unknown"},
		{"incomplete-cannot-exclude-influence", "influence", []string{"a"}, false, "UNKNOWN", "finite_trial_unknown"},
		{"claimed-coverage-needs-all-values", "choose", []string{"a"}, true, "UNKNOWN", "finite_trial_unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := program.TrialDocument{TrialDesign: program.TrialDesign{SourceDomain: []string{"x", "y"}, TargetDomain: []string{"a", "b"}, Complete: tc.complete}}
			var rows []program.TrialRow
			for i, out := range tc.outputs {
				rows = append(rows, program.TrialRow{ID: d.SourceDomain[i], In: d.SourceDomain[i], Out: out})
			}
			status, code, reason := finiteOutcome(d, rows, tc.extent)
			if status != tc.status || code != tc.code || reason == "" {
				t.Fatalf("%s %s: %s", status, code, reason)
			}
		})
	}
}
