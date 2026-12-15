package main

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"

	"example.org/postsca-go-analyzer/internal/program"
)

func TestTrialDocumentAndRawErrorsAreDistinguished(t *testing.T) {
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte("broken row")))
	document := fmt.Sprintf(`{"version":"1","run_id":"run","fixed_controls_id":"fixed",
	"source":{"module":"m","package":"p","symbol":"s"},"source_domain":["%s"],"target_domain":["%s"],
	"provenance":{"source":"postsca.local-control-trials/v1","locator":"sha256:%s"}}`, digest, digest, digest)
	for _, tc := range []struct{ part, text string }{
		{"raw", document}, {"document", strings.Replace(document, `"run"`, "42", 1)},
	} {
		_, part, err := program.ParseControlTrials(tc.text, "broken row", "sha256:"+digest)
		if err == nil || part != tc.part {
			t.Fatalf("expected rejected %s, got %s: %v", tc.part, part, err)
		}
	}
}

func TestOptionalObservationEnvelope(t *testing.T) {
	valid := "sha256:" + strings.Repeat("a", 64)
	for _, tc := range []struct {
		name     string
		envelope map[string]any
		field    string
		required bool
		ok       bool
	}{
		{"identity", map[string]any{}, "trials_utf8", true, true},
		{"trace-without-sidecar", map[string]any{"json_utf8": "{}", "binary_sha256": valid}, "coverage_utf8", false, true},
		{"trials-missing-raw-field", map[string]any{"json_utf8": "{}", "binary_sha256": valid}, "trials_utf8", true, false},
		{"malformed-binary-hash", map[string]any{"json_utf8": "{}", "trials_utf8": "", "binary_sha256": "x"}, "trials_utf8", true, false},
		{"unexpected-field", map[string]any{"json_utf8": "{}", "binary_sha256": valid, "other": 1}, "coverage_utf8", false, false},
		{"wrong-counter-type", map[string]any{"json_utf8": "{}", "binary_sha256": valid, "coverage_utf8": 42}, "coverage_utf8", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := observationEnvelope(tc.envelope, tc.field, tc.required)
			if (err == nil) != tc.ok {
				t.Fatalf("unexpected envelope result: %v", err)
			}
		})
	}
}
