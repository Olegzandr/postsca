package handlers

import (
	"context"
	"encoding/json"
	"testing"

	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
)

func TestEnvironmentFeatureComparisons(t *testing.T) {
	makeRow := func(i int, v any) program.ContextValue {
		return program.ContextValue{Root: "deployment", Path: []string{"field"}, Value: v,
			Pointer: []string{"/values/0", "/values/1"}[i], Eligible: true}
	}
	for _, tc := range []struct {
		name, feature, op string
		rows              []any
		literal           any
		status            string
	}{
		{"utf8 bytes", "value.length", "eq", []any{"é"}, json.Number("2"), "TRUE"},
		{"map entries", "value.length", "gt", []any{map[string]any{"a": nil}}, json.Number("1"), "FALSE"},
		{"string set", "value.string_set", "contains_all", []any{[]any{"b", "a"}}, []any{"a"}, "TRUE"},
		{"integer membership", "value.integer", "in", []any{json.Number("1e1")}, []any{json.Number("10")}, "TRUE"},
		{"json class", "value.string", "matches_class", []any{`["a"]`}, "json.array_of_strings", "TRUE"},
		{"equal decimals", "value.integer", "eq", []any{json.Number("9007199254740993"), json.Number("9007199254740993.0")}, json.Number("9007199254740993"), "TRUE"},
		{"typed conflict", "value.boolean", "ne", []any{true, "true"}, false, "UNKNOWN"},
		{"wrong feature", "value.boolean", "eq", []any{"true"}, true, "UNKNOWN"},
		{"undefined member", "value.string", "ne", nil, "something", "UNKNOWN"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := &program.TargetContext{SHA256: "test"}
			for i, raw := range tc.rows {
				d.Values = append(d.Values, makeRow(i, raw))
			}
			check := &protocol.EnvironmentCheck{Root: "deployment", Path: []string{"field"},
				Feature: tc.feature, Operator: tc.op, Literal: tc.literal}
			req := protocol.ConditionRequest{Condition: protocol.Condition{Kind: "environment", Environment: check}}
			r := (Environment{}).Check(context.Background(), &program.Session{TargetContext: d}, req)
			if r.Status != tc.status || len(r.Basis.Observations) != len(tc.rows) || r.Basis.Reason == "" {
				t.Fatalf("unexpected result: %+v", r)
			}
		})
	}
}
