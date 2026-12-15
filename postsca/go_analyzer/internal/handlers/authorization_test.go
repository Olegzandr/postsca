package handlers

import (
	"encoding/json"
	"go/types"
	"testing"

	"example.org/postsca-go-analyzer/internal/protocol"
)

func TestObservedDecisionExactMapping(t *testing.T) {
	p := &protocol.AuthorizationCheck{Allowed: []any{true, json.Number("9007199254740993"), json.Number("0.3")},
		Denied: []any{"1", json.Number("1"), json.Number("0.30000000000000001")}}
	for _, row := range []struct {
		value any
		want  string
	}{
		{true, "allowed"}, {"true", ""}, {"1", "denied"}, {false, ""}, {json.Number("1e0"), "denied"},
		{json.Number("9007199254740993.0"), "allowed"}, {json.Number("9007199254740992.99"), ""},
		{json.Number("3e-1"), "allowed"}, {json.Number("0.30000000000000001"), "denied"},
		{[]any{"1"}, ""}, {map[string]any{"value": true}, ""},
	} {
		if got := mapDecision(p, row.value); got != row.want {
			t.Errorf("%T(%v) mapped to %q, want %q", row.value, row.value, got, row.want)
		}
	}
}

func TestObservedResultAgreesWithSignature(t *testing.T) {
	sizes := types.SizesFor("gc", "amd64")
	for _, row := range []struct {
		typ   types.BasicKind
		value any
		want  bool
	}{
		{types.Int8, json.Number("127.0"), true}, {types.Int8, json.Number("128"), false},
		{types.Uint8, json.Number("-1"), false}, {types.Uint64, json.Number("18446744073709551615"), true},
		{types.Int64, json.Number("1e9999"), false}, {types.Int64, json.Number("0.3"), false},
		{types.Bool, json.Number("1"), false}, {types.Bool, true, true}, {types.String, "show", true}, {types.String, nil, false},
	} {
		if got := compatibleDecisionValue(types.Typ[row.typ], row.value, sizes); got != row.want {
			t.Errorf("%v as %v: got %t", row.value, types.Typ[row.typ], got)
		}
	}
}
