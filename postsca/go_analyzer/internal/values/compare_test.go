package values

import (
	"encoding/json"
	"go/types"
	"math/big"
	"testing"

	"example.org/postsca-go-analyzer/internal/protocol"
)

func TestCatalogValueComparisons(t *testing.T) {
	i := Value{Kind: "int", Int: big.NewInt(9007199254740993)}
	b := Value{Kind: "bool", Bool: true}
	str := func(s string) Value { return Value{Kind: "string", String: s} }
	ss := Value{Kind: "slice", Items: []Value{str("z"), str("a"), str("z")}}
	for _, tc := range []struct {
		name, feature, op string
		actual            Value
		expected          any
		want              bool
	}{
		{"decimal", "value.integer", "eq", i, json.Number("9007199254740993.0"), true},
		{"distinct", "value.integer", "ne", i, json.Number("9007199254740992"), true},
		{"huge-exponent", "value.integer", "lt", i, json.Number("9e999999999999999999999999999999999999"), true},
		{"negative-exponent", "value.integer", "ge", i, json.Number("10e-1"), true},
		{"bool-member", "value.boolean", "in", b, []any{false, true}, true},
		{"unicode-bytes", "value.length", "eq", str("ёл"), json.Number("4"), true},
		{"slice-count", "value.length", "eq", ss, json.Number("3"), true},
		{"map-count", "value.length", "eq", Value{Kind: "map", Entries: map[Key]Value{{"string", "a"}: str("0")}}, json.Number("1"), true},
		{"set-order", "value.string_set", "eq", ss, []any{"a", "z"}, true},
		{"set-negative", "value.string_set", "contains_all", ss, []any{"a", "b"}, false},
		{"set-any", "value.string_set", "contains_any", ss, []any{"z", "b"}, true},
		{"empty-json-array", "value.string", "matches_class", str("[]"), "json.array_of_strings", true},
		{"whole-json-text", "value.string", "matches_class", str("[\"a\"] 1"), "json.array_of_strings", false},
		{"null-array", "value.string", "matches_class", str("null"), "json.array_of_strings", false},
		{"null-item", "value.string", "matches_class", str("[null]"), "json.array_of_strings", false},
		{"invalid-utf8", "value.string", "matches_class", str(string([]byte{'[', '"', 0xff, '"', ']'})), "json.array_of_strings", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := CompareLiteral(tc.feature, tc.op, tc.actual, tc.expected)
			if err != nil || got != tc.want {
				t.Fatalf("%v, %v; want %v", got, err, tc.want)
			}
		})
	}
	for _, tc := range []struct {
		name, feature, op string
		actual            Value
		expected          any
	}{
		{"unknown-class", "value.string", "matches_class", str("[]"), "not_registered"},
		{"non-integer", "value.integer", "lt", i, json.Number("0.2")},
		{"wrong-type", "value.boolean", "eq", b, json.Number("1")},
		{"empty-integer-slice", "value.string_set", "eq", Zero(types.NewSlice(types.Typ[types.Int])), []any{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := CompareLiteral(tc.feature, tc.op, tc.actual, tc.expected)
			if err == nil {
				t.Fatal("undefined comparison was accepted")
			}
		})
	}
}

func TestSelectorsAndClassScope(t *testing.T) {
	s := func(x string) Value { return Value{Kind: "string", String: x} }
	arg := &protocol.ValueSelector{Kind: "argument", Index: 0}
	element := &protocol.ValueSelector{Kind: "element", Of: &protocol.ValueSelector{Kind: "member", Of: arg, Name: "Entries"}, Key: "key"}
	base := Value{Kind: "struct", Fields: map[string]Value{"Entries": {Kind: "map", Entries: map[Key]Value{{"string", "key"}: s("literal"), {"string", "actual"}: s("bound")}}}}
	args := []Value{base, s("actual"), s("bound")}
	p := protocol.PropertyCheck{Subject: element, Feature: "value.string", Operator: "eq", Literal: "literal"}
	if ok, err := Compare(&p, args, Value{}); err != nil || !ok {
		t.Fatal(ok, err)
	}
	element.Key = nil
	element.KeyRef = &protocol.ValueSelector{Kind: "argument", Index: 1}
	p.Expected = &protocol.ValueSelector{Kind: "argument", Index: 2}
	p.ExpectedFeature = "value.string"
	if ok, err := Compare(&p, args, Value{}); err != nil || !ok {
		t.Fatal(ok, err)
	}
	obs := ClassObservation{"c", "actual", "TRUE", "a known sample"}
	if _, err := MatchClass("c", "feasible", obs); err == nil {
		t.Fatal("actual does not establish feasible")
	}
	if _, err := MatchClass("other", "actual", obs); err == nil {
		t.Fatal("a different class was accepted")
	}
}
