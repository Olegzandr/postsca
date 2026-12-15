package handlers

import (
	"encoding/json"
	"go/token"
	"go/types"
	"slices"
	"testing"

	"example.org/postsca-go-analyzer/internal/protocol"
)

func TestFiniteRejectionChecksNativeChain(t *testing.T) {
	variable := func(kind types.BasicKind) *types.Var { return types.NewVar(token.NoPos, nil, "", types.Typ[kind]) }
	site := func(name string, line int, returns ...*types.Var) guardSite {
		sig := types.NewSignatureType(nil, nil, nil, types.NewTuple(variable(types.String)), types.NewTuple(returns...), false)
		return guardSite{binding: protocol.Binding{Symbol: name, Module: "demo", Package: "demo"}, sig: sig, file: "card.go",
			evidence: protocol.Evidence{SHA256: "parsed", Line: line}}
	}
	guard, target := site("Accept", 5, variable(types.Bool)), site("Append", 10)
	branch := protocol.Evidence{SHA256: "parsed", Line: 7}
	p := &protocol.ProtectionCheck{Predicate: "eq", Expected: true, PropertyOperator: "eq", PropertyLiteral: "amber"}
	scope := &protocol.ProtectionScope{Run: "batch"}
	label := "amber"
	steps := 2
	no := false
	check := nativeGuardEvent{Step: 1, Kind: "check", Module: "demo", Package: "demo", File: "card.go", Symbol: "Accept",
		SourceSHA: "parsed", Object: "board", Line: 5, Arguments: []*string{&label}, Results: []*bool{&no}}
	rejected := nativeGuardEvent{Step: 2, Kind: "reject", Object: "board", File: "card.go", Line: 7, SourceSHA: "parsed"}
	reached := nativeGuardEvent{Step: 2, Kind: "operation", Object: "board", Module: "demo", Package: "demo", File: "card.go",
		Line: 10, SourceSHA: "parsed", Symbol: "Append", Arguments: []*string{&label}}
	test := func(name, want string, arm *protocol.Evidence, events ...nativeGuardEvent) {
		t.Helper()
		c := nativeGuardCase{Run: "batch", Instance: "example", Object: "board", Input: &label, Completed: true, EventCount: &steps, Events: slices.Clone(events)}
		_, got, why := inspectGuardCase(c, scope, "board", p, guard, target, arm)
		if got != want || why == "" {
			t.Errorf("%s: got %s (%s), want %s", name, got, why, want)
		}
	}
	test("explicit ordinal even when rows are shuffled", "TRUE", &branch, rejected, check)
	test("one input rejected without typed causal link", "UNKNOWN", nil, check, rejected)
	test("observed reserved label passed to recorded operation", "FALSE", nil, check, reached)
	test("contradictory native record and typed return", "UNKNOWN", &branch, check, reached)
	absent := check
	if err := json.Unmarshal([]byte(`{"results":[null]}`), &absent); err != nil {
		t.Fatal(err)
	}
	test("missing result is not a false Go boolean", "UNKNOWN", &branch, absent, rejected)
	other := reached
	other.Object = "other"
	test("other object", "UNKNOWN", nil, check, other)
	stale := check
	stale.SourceSHA = "other bytes"
	test("stale call site", "UNKNOWN", &branch, stale, rejected)
}
