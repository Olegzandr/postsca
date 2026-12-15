package main

import "example.org/postsca-go-analyzer/internal/protocol"

func projectProtection(p wireObject, bindings, comps map[string]wireObject, related []any) (*protocol.ProtectionCheck, bool) {
	if len(related) != 1 {
		return nil, false
	}
	row := wireMap(related[0])
	prop := wireMap(row["parameters"])
	pred := wireMap(p["predicate"])
	if row["kind"] != "data_property" || row["id"] != p["input_property"] || prop["interpretation"] != "actual" ||
		prop["feature"] != "value.string" || (prop["operator"] != "eq" && prop["operator"] != "in") ||
		p["mechanism"] != "input.rejection" || p["protected_operation"] != p["at"] || p["at"] != prop["at"] || p["at"] == p["check"] ||
		len(wireItems(p["protects"])) != 1 || wireItems(p["protects"])[0] != prop["subject"] ||
		pred["feature"] != "value.boolean" || (pred["operator"] != "eq" && pred["operator"] != "ne") {
		return nil, false
	}
	expected, ok := wireMap(pred["expected"])["literal"].(bool)
	property, lit := wireMap(prop["expected"])["literal"]
	if !ok || !lit {
		return nil, false
	}
	point := func(key any) wireObject { return wireMap(bindings[wireText(key)]["selector"]) }
	sel, arg, res := point(p["subject"]), point(prop["subject"]), point(pred["binding"])
	if sel["kind"] != "argument" || sel["of"] != p["check"] || arg["kind"] != "argument" || arg["of"] != p["at"] ||
		res["kind"] != "result" || res["of"] != p["check"] {
		return nil, false
	}
	guard, ok := wireSymbol(bindings[wireText(p["check"])], comps)
	target, targetOK := wireSymbol(bindings[wireText(p["at"])], comps)
	form := protocol.GoSymbolForm(target.Symbol)
	if !ok || !targetOK || (form != "go_function" && form != "go_pointer_method") || protocol.GoSymbolForm(guard.Symbol) != form {
		return nil, false
	}
	reject, _ := p["reject_when"].(bool)
	return &protocol.ProtectionCheck{Guard: guard, GuardArg: argumentIndex(sel["index"]), ProtectedArg: argumentIndex(arg["index"]),
		Result: argumentIndex(res["index"]), Predicate: wireText(pred["operator"]), Expected: expected, RejectWhen: reject,
		PropertyOperator: wireText(prop["operator"]), PropertyLiteral: property, Hypothesis: wireMap(row["support"])["basis"] == "hypothesis"}, true
}
