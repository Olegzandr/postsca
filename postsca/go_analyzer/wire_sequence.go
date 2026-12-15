package main

import "example.org/postsca-go-analyzer/internal/protocol"

func projectSequence(p wireObject, bindings, comps map[string]wireObject) (*protocol.SequenceCheck, bool) {
	endpoints := wireItems(p["events"])
	contextID := wireText(p["context"])
	root := wireMap(bindings[contextID]["selector"])
	if len(endpoints) != 2 || root["kind"] != "root_context" || root["name"] != "runtime" {
		return nil, false
	}
	query := &protocol.SequenceCheck{Context: contextID, First: wireText(endpoints[0]), Second: wireText(endpoints[1]),
		Relation: wireText(p["relation"]), Operations: make(map[string]protocol.Binding)}
	events := endpoints
	stream := wireMap(p["stream"])
	if query.Relation == "immediately_precedes" {
		if stream["context"] != contextID {
			return nil, false
		}
		events = wireItems(stream["events"])
		intermediate := wireMap(stream["intermediate"])
		query.Mode = wireText(intermediate["mode"])
		selected := events
		if query.Mode == "selected" {
			selected = wireItems(intermediate["events"])
		}
		for _, id := range selected {
			query.Intermediate = append(query.Intermediate, wireText(id))
		}
	} else if query.Relation != "precedes" || stream != nil {
		return nil, false
	}
	for _, item := range events {
		id := wireText(item)
		selector := wireMap(bindings[id]["selector"])
		if bindings[id]["kind"] != "event" || selector["kind"] != "event" {
			return nil, false
		}
		b, ok := wireSymbol(bindings[wireText(selector["of"])], comps)
		if !ok || protocol.GoSymbolForm(b.Symbol) == "" {
			return nil, false
		}
		query.Operations[id] = b
	}
	return query, true
}
