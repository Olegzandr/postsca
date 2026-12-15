package main

import (
	"context"
	"fmt"
	"slices"

	"example.org/postsca-go-analyzer/internal/joint"
	"example.org/postsca-go-analyzer/internal/protocol"
)

// A case is one positive method observation at a physical source location.
// Its ref addresses the evidence index in the original correlated response.
// It can only be resolved through the map of the session that produced it.
type observedCase struct {
	operation protocol.Binding
	receivers []string
	site      protocol.Evidence
}

func (s *wireSnapshot) recordCases(request wireObject, projected OperationRequest, reply OperationResponse) {
	op := projected.Condition.Binding
	if reply.Status != "TRUE" || reply.Basis.Code != "typed_call_present" ||
		projected.Condition.Kind != "operation" || projected.Condition.State != "present" ||
		protocol.GoSymbolForm(op.Symbol) == "go_function" {
		return
	}
	var receivers []string
	for _, item := range wireItems(request["bindings"]) {
		b := wireMap(item)
		sel := wireMap(b["selector"])
		if b["kind"] == "object" && sel["kind"] == "receiver" && sel["of"] == op.ID {
			receivers = append(receivers, wireText(b["id"]))
		}
	}
	for i, site := range reply.Basis.Evidence {
		if site.SHA256 != "" {
			ref := fmt.Sprintf("%s/%s/call/%d", s.id, projected.RequestID, i)
			s.cases[ref] = observedCase{op, receivers, site}
		}
	}
}

func sameCall(a, b protocol.Evidence) bool {
	return a.File == b.File && a.SHA256 == b.SHA256 && a.Line == b.Line && a.Column == b.Column
}

func (s *wireSnapshot) checkJoint(request wireObject) map[string]any {
	if s.httpJoint {
		for _, ref := range wireItems(request["cases"]) {
			if _, ok := s.httpCases[wireText(ref)]; ok {
				return s.checkHTTPJoint(request)
			}
		}
	}
	invalid := func(message string) map[string]any {
		return wireResult(request, "ERROR", emptyWireBasis("invalid_request", message))
	}
	unsupported := func(message string) map[string]any {
		return wireResult(request, "UNKNOWN", emptyWireBasis("unsupported", message))
	}
	var selected []observedCase
	for _, id := range wireItems(request["cases"]) {
		c, ok := s.cases[wireText(id)]
		if !ok {
			return invalid(fmt.Sprintf("Case %q is not a recorded method observation in the open snapshot", id))
		}
		selected = append(selected, c)
	}
	if len(selected) != 2 || len(wireItems(request["external_refs"])) != 0 {
		return unsupported("The local path check supports a pair of snapshot cases without external inputs")
	}
	first, second := selected[0], selected[1]
	bindings := wireMap(request["bindings"])
	var pathRequired, receiverRequired bool
	for _, item := range wireItems(request["constraints"]) {
		rule := wireMap(item)
		switch rule["kind"] {
		case "same_path":
			// The contract already requires at least two distinct selected refs.
			pathRequired = true
		case "same_instance":
			names := wireItems(rule["bindings"])
			if len(names) != 2 || len(bindings) != 2 {
				return unsupported("The local receiver check requires exactly two receiver bindings")
			}
			a, b := wireText(names[0]), wireText(names[1])
			if !(slices.Contains(first.receivers, a) && slices.Contains(second.receivers, b) ||
				slices.Contains(first.receivers, b) && slices.Contains(second.receivers, a)) {
				return invalid("The receiver bindings do not refer to the two selected method observations")
			}
			// This reserved assignment asks whether one witness exists. Concrete
			// object IDs from a trace cannot be established by this local check.
			if bindings[a] != "shared_receiver" || bindings[b] != "shared_receiver" {
				return unsupported("The local check only resolves the symbolic shared_receiver assignment")
			}
			receiverRequired = true
		default:
			return unsupported(fmt.Sprintf("The local path check cannot establish constraint %q", rule["kind"]))
		}
	}
	if !pathRequired {
		return unsupported("The local checker requires a same_path constraint on the selected pair")
	}
	sharedCall := first.operation.ID == second.operation.ID
	if !receiverRequired && !(sharedCall && len(bindings) == 1 && bindings[first.operation.ID] == first.operation.ID) {
		return unsupported("The pair must bind one operation or explicitly require one receiver")
	}
	sites := []protocol.Evidence{first.site, second.site}
	if sharedCall {
		if first.operation != second.operation {
			return invalid("The shared operation ID designates different Go symbols in the selected cases")
		}
		if !sameCall(first.site, second.site) {
			return wireResult(request, "FALSE", protocol.Basis{Code: "different_calls",
				Reason: "The shared operation binding refers to distinct physical calls in this pair", Evidence: sites})
		}
	}
	status, basis := joint.Check(context.Background(), s.program, sites, receiverRequired)
	return wireResult(request, status, basis)
}
