package handlers

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"slices"

	"example.org/postsca-go-analyzer/internal/exactjson"
	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
	"example.org/postsca-go-analyzer/internal/values"
)

type ObservedProtection struct{}

func (ObservedProtection) Capabilities() []protocol.Capability {
	return protocol.ProtectionCapabilities()
}

type nativeGuardEvent struct {
	Step                                int
	Kind, File, Symbol, Module, Package string
	SourceSHA                           string `json:"source_sha256"`
	Object                              string `json:"object_id"`
	Line                                int
	Arguments                           []*string
	Results                             []*bool
}

type nativeGuardCase struct {
	Run        string `json:"run_id"`
	Instance   string `json:"instance_id"`
	Object     string `json:"object_id"`
	Input      *string
	Completed  bool
	EventCount *int `json:"event_count"`
	Events     []nativeGuardEvent
}

func guardProperty(p *protocol.ProtectionCheck, label string) bool {
	// Projection accepts only an actual string with an eq/in literal. The
	// normal catalog and wire validators already checked the operand's type.
	yes, err := values.CompareLiteral("value.string", p.PropertyOperator, values.Value{Kind: "string", String: label}, p.PropertyLiteral)
	return err == nil && yes
}

func guardLocation(e nativeGuardEvent, s guardSite, point protocol.Evidence) bool {
	return e.File == s.file && e.Line == point.Line && e.SourceSHA == point.SHA256
}

func guardCallMatches(e nativeGuardEvent, s guardSite) bool {
	return guardLocation(e, s, s.evidence) && e.Symbol == s.binding.Symbol && e.Module == s.binding.Module &&
		e.Package == s.binding.Package && len(e.Arguments) == s.sig.Params().Len()
}

// Inspect only a supplied case. An observed operation on an excluded label
// refutes blocking for that invocation. Establishing rejection additionally
// needs a complete window and a typed causal link to the returning branch.
func inspectGuardCase(c nativeGuardCase, scope *protocol.ProtectionScope, object string,
	p *protocol.ProtectionCheck, guard, target guardSite, rejection *protocol.Evidence) (protocol.ProtectionCase, string, string) {
	result := protocol.ProtectionCase{Instance: c.Instance, Object: c.Object}
	if c.Input == nil || c.Instance == "" || c.Run != scope.Run || c.Object != object {
		return result, "UNKNOWN", "The native trial lacks a matching run, instance, object or input"
	}
	result.Input = *c.Input
	if !c.Completed || c.EventCount == nil || *c.EventCount != len(c.Events) || c.Events == nil {
		return result, "UNKNOWN", "The native observation window is incomplete"
	}
	slices.SortFunc(c.Events, func(a, b nativeGuardEvent) int { return cmp.Compare(a.Step, b.Step) })
	for i, e := range c.Events {
		if e.Step != i+1 || e.Object != object {
			return result, "UNKNOWN", "The event order or observed object is inconsistent"
		}
		switch e.Kind {
		case "check":
			if result.CheckStep != 0 || !guardCallMatches(e, guard) || len(e.Results) != guard.sig.Results().Len() ||
				e.Arguments[p.GuardArg] == nil || e.Results[p.Result] == nil {
				return result, "UNKNOWN", "The recorded check declaration, result slots or physical site do not match"
			}
			label, outcome := *e.Arguments[p.GuardArg], *e.Results[p.Result]
			pred := outcome == p.Expected
			if p.Predicate == "ne" {
				pred = !pred
			}
			result.Checked, result.Outcome, result.Predicate = &label, &outcome, &pred
			result.CheckStep = e.Step
		case "operation":
			if result.Operation != nil || !guardCallMatches(e, target) || e.Arguments[p.ProtectedArg] == nil {
				return result, "UNKNOWN", "A recorded operation does not match the selected call and instance"
			}
			result.Operation = e.Arguments[p.ProtectedArg]
			result.OperationStep = e.Step
		case "reject":
			if result.Rejected {
				return result, "UNKNOWN", "Ambiguous rejecting events in the trial"
			}
			result.Rejected = true
			result.RejectStep = e.Step
			if rejection != nil && !guardLocation(e, guard, *rejection) {
				return result, "UNKNOWN", "The rejection event is outside the verified returning branch"
			}
		default:
			return result, "UNKNOWN", "An event has unsupported semantics in this finite observation"
		}
	}
	if rejection != nil && (result.CheckStep != 1 || len(c.Events) != 2 || result.Checked == nil ||
		*result.Checked != result.Input || result.Rejected != (*result.Predicate == p.RejectWhen) ||
		result.Rejected == (result.Operation != nil) || (result.Operation != nil && *result.Operation != result.Input)) {
		return result, "UNKNOWN", "The recorded order, values or branch contradict the typed straight-line caller"
	}
	if result.Operation != nil && guardProperty(p, *result.Operation) {
		return result, "FALSE", "The selected operation actually consumed a value satisfying the profile property in this recorded instance"
	}
	if rejection == nil || result.Checked == nil || *result.Checked != result.Input {
		return result, "UNKNOWN", "The same input and typed rejecting branch are not established for this trial"
	}
	if result.Rejected {
		if result.RejectStep <= result.CheckStep || *result.Predicate != p.RejectWhen || result.Operation != nil {
			return result, "UNKNOWN", "The observed branch or operation contradicts the predicate and return"
		}
		return result, "TRUE", "Observed predicate value selected the returning branch before the operation"
	}
	if result.Operation == nil || *result.Operation != result.Input || *result.Predicate == p.RejectWhen || guardProperty(p, result.Input) {
		return result, "UNKNOWN", "No verified outcome for the declared input and state"
	}
	return result, "TRUE", "Observed unchanged nonmatching input in the protected operation"
}

func (ObservedProtection) Check(ctx context.Context, s *program.Session, req protocol.ConditionRequest) protocol.ConditionResponse {
	reply := protocol.Result(req, "UNKNOWN", "protection_unresolved", "The finite native rejection suite is missing")
	unresolved := func(reason string) protocol.ConditionResponse { reply.Basis.Reason = reason; return reply }
	p := req.Condition.Protection
	if p.Hypothesis {
		return unresolved("The referenced input_property has hypothetical support in the profile")
	}
	d := s.TargetContext
	if d == nil {
		return reply
	}
	var scopeRow map[string]any
	for _, v := range d.Values {
		if v.Root != "runtime" || !slices.Equal(v.Path, []string{"protection", "scope"}) || !v.Eligible || v.Provenance["origin"] != "target" {
			continue
		}
		reply.Basis.Observations = append(reply.Basis.Observations, protocol.ObservationRef{SHA256: d.SHA256, Pointer: v.Pointer})
		m, ok := v.Value.(map[string]any)
		if !ok || (scopeRow != nil && !exactjson.Equal(scopeRow, m)) {
			return unresolved("Conflicting or malformed finite suite declarations")
		}
		scopeRow = m
	}
	if scopeRow == nil {
		return reply
	}
	domain, ok := scopeRow["inputs"].([]any)
	scope := &protocol.ProtectionScope{ID: stringField(scopeRow, "scope_id"), Run: stringField(scopeRow, "run_id"), Domain: []string{},
		Observed: []string{}, Blocked: []string{}, Reached: []string{}, Cases: []protocol.ProtectionCase{}}
	object := stringField(scopeRow, "object_id")
	if !ok || len(domain) == 0 || scope.Run == "" || scope.ID == "" || object == "" {
		return unresolved("No explicit finite input, run and object scope")
	}
	inputs := map[string]bool{}
	for _, value := range domain {
		text, ok := value.(string)
		if !ok || inputs[text] {
			return unresolved("The finite domain must contain distinct string inputs")
		}
		inputs[text] = true
		scope.Domain = append(scope.Domain, text)
	}
	reply.Basis.Protection = scope
	roots, closure, err := s.Load(ctx)
	if err != nil {
		return unresolved(err.Error())
	}
	guard, err := resolveGuardSite(s, roots, closure, p.Guard, p.GuardArg)
	if err != nil {
		return unresolved(err.Error())
	}
	target, err := resolveGuardSite(s, roots, closure, req.Condition.Binding, p.ProtectedArg)
	if err != nil {
		return unresolved(err.Error())
	}
	if guard.caller.fn != target.caller.fn || guard.call == target.call || p.Result < 0 || p.Result >= guard.sig.Results().Len() {
		return unresolved("Two distinct co-scoped calls and a valid result slot are required")
	}
	if !compatibleDecisionValue(guard.sig.Results().At(p.Result).Type(), false, guard.caller.pkg.TypesSizes) {
		return unresolved("The selected predicate result must have boolean type")
	}
	reply.Basis.Evidence = []protocol.Evidence{guard.evidence, target.evidence}
	var rejection *protocol.Evidence
	if marker, ok := rejectingArm(guard, target, p); ok {
		location, err := s.Evidence(guard.caller.pkg.Fset, marker.Lparen, "Marker in the rejecting branch immediately followed by return")
		if err != nil {
			return unresolved(err.Error())
		}
		location.Function = guard.caller.fn.FullName()
		rejection = &location
		reply.Basis.Evidence = append(reply.Basis.Evidence, location)
	}
	cases := map[string]any{}
	var ordered []string
	for _, v := range d.Values {
		if v.Root != "runtime" || !slices.Equal(v.Path, []string{"protection", "trial"}) || !v.Eligible || v.Provenance["origin"] != "target" {
			continue
		}
		m, ok := v.Value.(map[string]any)
		if !ok || stringField(m, "scope_id") != scope.ID || stringField(m, "run_id") != scope.Run {
			continue
		}
		reply.Basis.Observations = append(reply.Basis.Observations, protocol.ObservationRef{SHA256: d.SHA256, Pointer: v.Pointer})
		id := stringField(m, "instance_id")
		if previous, found := cases[id]; found {
			if !exactjson.Equal(previous, m) {
				return unresolved("Conflicting native records for the same trial instance")
			}
			continue
		}
		cases[id] = m
		ordered = append(ordered, id)
	}
	slices.Sort(ordered)
	covered := map[string]bool{}
	problem := ""
	dangerous := false
	for _, id := range ordered {
		raw, err := json.Marshal(cases[id])
		var c nativeGuardCase
		if err != nil || json.Unmarshal(raw, &c) != nil || c.Instance == "" || c.Object == "" || c.Input == nil || !inputs[*c.Input] {
			problem = "A trial has an invalid record or lies outside the declared finite domain"
			continue
		}
		row, status, why := inspectGuardCase(c, scope, object, p, guard, target, rejection)
		scope.Cases = append(scope.Cases, row)
		scope.Observed = append(scope.Observed, row.Instance)
		switch status {
		case "FALSE":
			scope.Reached = append(scope.Reached, row.Instance)
		case "TRUE":
			covered[row.Input] = true
			if guardProperty(p, row.Input) && row.Rejected {
				dangerous = true
				scope.Blocked = append(scope.Blocked, row.Instance)
			}
		default:
			if problem == "" {
				problem = why
			}
		}
	}
	if len(scope.Reached) > 0 {
		reply.Status, reply.Basis.Code = "FALSE", "protection_reached"
		reply.Basis.Reason = fmt.Sprintf("Finite suite %s, run %s: the recorded operation consumed a matching label in instance %s", scope.ID, scope.Run, scope.Reached[0])
		return reply
	}
	if problem != "" {
		return unresolved(problem)
	}
	if len(covered) != len(inputs) || !dangerous {
		return unresolved("The declared finite input domain or a matching rejected case lacks complete observations")
	}
	reply.Status, reply.Basis.Code = "TRUE", "protection_blocked"
	reply.Basis.Reason = fmt.Sprintf("All %d declared inputs in run %s are accounted for; each matching label took the typed returning branch before the selected operation", len(inputs), scope.Run)
	return reply
}
