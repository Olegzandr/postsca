package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"go/constant"
	"go/types"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"example.org/postsca-go-analyzer/internal/exactjson"
	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
)

// Observe one identified call instance. Neither static presence nor the
// absence of a matching observation establishes an access decision.
type ObservedAuthorization struct{}

func (ObservedAuthorization) Capabilities() []protocol.Capability {
	return protocol.AuthorizationCapabilities()
}

func stringField(row map[string]any, key string) string {
	value, _ := row[key].(string)
	return value
}

func mapDecision(p *protocol.AuthorizationCheck, result any) string {
	key, ok := exactjson.ScalarKey(result)
	if !ok {
		return ""
	}
	includes := func(list []any) bool {
		return slices.ContainsFunc(list, func(v any) bool {
			other, valid := exactjson.ScalarKey(v)
			return valid && other == key
		})
	}
	if includes(p.Allowed) {
		return "allowed"
	}
	if includes(p.Denied) {
		return "denied"
	}
	return ""
}

// Permit native Go scalar results whose encoded JSON type and value are
// possible for the declared type. Unmapped values remain valid observations.
func compatibleDecisionValue(t types.Type, raw any, sizes types.Sizes) bool {
	b, ok := t.Underlying().(*types.Basic)
	if !ok {
		return false
	}
	switch {
	case b.Info()&types.IsString != 0:
		_, ok := raw.(string)
		return ok
	case b.Info()&types.IsBoolean != 0:
		_, ok := raw.(bool)
		return ok
	case b.Info()&types.IsInteger != 0:
		k, valid := exactjson.ScalarKey(raw)
		n, number := k.(exactjson.Number)
		if !valid || !number || sizes == nil {
			return false
		}
		shift, err := strconv.Atoi(n.Exponent)
		if err != nil || shift < 0 || shift > 20 || len(n.Coefficient) > 21 {
			return false
		}
		integer := n.Coefficient + strings.Repeat("0", shift)
		bits := int(sizes.Sizeof(t)) * 8
		if b.Info()&types.IsUnsigned != 0 {
			_, err = strconv.ParseUint(integer, 10, bits)
		} else {
			_, err = strconv.ParseInt(integer, 10, bits)
		}
		return err == nil
	}
	return false
}

func (ObservedAuthorization) Check(ctx context.Context, session *program.Session, req protocol.ConditionRequest) protocol.ConditionResponse {
	p := req.Condition.Authorization
	reply := protocol.Result(req, "UNKNOWN", "authorization_unresolved", "No target context is attached to the selected build")
	unresolved := func(reason string) protocol.ConditionResponse { reply.Basis.Reason = reason; return reply }
	d := session.TargetContext
	if d == nil {
		return reply
	}
	setting := lookupSetting(session, "runtime", p.ScopePath)
	reply.Basis.Observations = setting.refs
	if setting.reason != "" {
		return unresolved(setting.reason)
	}
	scope, _ := setting.value.(map[string]any)
	roles, _ := scope["roles"].(map[string]any)
	header, _ := scope["header"].(map[string]any)
	run, instance := stringField(scope, "run_id"), stringField(scope, "instance_id")
	who, resource := stringField(roles, "actor.untrusted"), stringField(header, "credential_resource")
	if run == "" || instance == "" || who == "" || resource == "" || stringField(header, "name") == "" {
		return unresolved("The selected runtime record must identify the run, check instance, role and header resource")
	}

	// Two records with the same run/instance identify the same concrete
	// event. Compare every field: a second target must not displace the first.
	var event map[string]any
	var unmatched []protocol.ObservationRef
	for _, v := range d.Values {
		if v.Root != "runtime" || !slices.Equal(v.Path, []string{"authorization", "decision"}) {
			continue
		}
		ref := protocol.ObservationRef{SHA256: d.SHA256, Pointer: v.Pointer}
		raw, ok := v.Value.(map[string]any)
		if !v.Eligible || v.Provenance["origin"] != "target" || !ok ||
			stringField(raw, "run_id") != run || stringField(raw, "instance_id") != instance {
			unmatched = append(unmatched, ref)
			continue
		}
		reply.Basis.Observations = append(reply.Basis.Observations, ref)
		if event != nil && !exactjson.Equal(event, raw) {
			return unresolved("Conflicting observations identify the same run and check instance")
		}
		event = raw
	}
	if event == nil {
		reply.Basis.Observations = append(reply.Basis.Observations, unmatched...)
		return unresolved("No target decision record identifies the selected run and check instance")
	}

	roots, closure, err := session.Load(ctx)
	if err != nil {
		return protocol.Result(req, "ERROR", "package_load_error", err.Error())
	}
	binding := req.Condition.Binding
	target := resolveOperationSymbol(closure[binding.Package], binding)
	if target.fn == nil || target.specialized || interfaceDispatch(target.fn) {
		return unresolved("The selected check has no unambiguous supported Go declaration")
	}
	owner, reason := target.declaringPackage(closure, binding.Module)
	if reason != "" {
		return unresolved(reason)
	}
	sig := target.fn.Signature()
	symbol := target.fn.Name()
	if recv := sig.Recv(); recv != nil {
		symbol = "(" + types.TypeString(recv.Type(), func(*types.Package) string { return "" }) + ")." + symbol
	}
	if stringField(event, "module") != binding.Module || stringField(event, "package") != owner.PkgPath || stringField(event, "symbol") != symbol {
		return unresolved("The recorded runtime decision is for a different Go check declaration")
	}
	caller, site, unique := uniquePropertyCall(roots, target.fn.Origin())
	if !unique || sig.Variadic() || sig.TypeParams().Len() != 0 || len(site.Args) != sig.Params().Len() ||
		sig.RecvTypeParams().Len() != 0 {
		return unresolved("One direct, non-generic, non-variadic Go call with ordinary argument slots is required")
	}
	location, err := session.Evidence(caller.pkg.Fset, site.Lparen, "Direct access-check call identified by the recorder and the typed Go snapshot")
	if err != nil {
		return protocol.Result(req, "ERROR", "source_snapshot_missing", err.Error())
	}
	location.Function = caller.fn.FullName()
	rel, err := filepath.Rel(caller.pkg.Module.Dir, location.File)
	if err != nil || caller.pkg.Fset.PositionFor(site.Lparen, false) != caller.pkg.Fset.PositionFor(site.Lparen, true) ||
		stringField(event, "file") != filepath.ToSlash(rel) || stringField(event, "source_sha256") != location.SHA256 ||
		!exactjson.Equal(event["line"], json.Number(strconv.Itoa(location.Line))) {
		return unresolved("The recorded physical call file, line or source hash differs from the typed call site")
	}
	reply.Basis.Evidence = []protocol.Evidence{location}
	args, _ := event["arguments"].([]any)
	results, _ := event["results"].([]any)
	if len(args) != sig.Params().Len() || len(results) != sig.Results().Len() || p.Result < 0 || p.Result >= len(results) {
		return unresolved("The recorded arguments or result slot do not correspond to the selected Go signature")
	}
	for _, role := range []struct {
		slot        int
		name, value string
	}{
		{p.Principal, "principal", who}, {p.Resource, "resource", resource}, {p.Action, "action", p.ExpectedAction},
	} {
		if role.slot < 0 || role.slot >= len(args) || !compatibleDecisionValue(sig.Params().At(role.slot).Type(), args[role.slot], caller.pkg.TypesSizes) {
			return unresolved("The selected " + role.name + " argument lacks a compatible recorded value")
		}
		actual, ok := args[role.slot].(string)
		if !ok || role.value != actual {
			return unresolved("The recorded " + role.name + " argument differs from the requested scope")
		}
		if c := caller.pkg.TypesInfo.Types[site.Args[role.slot]].Value; c != nil &&
			(c.Kind() != constant.String || constant.StringVal(c) != actual) {
			return unresolved("The recorded " + role.name + " argument disagrees with the Go constant at the call site")
		}
	}
	result := results[p.Result]
	if !compatibleDecisionValue(sig.Results().At(p.Result).Type(), result, caller.pkg.TypesSizes) {
		return unresolved("The observed result is missing or outside the supported scalar Go return type")
	}
	token, err := json.Marshal(result)
	if err != nil {
		return unresolved("The observed result cannot be represented as a JSON scalar")
	}
	mapped := mapDecision(p, result)
	reply.Basis.Decision = &protocol.ObservedDecision{RunID: run, InstanceID: instance, Principal: who, Resource: resource,
		Action: p.ExpectedAction, Requested: p.Requested, ResultJSON: string(token), Mapped: mapped}
	if mapped == "" {
		return unresolved("The recorded result is outside the profile's allowed and denied sets")
	}
	reply.Status = "FALSE"
	if mapped == p.Requested {
		reply.Status = "TRUE"
	}
	reply.Basis.Code = "authorization_observed"
	reply.Basis.Reason = fmt.Sprintf("Run %q, instance %q: the recorded arguments at the selected call match principal %q, resource %q and action %q; result %s maps to %s",
		run, instance, who, resource, p.ExpectedAction, token, mapped)
	return reply
}
