package handlers

import (
	"context"
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"slices"
	"strconv"
	"strings"

	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
	"example.org/postsca-go-analyzer/internal/values"
)

type ObjectConfiguration struct{}

func (ObjectConfiguration) Capabilities() []protocol.Capability {
	return protocol.PropertyCapabilities("configuration.object_state", "configuration")
}

type objectFrame struct {
	propertyFunction
	vars  map[*types.Var]*objectCell
	scope string
}

type objectPath struct {
	ctx     context.Context
	session *program.Session
	defs    map[*types.Func]propertyFunction
	target  *ast.CallExpr
	check   *protocol.PropertyCheck
	choices []bool
	index   int
	split   bool
	err     string
	proof   []protocol.Evidence
	active  map[*types.Func]bool
	calls   int
	result  *objectObservation
}

type objectObservation struct {
	value       bool
	id          string
	site        protocol.Evidence
	left, right values.Value
}

func (p *objectPath) stopped() bool { return p.err != "" || p.split || p.result != nil }

func (p *objectPath) location(f objectFrame, pos token.Pos, detail string) protocol.Evidence {
	ev, err := p.session.Evidence(f.pkg.Fset, pos, detail)
	if err != nil {
		p.err = err.Error()
		return protocol.Evidence{}
	}
	ev.Function = f.fn.FullName()
	return ev
}

func (p *objectPath) note(f objectFrame, pos token.Pos, detail string) {
	ev := p.location(f, pos, detail)
	if ev.File != "" {
		p.proof = append(p.proof, ev)
	}
}

func (p *objectPath) label(f objectFrame, pos token.Pos) string {
	point := f.pkg.Fset.PositionFor(pos, false)
	return fmt.Sprintf("%s/%s:%d:%d", f.scope, f.fn.FullName(), point.Line, point.Column)
}

func (ObjectConfiguration) Check(ctx context.Context, s *program.Session, req protocol.ConditionRequest) protocol.ConditionResponse {
	unknown := func(reason string, proof []protocol.Evidence) protocol.ConditionResponse {
		return protocol.Result(req, "UNKNOWN", "configuration_state_unknown", reason, proof...)
	}
	roots, closure, err := s.Load(ctx)
	if err != nil {
		return protocol.Result(req, "ERROR", "snapshot_unavailable", err.Error())
	}
	binding := req.Condition.Binding
	sym := resolveOperationSymbol(closure[binding.Package], binding)
	if sym.fn == nil || sym.specialized || sym.openAlias {
		return unknown("No exact supported receiver method declaration for the selected configuration point", nil)
	}
	owner, why := sym.declaringPackage(closure, binding.Module)
	if why != "" || !owner.Module.Main {
		return unknown("Generic configuration follows declarations in the selected application module", nil)
	}
	defs := propertyFunctions(closure)
	main, ok := propertyMain(roots, defs)
	caller, site, unique := uniquePropertyCall(roots, sym.fn.Origin())
	if !ok || !unique || caller.fn != main.fn {
		return unknown("Configuration needs one typed direct use in the selected main and an unambiguous receiver", nil)
	}
	queue := [][]bool{nil}
	var observations []objectObservation
	var proof []protocol.Evidence
	var unresolved string
	seen := map[protocol.Evidence]bool{}
	for attempts := 0; len(queue) > 0; attempts++ {
		if attempts >= 31 {
			unresolved = "Too many conditional paths to resolve the same receiver state"
			break
		}
		choices := queue[len(queue)-1]
		queue = queue[:len(queue)-1]
		p := objectPath{ctx: ctx, session: s, defs: defs, target: site, check: req.Condition.Property,
			choices: choices, active: map[*types.Func]bool{}}
		p.execute(objectFrame{propertyFunction: main, vars: map[*types.Var]*objectCell{}, scope: "entry"}, main.decl.Body.List)
		if p.split {
			queue = append(queue, append(slices.Clone(choices), false), append(slices.Clone(choices), true))
			continue
		}
		if p.err == "" && p.result == nil {
			continue // This path ended without reaching the selected configuration point.
		}
		for _, ev := range p.proof {
			if !seen[ev] {
				proof = append(proof, ev)
				seen[ev] = true
			}
		}
		if p.err != "" {
			if !s.SearchRepositorySettings {
				return unknown(p.err, proof)
			}
			unresolved = p.err
			continue
		}
		if p.result != nil {
			observations = append(observations, *p.result)
		}
	}
	if len(observations) == 0 {
		if unresolved != "" {
			return unknown(unresolved, proof)
		}
		return unknown("No modeled path reaches the selected use", proof)
	}
	first := observations[0]
	if s.SearchRepositorySettings {
		for _, other := range observations[1:] {
			if !values.EqualFeatures(first.left, other.left) || !values.EqualFeatures(first.right, other.right) {
				return protocol.Result(req, "UNKNOWN", "configuration_state_conflict",
					"Reaching paths establish different values for the selected configuration comparison", proof...)
			}
		}
	}
	if unresolved != "" {
		return unknown(unresolved, proof)
	}
	for _, other := range observations[1:] {
		if other.value != first.value || other.id != first.id {
			return unknown("Reaching paths have different receiver identities or disagree about the selected comparison", proof)
		}
	}
	status := "FALSE"
	if first.value {
		status = "TRUE"
	}
	return protocol.Result(req, status, "configuration_state_known",
		fmt.Sprintf("Immediately before this use, the comparison is %s for receiver %s on every modeled path reaching the call", status, first.id),
		append([]protocol.Evidence{first.site}, proof...)...)
}

func settingName(s *protocol.ValueSelector) string {
	switch s.Kind {
	case "receiver":
		return "receiver"
	case "argument":
		return fmt.Sprintf("argument[%d]", s.Index)
	case "member":
		return settingName(s.Of) + "." + s.Name
	case "element":
		if s.KeyRef != nil {
			return settingName(s.Of) + "[" + settingName(s.KeyRef) + "]"
		}
		return fmt.Sprintf("%s[%v]", settingName(s.Of), s.Key)
	}
	return s.Kind
}

func settingText(v values.Value) string {
	switch v.Kind {
	case "bool":
		return strconv.FormatBool(v.Bool)
	case "int":
		return v.Int.String()
	case "string":
		return strconv.Quote(v.String)
	case "map":
		return fmt.Sprintf("map with %d entries", len(v.Entries))
	case "array", "slice":
		parts := make([]string, 0, len(v.Items))
		for _, item := range v.Items {
			parts = append(parts, settingText(item))
		}
		return "[" + strings.Join(parts, ", ") + "]"
	}
	return v.Kind
}

func (p *objectPath) observe(f objectFrame, call *ast.CallExpr, receiver *objectCell, state objectValue, args []objectValue) {
	if receiver == nil || p.check == nil {
		p.err = "The receiver identity or selected configuration property is unavailable"
		return
	}
	vals := make([]values.Value, len(args))
	for i, arg := range args {
		vals[i] = arg.snapshot()
	}
	object := state.snapshot()
	result, err := values.Compare(p.check, vals, object)
	if err != nil {
		p.note(f, call.Lparen, "Use of receiver "+receiver.id+" with unresolved "+settingName(p.check.Subject))
		p.err = err.Error()
		return
	}
	value, _ := values.Select(p.check.Subject, vals, object)
	detail := fmt.Sprintf("Use of receiver %s; %s = %s immediately before this call", receiver.id, settingName(p.check.Subject), settingText(value))
	ev := p.location(f, call.Lparen, detail)
	observation := &objectObservation{value: result, id: receiver.id, site: ev}
	if p.session.SearchRepositorySettings {
		observation.left, observation.right, err = values.PropertyOperands(p.check, vals, object)
		if err != nil {
			p.err = err.Error()
			return
		}
	}
	p.result = observation
}
