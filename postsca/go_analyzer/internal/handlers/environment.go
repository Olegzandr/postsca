package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"math/big"
	"slices"
	"strconv"
	"strings"

	"example.org/postsca-go-analyzer/internal/exactjson"
	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
	"example.org/postsca-go-analyzer/internal/values"
)

type Environment struct{}

func (Environment) Capabilities() []protocol.Capability { return protocol.EnvironmentCapabilities() }

// Source values are JSON. Go build tags enter this representation from the
// runner as a native string slice; their order and content are preserved.
func jsonBuildValue(v any) any {
	tags, isTags := v.([]string)
	if !isTags {
		return v
	}
	out := make([]any, len(tags))
	for i, tag := range tags {
		out[i] = tag
	}
	return out
}

func subfield(raw any, path []string) (any, bool) {
	for _, key := range path {
		object, ok := raw.(map[string]any)
		if !ok {
			return nil, false
		}
		raw, ok = object[key]
		if !ok {
			return nil, false
		}
	}
	return raw, true
}

type observedSetting struct {
	value        any
	hasValue     bool
	refs         []protocol.ObservationRef
	build        []string
	code, reason string
}

func lookupSetting(session *program.Session, root string, path []string) observedSetting {
	var s observedSetting
	name := root + "." + strings.Join(path, ".")
	var incomplete, conflict bool
	add := func(v any) {
		if s.hasValue {
			conflict = conflict || !exactjson.Equal(s.value, v)
			return
		}
		s.hasValue, s.value = true, v
	}
	if root == "build" {
		if v, ok := session.BuildParameters[path[0]]; ok {
			s.build = []string{path[0]}
			if raw, found := subfield(jsonBuildValue(v), path[1:]); found {
				add(raw)
			} else {
				incomplete = true
			}
		}
	}
	d := session.TargetContext
	var unlinked []protocol.ObservationRef
	if d != nil {
		for _, v := range d.Values {
			if v.Root != root || len(path) < len(v.Path) || !slices.Equal(v.Path, path[:len(v.Path)]) {
				continue
			}
			ref := protocol.ObservationRef{SHA256: d.SHA256, Pointer: v.Pointer}
			if !v.Eligible {
				unlinked = append(unlinked, ref)
				continue
			}
			s.refs = append(s.refs, ref)
			if raw, found := subfield(v.Value, path[len(v.Path):]); found {
				add(raw)
			} else {
				incomplete = true
			}
		}
		// A complete parent object and a separate member declaration must agree.
		// Partial member records alone cannot establish the whole collection.
		if s.hasValue {
			for _, v := range d.Values {
				if v.Root != root || !v.Eligible || len(v.Path) <= len(path) || !slices.Equal(path, v.Path[:len(path)]) {
					continue
				}
				s.refs = append(s.refs, protocol.ObservationRef{SHA256: d.SHA256, Pointer: v.Pointer})
				member, found := subfield(s.value, v.Path[len(path):])
				conflict = conflict || !found || !exactjson.Equal(v.Value, member)
			}
		}
	}
	switch {
	case conflict || (incomplete && s.hasValue):
		s.code, s.reason = "environment_conflict", "The applicable records disagree about "+name
	case !s.hasValue:
		s.code, s.reason = "environment_missing", "No value is established for "+name+" within the selected target scope"
		if len(unlinked) != 0 {
			s.refs = append(s.refs, unlinked...)
			s.reason += "; the analyzer-host record lacks a verified target link"
		}
	}
	return s
}

// Convert finite observed JSON values to the same comparison model as the
// property handler. A bounded integer expansion prevents exponent-sized allocations.
func settingValue(raw any) values.Value {
	switch x := raw.(type) {
	case string:
		return values.Value{Kind: "string", String: x}
	case bool:
		return values.Value{Kind: "bool", Bool: x}
	case json.Number:
		k, _ := exactjson.ScalarKey(x)
		n, ok := k.(exactjson.Number)
		if ok {
			shift, err := strconv.Atoi(n.Exponent)
			if err == nil && shift >= 0 && shift <= 65536-len(n.Coefficient) {
				integer, valid := new(big.Int).SetString(n.Coefficient+strings.Repeat("0", shift), 10)
				if valid {
					return values.Value{Kind: "int", Int: integer}
				}
			}
		}
		return values.Unknown("The observed number is fractional or exceeds the 65536-digit integer comparison bound")
	case []any:
		v := values.Value{Kind: "array", Items: make([]values.Value, len(x))}
		for i, elem := range x {
			if s, ok := elem.(string); ok {
				v.Items[i] = values.Value{Kind: "string", String: s}
			}
		}
		return v
	case map[string]any:
		v := values.Value{Kind: "map", Entries: make(map[values.Key]values.Value, len(x))}
		for key := range x {
			v.Entries[values.Key{Kind: "string", Text: key}] = values.Value{}
		}
		return v
	}
	return values.Unknown("The selected JSON property has no established catalog feature for this value")
}

func (Environment) Check(_ context.Context, session *program.Session, req protocol.ConditionRequest) protocol.ConditionResponse {
	p := req.Condition.Environment
	left := lookupSetting(session, p.Root, p.Path)
	reply := protocol.Result(req, "UNKNOWN", left.code, left.reason)
	reply.Basis.Observations, reply.Basis.BuildParameters = left.refs, left.build
	var ok bool
	var err error
	if len(p.ExpectedPath) != 0 {
		right := lookupSetting(session, p.Root, p.ExpectedPath)
		for _, ref := range right.refs {
			if !slices.Contains(reply.Basis.Observations, ref) {
				reply.Basis.Observations = append(reply.Basis.Observations, ref)
			}
		}
		for _, key := range right.build {
			if !slices.Contains(reply.Basis.BuildParameters, key) {
				reply.Basis.BuildParameters = append(reply.Basis.BuildParameters, key)
			}
		}
		if left.reason != "" {
			return reply
		}
		if right.reason != "" {
			reply.Basis.Code, reply.Basis.Reason = right.code, right.reason
			return reply
		}
		ok, err = values.CompareFeatures(settingValue(left.value), p.Feature, p.Operator, settingValue(right.value), p.ExpectedFeature)
	} else {
		if left.reason != "" {
			return reply
		}
		ok, err = values.CompareLiteral(p.Feature, p.Operator, settingValue(left.value), p.Literal)
	}
	if err != nil {
		reply.Basis.Code, reply.Basis.Reason = "environment_value_unknown", err.Error()
		return reply
	}
	reply.Status = "FALSE"
	if ok {
		reply.Status = "TRUE"
	}
	reply.Basis.Code = "environment_value_known"
	reply.Basis.Reason = fmt.Sprintf("For the selected target configuration, %s.%s (%s %s) evaluates to %s", p.Root, strings.Join(p.Path, "."), p.Feature, p.Operator, reply.Status)
	return reply
}
