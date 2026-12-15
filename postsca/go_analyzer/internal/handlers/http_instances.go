package handlers

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
	"slices"
	"strings"
)

// HTTPInstanceSearch describes the exact finite execution slice walked, not
// the full set of deployments or an unbounded sequence of HTTP requests.
type HTTPInstanceSearch struct {
	Instances      []HTTPInstance
	SearchComplete bool
	StatesComplete bool
	Reasons        []HTTPInstanceReason
	Evidence       []protocol.Evidence
}
type HTTPInstanceReason struct {
	Code     string              `json:"code"`
	Reason   string              `json:"reason"`
	Evidence []protocol.Evidence `json:"evidence"`
}
type HTTPInstance struct {
	Scope     string                        `json:"scope"`
	Call      protocol.Evidence             `json:"call"`
	Chain     []protocol.Evidence           `json:"chain"`
	Seed      *protocol.HTTPExecutionSeed   `json:"seed"`
	Selection program.HTTPInstanceSelection `json:"-"`
}

func EnumerateHTTPInstances(ctx context.Context, session *program.Session, binding protocol.Binding, maxSteps, maxInstances int) HTTPInstanceSearch {
	out := HTTPInstanceSearch{Instances: []HTTPInstance{}, SearchComplete: true, StatesComplete: true, Reasons: []HTTPInstanceReason{}, Evidence: []protocol.Evidence{}}
	plans := [][]int{{}}
	seenPlans := map[string]bool{}
	seenInstances := map[string]bool{}
	used := 0
	incomplete := func(code, reason string, evidence []protocol.Evidence) {
		out.SearchComplete = false
		out.StatesComplete = false
		if evidence == nil {
			evidence = []protocol.Evidence{}
		}
		out.Reasons = append(out.Reasons, HTTPInstanceReason{code, reason, evidence})
	}
	for len(plans) > 0 {
		plan := plans[0]
		plans = plans[1:]
		key, _ := json.Marshal(plan)
		if seenPlans[string(key)] {
			continue
		}
		seenPlans[string(key)] = true
		if used >= maxSteps || len(out.Instances) >= maxInstances {
			incomplete("analysis_limit", "The finite evaluation or instance budget was exhausted before all queued route alternatives were walked", nil)
			break
		}
		m, main := newHTTPPath(ctx, session, binding)
		m.instanceMode = true
		m.enumerateAll = true
		m.captureLocal = true
		m.scope = "local_main"
		m.maxSteps = maxSteps - used
		m.maxInstances = maxInstances
		m.routePlan = slices.Clone(plan)
		if main != nil && m.blocked == "" {
			m.chain = append(m.chain, m.location(main, main.body.Pos(), "Selected main entry after package initialization"))
			out.Evidence = append(out.Evidence, m.chain[0])
			m.invoke(main, nil)
		}
		used += m.steps
		for index, hit := range m.hits {
			seed := m.decorateSeed(hit.seed, binding)
			raw, _ := json.Marshal(seed)
			sum := sha256.Sum256(raw)
			identity := hex.EncodeToString(sum[:])
			if seenInstances[identity] {
				continue
			}
			seenInstances[identity] = true
			if len(out.Instances) >= maxInstances {
				incomplete("instance_limit", "Additional discovered call instances exceed the requested limit", hit.chain)
				break
			}
			instance := HTTPInstance{Scope: hit.scope, Call: hit.chain[len(hit.chain)-1], Chain: slices.Clone(hit.chain), Selection: program.HTTPInstanceSelection{RoutePlan: slices.Clone(plan), HitIndex: index, MaxSteps: maxSteps}}
			if hit.scope == "admitted_request" {
				instance.Seed = seed
			}
			out.Instances = append(out.Instances, instance)
			for _, argument := range hit.arguments {
				if argument.kind == "unknown" {
					out.StatesComplete = false
					out.Reasons = append(out.Reasons, HTTPInstanceReason{"unknown_argument_domain", "The call occurrence is established, but an argument has no complete modeled value domain; state coverage is incomplete", []protocol.Evidence{instance.Call}})
					break
				}
			}
		}
		plans = append(plans, m.pendingPlans...)
		if m.blocked != "" {
			code := "unsupported_continuation"
			if strings.Contains(m.blocked, "exceeded") || strings.Contains(m.blocked, "limit") {
				code = "analysis_limit"
			}
			if strings.Contains(m.blocked, "branch") {
				code = "unresolved_branch"
			}
			incomplete(code, m.blocked, slices.Clone(m.chain))
		}
	}
	return out
}
