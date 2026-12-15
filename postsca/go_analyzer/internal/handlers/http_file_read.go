package handlers

import (
	"context"
	"fmt"
	"go/ast"
	"slices"
	"strings"

	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
)

// Each replay starts at main with fresh interpreter state. A choice describes
// the return status of one invocation, never its bytes or their provenance.
type callOutcomeReplay struct {
	choices   []bool
	labels    []string
	evidence  []protocol.Evidence
	split     bool
	hasCipher bool
}

// ReadFile's public contract does not specify whether an empty result is nil.
// In the inspected os source, ReadFile delegates to readFileContents, which
// allocates data with make and only reslices or grows it before returning.
func (m *httpPath) nonNilReadSource(pkgPath string) (protocol.Evidence, bool) {
	const osSource = "85a4adcd383c9947d6133b65ccd01e95b68ce1d07b8474b7b7aad8ca9f3b8139"
	const ioutilSource = "166c114baec89fd662376a1f08682589e97f595023df450a9f17a42ae419af39"
	if pkgPath == "io/ioutil" {
		if _, ok := m.standardSource(pkgPath, "ReadFile", ioutilSource, ""); !ok {
			return protocol.Evidence{}, false
		}
	}
	return m.standardSource("os", "readFileContents", osSource, "Successful ReadFile returns a non-nil byte slice, including for an empty file")
}

func (m *httpPath) standardSource(pkgPath, symbol, digest, detail string) (protocol.Evidence, bool) {
	pkg := m.packages[pkgPath]
	if pkg == nil || pkg.Module != nil || pkg.Types == nil {
		return protocol.Evidence{}, false
	}
	obj := pkg.Types.Scope().Lookup(symbol)
	if obj == nil {
		return protocol.Evidence{}, false
	}
	ev, err := m.session.Evidence(pkg.Fset, obj.Pos(), detail)
	return ev, err == nil && ev.SHA256 == digest
}

func (r *callOutcomeReplay) next(success, failure string) (bool, bool) {
	index := len(r.labels)
	if index >= len(r.choices) {
		r.split = true
		return false, false
	}
	chosen := r.choices[index]
	if chosen {
		r.labels = append(r.labels, success)
	} else {
		r.labels = append(r.labels, failure)
	}
	return chosen, true
}

func fileOutcomeName(path httpValue) string {
	if path.kind == "text" && path.origin == "" {
		return fmt.Sprintf("%q", path.text)
	}
	return "<unresolved path>"
}

func (m *httpPath) writeFileOutcome(f *httpFrame, site *ast.CallExpr, path httpValue) httpValue {
	label := "WriteFile " + fileOutcomeName(path)
	if m.outcomes == nil {
		return m.stop(f.function, site.Lparen, label+" requires separate success and error paths")
	}
	success, replayed := m.outcomes.next(label+"=success", label+"=error")
	if !replayed {
		return m.stop(f.function, site.Lparen, label+" requires separate success and error paths")
	}
	errKind := "non_nil"
	if success {
		errKind = "nil"
	}
	detail := fmt.Sprintf("%s returned %s; no subsequent filesystem state inferred", label, errKind)
	point := m.location(f.function, site.Lparen, detail)
	m.outcomes.evidence = append(m.outcomes.evidence, point)
	return httpValue{kind: errKind, steps: []protocol.Evidence{point}}
}

func (m *httpPath) readFileOutcome(f *httpFrame, site *ast.CallExpr, pkgPath string, path httpValue) httpValue {
	r := m.outcomes
	name := fileOutcomeName(path)
	success, replayed := r.next(name+"=success", name+"=error")
	if !replayed {
		return m.stop(f.function, site.Lparen, "ReadFile "+name+" requires separate success and error paths")
	}
	outcome, errKind := "error", "non_nil"
	data := httpValue{kind: "unknown"}
	if success {
		outcome, errKind = "success", "nil"
		if ev, ok := m.nonNilReadSource(pkgPath); ok {
			data = httpValue{kind: "non_nil"}
			r.evidence = append(r.evidence, ev)
		}
	}
	label := name + "=" + outcome
	r.evidence = append(r.evidence, m.location(f.function, site.Lparen, "ReadFile "+label+"; contents and length unknown"))
	return httpValue{kind: "tuple", items: []httpValue{data, {kind: errKind}}}
}

// Require a path on every outcome since the filesystem of the deployment is
// unknown. Do not export a single-instance HTTP proof from different replays.
func checkCallOutcomePaths(ctx context.Context, session *program.Session, req protocol.ConditionRequest) (*httpPath, *protocol.ConditionResponse) {
	const maxReplays = 15
	plans := [][]bool{nil}
	allReached := true
	hasCipher := false
	var endings []string
	var evidence []protocol.Evidence
	for run := 0; len(plans) > 0 && run < maxReplays && ctx.Err() == nil; run++ {
		reads := &callOutcomeReplay{choices: plans[0]}
		plans = plans[1:]
		m := replayHTTPPath(ctx, session, req.Condition.Binding, false, reads)
		hasCipher = hasCipher || reads.hasCipher
		if !reads.split && run == 0 {
			return m, nil
		}
		if reads.split {
			for _, success := range []bool{true, false} {
				plans = append(plans, append(slices.Clone(reads.choices), success))
			}
			continue
		}
		evidence = append(evidence, reads.evidence...)
		var point protocol.Evidence
		outcome := m.blocked
		if m.hit != nil {
			evidence = append(evidence, m.hit.chain...)
			point = m.hit.chain[len(m.hit.chain)-1]
			outcome = "selected call reached"
		} else {
			allReached = false
			evidence = append(evidence, m.startupEvidence...)
			if len(m.chain) > 0 {
				evidence = append(evidence, m.chain...)
				point = m.chain[len(m.chain)-1]
			}
			if outcome == "" {
				outcome = "path ended without the selected call"
			}
		}
		ending := strings.Join(reads.labels, ", ") + ": " + outcome
		endings = append(endings, ending)
		if point.File != "" {
			point.Detail = ending
			evidence = append(evidence, point)
		}
	}
	if len(plans) > 0 {
		allReached = false
		endings = append(endings, "Call-outcome exploration interrupted or replay limit reached")
	}
	status, code := "UNKNOWN", "reachability_incomplete"
	if allReached {
		status, code = "TRUE", "reachable_across_file_outcomes"
		if hasCipher {
			code = "reachable_across_call_outcomes"
		}
	}
	result := protocol.Result(req, status, code, "Call outcomes: "+strings.Join(endings, "; "), evidence...)
	return nil, &result
}
