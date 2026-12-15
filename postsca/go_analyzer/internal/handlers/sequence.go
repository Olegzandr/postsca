package handlers

import (
	"context"
	"errors"
	"fmt"
	"go/types"
	"maps"
	"slices"
	"strings"

	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
	"golang.org/x/tools/go/packages"
)

type EventSequence struct{}

var errUnsupportedEvent = errors.New("unsupported event declaration")

func (EventSequence) Capabilities() []protocol.Capability { return protocol.SequenceCapabilities() }

// An event denotes entry into the resolved declaration. Its code location is
// the declaration identifier, not the position of a caller chosen by guesswork.
func sequenceSymbol(s *program.Session, pkgs map[string]*packages.Package, b protocol.Binding) (string, protocol.Evidence, error) {
	target := resolveOperationSymbol(pkgs[b.Package], b)
	if target.fn == nil {
		return "", protocol.Evidence{}, fmt.Errorf("event %s does not resolve to one concrete Go declaration", b.Symbol)
	}
	if target.specialized || target.openAlias || interfaceDispatch(target.fn) {
		return "", protocol.Evidence{}, fmt.Errorf("%w: generic or interface dispatch for %s", errUnsupportedEvent, b.Symbol)
	}
	pkg, reason := target.declaringPackage(pkgs, b.Module)
	if reason != "" {
		return "", protocol.Evidence{}, fmt.Errorf("%w: %s", errUnsupportedEvent, reason)
	}
	sig := target.fn.Signature()
	if sig.TypeParams().Len() != 0 || sig.RecvTypeParams().Len() != 0 {
		return "", protocol.Evidence{}, fmt.Errorf("%w: generic event %s", errUnsupportedEvent, b.Symbol)
	}
	symbol := target.fn.Name()
	if r := sig.Recv(); r != nil {
		symbol = "(" + types.TypeString(r.Type(), func(*types.Package) string { return "" }) + ")." + symbol
	}
	kind := "go:" + pkg.PkgPath + "#" + symbol
	evidence, err := s.Evidence(pkg.Fset, target.fn.Pos(), "Declaration recorded as event kind "+kind)
	evidence.Function = target.fn.FullName()
	return kind, evidence, err
}

func (EventSequence) Check(ctx context.Context, s *program.Session, req protocol.ConditionRequest) protocol.ConditionResponse {
	t, p := s.RunTrace, req.Condition.Sequence
	if t == nil || t.Document == nil {
		return protocol.Result(req, "UNKNOWN", "sequence_trace_missing", "This check requires a native event trace for one identified runtime")
	}
	doc := t.Document
	if t.Expected.SourceID == "" || doc.SourceID != t.Expected.SourceID || doc.BuildID != t.BuildID || doc.TargetID != t.Expected.TargetID {
		return protocol.Result(req, "UNKNOWN", "trace_build_mismatch", "The event trace refers to a different target binary or source snapshot")
	}
	if !t.NativeEvents || doc.Provenance.Source != "postsca.go.events/v1" || doc.RunID == "" {
		return protocol.Result(req, "UNKNOWN", "sequence_trace_missing", "The native recording for these ordered event instances has not been verified")
	}
	g, err := buildEventGraph(doc)
	if err != nil {
		return protocol.Result(req, "UNKNOWN", "sequence_unresolved", err.Error())
	}
	_, pkgs, err := s.Load(ctx)
	if err != nil {
		return protocol.Result(req, "ERROR", "snapshot_unavailable", err.Error())
	}
	kinds := map[string]string{}
	reply := protocol.Result(req, "UNKNOWN", "sequence_unresolved", "The run contains no distinct observed pair matching both event bindings")
	for _, id := range slices.Sorted(maps.Keys(p.Operations)) {
		k, loc, err := sequenceSymbol(s, pkgs, p.Operations[id])
		if err != nil {
			if errors.Is(err, errUnsupportedEvent) {
				reply.Basis.Code = "unsupported"
			}
			reply.Basis.Reason = err.Error()
			return reply
		}
		kinds[id] = k
		reply.Basis.Evidence = append(reply.Basis.Evidence, loc)
	}
	intermediate := map[string]bool{}
	for _, id := range p.Intermediate {
		intermediate[kinds[id]] = true
	}
	observation := protocol.SequenceObservation{RunID: doc.RunID, ContextBinding: p.Context, FirstBinding: p.First, SecondBinding: p.Second,
		TraceSHA256: t.SHA256, RawSHA256: strings.TrimPrefix(doc.Provenance.Locator, "sha256:"), Pairs: []protocol.SequencePair{}}
	reply.Basis.Sequence = &observation
	var left, right []int
	// Stable presentation of independent alternatives regardless of JSON order.
	for _, id := range slices.Sorted(maps.Keys(g.events)) {
		i := g.events[id]
		if doc.Events[i].Kind == kinds[p.First] {
			left = append(left, i)
		}
		if doc.Events[i].Kind == kinds[p.Second] {
			right = append(right, i)
		}
	}
	if len(left)*len(right) > maxSequencePairs {
		reply.Basis.Reason = fmt.Sprintf("The recorded endpoint combinations exceed the per-check limit of %d", maxSequencePairs)
		return reply
	}
	anyTrue, anyUnknown := false, false
	for _, a := range left {
		for _, b := range right {
			if a == b {
				continue
			}
			pair := g.evaluatePair(a, b, p.Relation == "immediately_precedes", intermediate)
			observation.Pairs = append(observation.Pairs, pair)
			anyTrue = anyTrue || pair.Status == "TRUE"
			anyUnknown = anyUnknown || pair.Status == "UNKNOWN"
		}
	}
	switch {
	case anyTrue:
		reply.Status, reply.Basis.Code, reply.Basis.Reason = "TRUE", "sequence_observed_order", "At least one concrete pair in this recorded run satisfies the requested ordering"
	case anyUnknown:
		reply.Basis.Reason = "The observed pairs include unresolved object, stream, order or coverage constraints"
	case len(observation.Pairs) > 0:
		reply.Status, reply.Basis.Code, reply.Basis.Reason = "FALSE", "sequence_pair_refuted", "The recorded evidence refutes each enumerated pair; this conclusion is limited to those instances"
	}
	return reply
}
