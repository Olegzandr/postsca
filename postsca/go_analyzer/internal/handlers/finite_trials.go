package handlers

import (
	"context"
	"fmt"
	"go/ast"
	"go/types"
	"path/filepath"
	"slices"
	"strings"

	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/types/typeutil"
)

type FiniteTrials struct{}

func (FiniteTrials) Capabilities() []protocol.Capability {
	var caps []protocol.Capability
	for _, extent := range []string{"influence", "choose"} {
		caps = append(caps, protocol.Capability{HandlerID: "data_control.finite_trials", Kind: "data_control", Extent: extent,
			Binding: protocol.CapabilityBinding{Symbol: protocol.SymbolSelector{Form: "go_function"}, At: "same_operation",
				Subject: "argument", Source: "trial_driver_result_0", Actor: "actor.untrusted"}})
	}
	return caps
}

func (FiniteTrials) Check(ctx context.Context, session *program.Session, req protocol.ConditionRequest) protocol.ConditionResponse {
	trials := session.ControlTrials
	unknown := func(reason string) protocol.ConditionResponse {
		return protocol.Result(req, "UNKNOWN", "finite_trial_unknown", reason)
	}
	if trials == nil {
		return unknown("No recorded local trial series was supplied for this control check")
	}
	d := trials.Document
	if trials.Expected.TargetID == "" || trials.Expected.SourceID == "" || d.TargetID != trials.Expected.TargetID || d.SourceID != trials.Expected.SourceID || d.BuildID != trials.BinarySHA256 {
		return unknown("The trial series is not bound to this parsed source snapshot and instrumented executable")
	}
	subject, spec := req.Condition.Binding, req.Condition.Control
	source := program.TrialSymbol{Module: spec.Source.Module, Package: spec.Source.Package, Symbol: spec.Source.Symbol}
	target := program.TrialSymbol{Module: subject.Module, Package: subject.Package, Symbol: subject.Symbol}
	if source != d.Source || source.Module != target.Module || source == target || d.Actor != spec.Actor {
		return unknown("The profile's source, target module or experimental actor differs from this series")
	}
	if d.Authority != "writable" {
		return unknown("The trial design does not establish that the designated actor can change the test source")
	}
	if !d.Isolated {
		return unknown("The trial series does not establish isolated interventions with all other controls fixed")
	}
	_, closure, err := session.Load(ctx)
	if err != nil {
		return protocol.Result(req, "ERROR", "snapshot_unavailable", err.Error())
	}
	src, dst := closure[source.Package], closure[target.Package]
	if src == nil || dst == nil || src.Module == nil || dst.Module == nil || !src.Module.Main || !dst.Module.Main {
		return unknown("The selected trial functions must belong to the application module")
	}
	start, end := resolveOperationSymbol(src, spec.Source).fn, resolveOperationSymbol(dst, subject).fn
	if start == nil || end == nil || start.Signature().Recv() != nil || end.Signature().Recv() != nil || start.Signature().Results().Len() != 1 ||
		!types.Identical(start.Signature().Results().At(0).Type(), types.Typ[types.String]) || end.Signature().Variadic() ||
		spec.Index < 0 || spec.Index >= end.Signature().Params().Len() || !types.Identical(end.Signature().Params().At(spec.Index).Type(), types.Typ[types.String]) {
		return unknown("The chosen source result or target string parameter could not be identified in this build")
	}
	var rows []program.TrialRow
	for _, row := range trials.Rows {
		if row.Target == target && *row.Argument == spec.Index {
			rows = append(rows, row)
		}
	}
	if len(rows) == 0 {
		return unknown("No observations for the exact target API and argument index in this trial series")
	}
	for _, row := range rows[1:] {
		if row.Start != rows[0].Start || row.End != rows[0].End {
			return unknown("Selected trials refer to different physical call sites")
		}
	}
	srcSite, ok := trialSite(session, closure, start, rows[0].Start, -1)
	if !ok {
		return unknown("The source observation does not identify one typed call at its recorded physical position")
	}
	dstSite, ok := trialSite(session, closure, end, rows[0].End, spec.Index)
	if !ok {
		return unknown("The target observation does not identify one typed call and argument at its recorded physical position")
	}
	status, code, reason := finiteOutcome(d, rows, spec.Extent)
	prefix := fmt.Sprintf("Local trial run %s, fixed controls %s, source domain %d, target domain %d, document sha256:%s, observations sha256:%s. ", d.RunID, d.FixedID, len(d.SourceDomain), len(d.TargetDomain), trials.SHA256, trials.RawSHA256)
	return protocol.Result(req, status, code, prefix+reason, slices.Concat(dstSite, srcSite)...)
}

// runtime.Caller reports a file/line. Resolve it in the same stored parse;
// a descriptor shared by multiple invocations never selects one arbitrarily.
func trialSite(s *program.Session, closure map[string]*packages.Package, fn *types.Func, at program.TrialSite, arg int) ([]protocol.Evidence, bool) {
	pkg := closure[at.Package]
	if pkg == nil || pkg.Module == nil || !pkg.Module.Main || pkg.TypesInfo == nil || filepath.Base(at.File) != at.File {
		return nil, false
	}
	var hits []protocol.Evidence
	matches := 0
	for _, file := range pkg.Syntax {
		if filepath.Base(pkg.Fset.PositionFor(file.Pos(), false).Filename) != at.File {
			continue
		}
		if hasLineDirective(file) {
			return nil, false
		}
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || typeutil.StaticCallee(pkg.TypesInfo, call) != fn || pkg.Fset.PositionFor(call.Lparen, false).Line != at.Line {
				return true
			}
			matches++
			desc := "Recorded local call to " + fn.FullName()
			if arg >= 0 {
				desc += fmt.Sprintf(", argument[%d]", arg)
			} else {
				desc += ", result[0]"
			}
			point, err := operationCallEvidence(s, pkg, file, call.Lparen, desc)
			if err != nil {
				return false
			}
			hits = append(hits, point)
			if arg >= 0 && arg < len(call.Args) {
				point, err = operationCallEvidence(s, pkg, file, call.Args[arg].Pos(), fmt.Sprintf("Recorded argument[%d] expression", arg))
				if err == nil {
					hits = append(hits, point)
				}
			}
			return true
		})
	}
	return hits, matches == 1 && (arg < 0 && len(hits) == 1 || arg >= 0 && len(hits) == 2)
}

func finiteOutcome(d program.TrialDocument, rows []program.TrialRow, extent string) (string, string, string) {
	unknown := func(reason string) (string, string, string) { return "UNKNOWN", "finite_trial_unknown", reason }
	inputs := map[string]string{}
	outputs := map[string]bool{}
	ids := map[string]bool{}
	var trialIDs []string
	for _, row := range rows {
		if ids[row.ID] || !slices.Contains(d.SourceDomain, row.In) {
			return unknown("Duplicate trial or source intervention outside the declared finite domain")
		}
		ids[row.ID] = true
		trialIDs = append(trialIDs, row.ID)
		if out, ok := inputs[row.In]; ok && out != row.Out {
			return unknown("Repeated interventions with the same fixed controls gave different outcomes")
		}
		inputs[row.In] = row.Out
		outputs[row.Out] = true
	}
	slices.Sort(trialIDs)
	prefix := "Selected trials " + strings.Join(trialIDs, ", ") + ". "
	exhaustive := d.Complete && len(inputs) == len(d.SourceDomain)
	if extent == "influence" {
		if len(outputs) >= 2 {
			return "TRUE", "finite_trial_influence", prefix + "Changing the source in these isolated trials changed the selected argument"
		}
		if exhaustive && len(inputs) > 0 {
			return "FALSE", "finite_trial_no_influence", prefix + "The selected argument was invariant over the complete declared set of interventions"
		}
		return unknown(prefix + "The tested interventions do not exhaust the declared source domain")
	}
	if len(d.TargetDomain) < 2 {
		return unknown("A choice experiment requires at least two declared target values")
	}
	for _, desired := range d.TargetDomain {
		if !outputs[desired] {
			if exhaustive {
				return "FALSE", "finite_trial_uncovered_value", prefix + "No intervention in the complete finite source domain produced target digest " + desired
			}
			return unknown(prefix + "A desired target value was unobserved and the declared source interventions are incomplete")
		}
	}
	return "TRUE", "finite_trial_choice", prefix + "Every target value in the declared finite domain was obtained by an isolated source intervention"
}
