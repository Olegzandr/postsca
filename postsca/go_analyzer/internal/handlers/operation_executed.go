package handlers

import (
	"context"
	"fmt"
	"go/ast"
	"path/filepath"
	"slices"
	"strings"

	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
)

// OperationExecuted uses a complete build-wide absence proof when no trace is
// supplied. A positive observation requires entry into the instrumented body.
type OperationExecuted struct{}

func (OperationExecuted) Capabilities() []protocol.Capability {
	var caps []protocol.Capability
	for _, form := range []string{"go_function", "go_value_method", "go_pointer_method"} {
		caps = append(caps, protocol.Capability{HandlerID: "operation.executed", Kind: "operation", State: "executed",
			Binding: protocol.CapabilityBinding{Symbol: protocol.SymbolSelector{Form: form}}})
	}
	return caps
}

func (OperationExecuted) Check(ctx context.Context, session *program.Session, req protocol.ConditionRequest) protocol.ConditionResponse {
	t := session.RunTrace
	if t == nil || t.Document == nil {
		if session.CallCoverage && session.HTTPInstance == nil {
			_, graph, err := session.Load(ctx)
			if err != nil {
				return protocol.Result(req, "UNKNOWN", "package_graph_incomplete", err.Error())
			}
			b := req.Condition.Binding
			if proof := provenCallAbsence(ctx, session, req, graph, resolveOperationSymbol(graph[b.Package], b)); proof != nil {
				return *proof
			}
		}
		return protocol.Result(req, "UNKNOWN", "trace_missing", "No build-wide proof rules out execution; a trace is required to establish entry in a particular run")
	}
	doc := t.Document
	if t.Expected.SourceID == "" || doc.BuildID != t.BuildID || doc.SourceID != t.Expected.SourceID || doc.TargetID != t.Expected.TargetID {
		return protocol.Result(req, "UNKNOWN", "trace_build_mismatch", "The trace target, parsed source fingerprint or binary SHA-256 differs from this build")
	}
	if doc.ProtocolVersion != "2.0.0" || doc.RunID == "" || !strings.HasPrefix(t.BuildID, "sha256:") ||
		doc.Provenance.Source != "go.coverage.set/v1" || !slices.Equal(doc.Streams, []string{"go-coverage"}) {
		return protocol.Result(req, "UNKNOWN", "trace_source_unsupported", "This handler needs one Go set-mode coverage stream for an identified run")
	}
	_, packages, err := session.Load(ctx)
	if err != nil {
		return protocol.Result(req, "ERROR", "snapshot_unavailable", err.Error())
	}
	b := req.Condition.Binding
	pkgPath := b.Package
	if pkgPath == "" {
		pkgPath = b.Module
	}
	sym := resolveOperationSymbol(packages[pkgPath], b)
	if sym.fn == nil || sym.specialized || sym.openAlias {
		return protocol.Result(req, "UNKNOWN", "trace_symbol_unknown", "The instrumented declaration cannot be uniquely identified")
	}
	pkg, reason := sym.declaringPackage(packages, b.Module)
	if reason != "" {
		return protocol.Result(req, "UNKNOWN", "unsupported", reason)
	}
	if sym.fn.Signature().TypeParams().Len() == 0 && sym.fn.Signature().RecvTypeParams().Len() == 0 {
		for _, file := range pkg.Syntax {
			for _, item := range file.Decls {
				decl, ok := item.(*ast.FuncDecl)
				if !ok || decl.Body == nil || pkg.TypesInfo.Defs[decl.Name] != sym.fn {
					continue
				}
				pos := decl.Body.Lbrace
				physical := pkg.Fset.PositionFor(pos, false)
				if physical != pkg.Fset.PositionFor(pos, true) || hasLineDirective(file) {
					return protocol.Result(req, "UNKNOWN", "trace_coordinates_unknown", "Coverage locations in a source with line directives are ambiguous")
				}
				// cmd/cover.addCounters places a zero-statement block's counter
				// immediately after its opening brace; nonempty blocks start at it.
				counterPos := pos
				if len(decl.Body.List) == 0 {
					counterPos++
				}
				start := pkg.Fset.PositionFor(counterPos, false)
				kind := fmt.Sprintf("go-cover:%s/%s:%d.%d", pkg.PkgPath, filepath.Base(start.Filename), start.Line, start.Column)
				location, err := session.Evidence(pkg.Fset, pos, "Entry block of "+sym.fn.FullName()+"; "+kind)
				if err != nil {
					return protocol.Result(req, "ERROR", "snapshot_unavailable", err.Error())
				}
				location.Function = sym.fn.FullName()
				count, instrumented := t.Counters[kind]
				if !instrumented {
					return protocol.Result(req, "UNKNOWN", "trace_counter_unavailable",
						"Raw set-mode coverage for the selected entry block is unavailable in run "+doc.RunID, location)
				}
				for i, event := range doc.Events {
					if event.Stream == "go-coverage" && event.Kind == kind {
						if count == 0 {
							return protocol.Result(req, "UNKNOWN", "trace_counter_conflict", "The reported event conflicts with the zero entry counter", location)
						}
						return protocol.Result(req, "TRUE", "trace_event_observed",
							fmt.Sprintf("Run %s, event %s at /events/%d records entry into %s", doc.RunID, event.ID, i, sym.fn.FullName()), location)
					}
				}
				for i, scope := range doc.Coverage {
					if scope.Stream == "go-coverage" && scope.Completeness == "complete" && scope.Window.Kind == "whole_run" &&
						slices.Contains(scope.EventKinds, kind) {
						if count != 0 {
							return protocol.Result(req, "UNKNOWN", "trace_counter_conflict", "A positive counter is missing from the claimed complete observation", location)
						}
						return protocol.Result(req, "FALSE", "trace_run_absent",
							fmt.Sprintf("Run %s only: /coverage/%d covers this entry counter for the whole run and no event was observed", doc.RunID, i), location)
					}
				}
				return protocol.Result(req, "UNKNOWN", "trace_coverage_incomplete",
					"Run "+doc.RunID+" has no event or complete whole-run scope for the selected entry", location)
			}
		}
	}
	return protocol.Result(req, "UNKNOWN", "trace_symbol_unknown", "No unique instrumentable non-generic Go body for this symbol in this snapshot")
}

func hasLineDirective(file *ast.File) bool {
	for _, group := range file.Comments {
		for _, comment := range group.List {
			if strings.HasPrefix(comment.Text, "//line ") || strings.HasPrefix(comment.Text, "/*line ") {
				return true
			}
		}
	}
	return false
}
