package handlers

import (
	"context"
	"fmt"
	"go/ast"
	"go/constant"
	"sort"

	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
	"golang.org/x/tools/go/types/typeutil"
)

// StringArgumentEqual returns witnesses at the physical call, so two
// predicates about arguments of the same operation can share a site.
type StringArgumentEqual struct{ localValues bool }

func (StringArgumentEqual) Capabilities() []protocol.Capability {
	return []protocol.Capability{{HandlerID: "data_property.string_argument", Kind: "data_property",
		Feature: "value.string", Operator: "eq", Interpretation: "actual", Operand: "string_literal",
		Binding: protocol.CapabilityBinding{Symbol: protocol.SymbolSelector{Form: "go_function"},
			Subject: "argument", At: "same_operation"}}}
}

func (h StringArgumentEqual) Check(ctx context.Context, session *program.Session, req protocol.ConditionRequest) protocol.ConditionResponse {
	packages, closure, err := session.Load(ctx)
	if err != nil {
		return protocol.Result(req, "ERROR", "package_load_error", err.Error())
	}
	binding, arg := req.Condition.Binding, req.Condition.StringArgument
	target := closure[binding.Package]
	if target == nil || target.Module == nil || target.Module.Path != binding.Module {
		return protocol.Result(req, "UNKNOWN", "argument_value_unknown", "The selected build does not identify the requested package in the given module")
	}
	var evidence []protocol.Evidence
	for _, pkg := range packages {
		if pkg.TypesInfo == nil || len(pkg.Syntax) == 0 || pkg.Module == nil || !pkg.Module.Main {
			return protocol.Result(req, "UNKNOWN", "incomplete_project_scope", "The selected packages must have typed source in the main module")
		}
		for _, file := range pkg.Syntax {
			if err := ctx.Err(); err != nil {
				return protocol.Result(req, "ERROR", "cancelled", err.Error())
			}
			ast.Inspect(file, func(node ast.Node) bool {
				if err != nil {
					return false
				}
				call, ok := node.(*ast.CallExpr)
				if !ok {
					return true
				}
				fn := typeutil.StaticCallee(pkg.TypesInfo, call)
				if fn == nil || fn.Pkg() != target.Types || fn.Signature().Recv() != nil || fn.Name() != binding.Symbol {
					return true
				}
				// Tuple expansion and a variadic tail do not necessarily have a
				// one-to-one correspondence with the formal parameter positions.
				if arg.Index < 0 || arg.Index >= len(call.Args) || fn.Signature().Variadic() && arg.Index >= fn.Signature().Params().Len()-1 {
					return true
				}
				value := pkg.TypesInfo.Types[call.Args[arg.Index]].Value
				if value == nil || value.Kind() != constant.String || constant.StringVal(value) != arg.Literal {
					return true
				}
				detail := fmt.Sprintf("Typed call to %s.%s in module %s; argument[%d] has constant string value %q",
					binding.Package, binding.Symbol, binding.Module, arg.Index, arg.Literal)
				var location protocol.Evidence
				location, err = operationCallEvidence(session, pkg, file, call.Lparen, detail)
				if err == nil {
					evidence = append(evidence, location)
				}
				return err == nil
			})
			if err != nil {
				return protocol.Result(req, "ERROR", "source_snapshot_missing", err.Error())
			}
		}
	}
	if len(evidence) == 0 {
		if !h.localValues {
			return protocol.Result(req, "UNKNOWN", "argument_value_unknown", "No typed direct call supplied a proven matching constant argument in the selected packages")
		}
		req.Condition.Property = &protocol.PropertyCheck{Feature: "value.string", Operator: "eq", Interpretation: "actual",
			Subject: &protocol.ValueSelector{Kind: "argument", Index: arg.Index}, Literal: arg.Literal}
		return (ValueProperty{}).Check(ctx, session, req)
	}
	sort.Slice(evidence, func(i, j int) bool {
		a, b := evidence[i], evidence[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.Column < b.Column
	})
	return protocol.Result(req, "TRUE", "typed_argument_match", "The Go type checker establishes the selected constant argument at each listed call site", evidence...)
}
