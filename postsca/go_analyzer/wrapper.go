// Adapted from yaml_probe/wrappercheck/main.go in the original YAML experiment.
package main

import (
	"fmt"
	"golang.org/x/tools/go/ssa"
)

type Forwarding struct {
	OK          bool
	Reason      string
	Evidence    []Evidence
	Invocation  Evidence
	Declaration Evidence
	ArgumentSSA string
}

func onlyUse(value ssa.Value, allowed ssa.Instruction) bool {
	refs := value.Referrers()
	if refs == nil {
		return false
	}
	count := 0
	for _, use := range *refs {
		if _, ok := use.(*ssa.DebugRef); ok {
			continue
		}
		if use != allowed {
			return false
		}
		count++
	}
	return count > 0
}
func verifyForwarding(source evidenceSource, wrapper, target *ssa.Package, req Request) Forwarding {
	result := Forwarding{Reason: "The wrapper's transfer to the requested API and argument is not proven", Evidence: []Evidence{}}
	if wrapper == nil || target == nil {
		return result
	}
	entry := wrapper.Func("YAMLToJSON")
	terminal := target.Func(req.Symbol)
	if entry == nil || terminal == nil || len(entry.Params) != 1 || len(entry.Blocks) == 0 {
		return result
	}
	data := entry.Params[0]
	var outer *ssa.Call
	var helper *ssa.Function
	dataIndex, fnIndex := -1, -1
	for _, call := range calls(entry) {
		callee := call.Common().StaticCallee()
		if callee == nil || callee.Pkg != wrapper {
			continue
		}
		di, fi := -1, -1
		for i, arg := range call.Common().Args {
			if arg == data {
				if di != -1 {
					di = -2
					break
				}
				di = i
			}
			if arg == terminal {
				if fi != -1 {
					fi = -2
					break
				}
				fi = i
			}
		}
		if di < 0 || fi < 0 {
			continue
		}
		if outer != nil {
			result.Reason = "Multiple candidate wrapper transfers are unsupported"
			return result
		}
		outer, helper, dataIndex, fnIndex = call, callee, di, fi
	}
	if outer == nil || helper == nil {
		return result
	}
	if !onlyUse(data, outer) {
		result.Reason = "Wrapper bytes have additional uses or possible mutation"
		return result
	}
	if dataIndex >= len(helper.Params) || fnIndex >= len(helper.Params) || len(helper.Blocks) == 0 {
		return result
	}
	helperData, helperFunction := helper.Params[dataIndex], helper.Params[fnIndex]
	var inner *ssa.Call
	for _, call := range calls(helper) {
		if call.Common().Value != helperFunction {
			continue
		}
		if req.ArgumentIndex >= len(call.Common().Args) || call.Common().Args[req.ArgumentIndex] != helperData {
			result.Reason = "Requested target argument is not the unchanged wrapper byte parameter"
			return result
		}
		if inner != nil {
			result.Reason = "Multiple indirect parser calls are unsupported"
			return result
		}
		inner = call
	}
	if inner == nil || !onlyUse(helperData, inner) || !onlyUse(helperFunction, inner) {
		result.Reason = "Helper data/parser values have missing or additional uses"
		return result
	}
	entryPrefix := prefix(entry, outer, nil, source, false)
	helperPrefix := prefix(helper, inner, nil, source, false)
	if entryPrefix.Status != "TRUE" || helperPrefix.Status != "TRUE" {
		result.Reason = "A guard or unsupported instruction occurs before the wrapper transfer"
		result.Evidence = append(entryPrefix.Evidence, helperPrefix.Evidence...)
		return result
	}
	result.OK = true
	result.Reason = "Typed SSA checks prove unmodified bytes and the requested function value at the requested argument index along unconditional wrapper prefixes"
	result.Evidence = append(result.Evidence,
		source.at(entry, outer.Pos(), fmt.Sprintf("Original parameter becomes helper parameter %d; requested parser becomes helper parameter %d", dataIndex, fnIndex), outer.String()),
		source.at(helper, inner.Pos(), fmt.Sprintf("The same byte parameter is argument %d of the requested bound parser", req.ArgumentIndex), inner.String()),
		source.at(terminal, terminal.Pos(), "Typed target function selected by the request", terminal.String()))
	result.Invocation = result.Evidence[1]
	result.Declaration = result.Evidence[2]
	result.ArgumentSSA = inner.Common().Args[req.ArgumentIndex].String()
	return result
}
