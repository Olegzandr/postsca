package main

import (
	"fmt"
	"go/constant"
	"go/token"
	"go/types"
	"net"
	"strconv"
	"strings"

	"golang.org/x/tools/go/ssa"
)

type EntryProof struct {
	Fact     Fact
	Entry    string
	Handler  string
	Listener string
}

// prefix proves the narrow, concrete CFG prefix ending at stop. Only the
// success branch of a typed ReadAll/ReadFile error check may guard the sink.
// It never combines facts collected from mutually exclusive predecessors.
func prefix(fn *ssa.Function, stop ssa.Instruction, allowed map[*ssa.Call]bool, source evidenceSource, allowIO bool) Fact {
	if len(fn.Blocks) == 0 || stop.Block() == nil {
		return unknown("Function body or target block is unavailable")
	}
	canReach := map[*ssa.BasicBlock]bool{}
	var reverse func(*ssa.BasicBlock)
	reverse = func(b *ssa.BasicBlock) {
		if canReach[b] {
			return
		}
		canReach[b] = true
		for _, p := range b.Preds {
			reverse(p)
		}
	}
	reverse(stop.Block())
	b := fn.Blocks[0]
	seen := map[*ssa.BasicBlock]bool{}
	ev := []Evidence{}
	reads := 0
	for {
		if !canReach[b] {
			return unknown("Entry has no supported path to this instruction")
		}
		if seen[b] {
			return unknown("A loop occurs before the candidate; path feasibility is unsupported")
		}
		seen[b] = true
		for _, in := range b.Instrs {
			if in == stop {
				ev = append(ev, source.at(fn, stop.Pos(), "End of the checked execution prefix", stop.String()))
				return fact("TRUE", "The target prefix is unconditional apart from successful typed I/O error gates", ev...)
			}
			if branch, ok := in.(*ssa.If); ok {
				success, ok := successfulIOBranch(branch)
				if !ok {
					return fact("UNKNOWN", "A guard before the candidate is outside the supported I/O error-gate model", source.at(fn, branch.Cond.Pos(), "Unsupported path guard", in.String()))
				}
				if len(b.Succs) != 2 || !canReach[b.Succs[success]] || canReach[b.Succs[1-success]] {
					return fact("UNKNOWN", "The candidate is not restricted to the successful I/O branch", source.at(fn, branch.Cond.Pos(), "Unproven I/O gate", in.String()))
				}
				ev = append(ev, source.at(fn, branch.Cond.Pos(), "Only the successful I/O continuation reaches this candidate", in.String()))
				continue
			}
			if !safePrefixInstruction(in, allowed, allowIO) {
				return fact("UNKNOWN", "An operation before the candidate can constrain or change the execution/input outside the supported model", source.at(fn, in.Pos(), "Unsupported prefix instruction", in.String()))
			}
			if c, ok := in.(*ssa.Call); ok {
				if isFunction(c.Common(), "io", "ReadAll") || isFunction(c.Common(), "os", "ReadFile") {
					reads++
					if reads > 1 {
						return fact("UNKNOWN", "Multiple reads before the candidate may consume input or require an unrelated successful read", source.at(fn, c.Pos(), "Multiple I/O prerequisites", c.String()))
					}
				}
				ev = append(ev, source.at(fn, c.Pos(), "Supported instruction before the candidate", c.String()))
			}
		}
		last := b.Instrs[len(b.Instrs)-1]
		switch in := last.(type) {
		case *ssa.Jump:
			if len(b.Succs) != 1 {
				return unknown("Unexpected CFG jump")
			}
			b = b.Succs[0]
		case *ssa.If:
			success, _ := successfulIOBranch(in)
			b = b.Succs[success]
		default:
			return unknown("Execution returns or terminates before the candidate")
		}
	}
}
func successfulIOBranch(branch *ssa.If) (int, bool) {
	comparison, ok := branch.Cond.(*ssa.BinOp)
	if !ok || (comparison.Op != token.EQL && comparison.Op != token.NEQ) {
		return 0, false
	}
	var extract *ssa.Extract
	if x, ok := comparison.X.(*ssa.Extract); ok {
		if nilValue, ok := comparison.Y.(*ssa.Const); ok && nilValue.IsNil() {
			extract = x
		}
	}
	if extract == nil {
		if x, ok := comparison.Y.(*ssa.Extract); ok {
			if nilValue, ok := comparison.X.(*ssa.Const); ok && nilValue.IsNil() {
				extract = x
			}
		}
	}
	if extract == nil || extract.Index != 1 {
		return 0, false
	}
	call, ok := extract.Tuple.(*ssa.Call)
	if !ok || !(isFunction(call.Common(), "io", "ReadAll") || isFunction(call.Common(), "os", "ReadFile")) {
		return 0, false
	}
	if comparison.Op == token.EQL {
		return 0, true
	}
	return 1, true
}
func safePrefixInstruction(in ssa.Instruction, allowed map[*ssa.Call]bool, allowIO bool) bool {
	switch v := in.(type) {
	case *ssa.DebugRef, *ssa.Jump, *ssa.Extract, *ssa.Field, *ssa.Alloc, *ssa.ChangeType, *ssa.ChangeInterface, *ssa.MakeInterface:
		return true
	case *ssa.FieldAddr:
		return safeAddress(v)
	case *ssa.UnOp:
		return v.Op == token.MUL && safeAddress(v.X)
	case *ssa.Convert:
		return (isBytes(v.Type()) && isString(v.X.Type())) || (isString(v.Type()) && isBytes(v.X.Type()))
	case *ssa.MakeClosure:
		return len(v.Bindings) == 0
	case *ssa.BinOp:
		_, ok := successfulIOBranch(&ssa.If{Cond: v})
		return ok
	case *ssa.Call:
		if allowed[v] {
			return true
		}
		if isFunction(v.Common(), "io", "ReadAll") {
			return allowIO && len(v.Common().Args) == 1 && directBody(v.Common().Args[0])
		}
		if isFunction(v.Common(), "os", "ReadFile") {
			return allowIO && len(v.Common().Args) == 1 && possibleFilePath(v.Common().Args[0])
		}
		if isFunction(v.Common(), "os", "Getenv") {
			return allowIO
		}
		if builtin, ok := v.Common().Value.(*ssa.Builtin); ok {
			return builtin.Name() == "len" || builtin.Name() == "cap"
		}
	}
	return false
}

func requestBodyAddress(value ssa.Value) bool {
	field, ok := value.(*ssa.FieldAddr)
	if !ok {
		return false
	}
	parameter, ok := field.X.(*ssa.Parameter)
	if !ok {
		return false
	}
	pointer, ok := parameter.Type().(*types.Pointer)
	if !ok {
		return false
	}
	named, ok := pointer.Elem().(*types.Named)
	if !ok || named.Obj().Pkg() == nil || named.Obj().Pkg().Path() != "net/http" || named.Obj().Name() != "Request" {
		return false
	}
	structure, ok := named.Underlying().(*types.Struct)
	return ok && field.Field < structure.NumFields() && structure.Field(field.Field).Name() == "Body"
}
func safeAddress(value ssa.Value) bool {
	if _, ok := value.(*ssa.Alloc); ok {
		return true
	}
	if requestBodyAddress(value) {
		return true
	}
	if field, ok := value.(*ssa.FieldAddr); ok {
		_, fresh := field.X.(*ssa.Alloc)
		return fresh
	}
	return false
}
func directBody(value ssa.Value) bool {
	for {
		changed, ok := value.(*ssa.ChangeInterface)
		if !ok {
			break
		}
		value = changed.X
	}
	load, ok := value.(*ssa.UnOp)
	return ok && load.Op == token.MUL && requestBodyAddress(load.X)
}
func possibleFilePath(value ssa.Value) bool {
	if literal, ok := value.(*ssa.Const); ok && literal.Value != nil && literal.Value.Kind() == constant.String {
		text := constant.StringVal(literal.Value)
		return text != "" && !strings.ContainsRune(text, 0)
	}
	if call, ok := value.(*ssa.Call); ok && isFunction(call.Common(), "os", "Getenv") {
		return true
	}
	return false
}
func listenerAddress(value ssa.Value) bool {
	literal, ok := value.(*ssa.Const)
	if !ok || literal.Value == nil || literal.Value.Kind() != constant.String {
		return false
	}
	host, port, err := net.SplitHostPort(constant.StringVal(literal.Value))
	if err != nil || port == "" {
		return false
	}
	for _, ch := range port {
		if ch < '0' || ch > '9' {
			return false
		}
	}
	if _, err := strconv.ParseUint(port, 10, 16); err != nil {
		return false
	}
	if host == "" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && (ip.IsLoopback() || ip.IsUnspecified())
}

func proveEntry(source evidenceSource, fn *ssa.Function, sink *ssa.Call, mains []*ssa.Function, initializationOK bool) EntryProof {
	result := EntryProof{Fact: unknown("No checked main-to-handler execution context selects this call")}
	if !initializationOK {
		result.Fact = unknown("Application initialization has calls or init functions outside the supported entry model")
		return result
	}
	if len(mains) != 1 {
		result.Fact = unknown("Exactly one main application entry is required")
		return result
	}
	main := mains[0]
	if fn == main {
		result.Fact = prefix(main, sink, nil, source, true)
		result.Entry = main.String()
		return result
	}
	for _, server := range calls(main) {
		if !isFunction(server.Common(), "net/http", "ListenAndServe") || len(server.Common().Args) != 2 {
			continue
		}
		if !listenerAddress(server.Common().Args[0]) {
			result.Fact = unknown("Listener address must be a literal loopback or wildcard IP with a valid numeric port; other addresses need deployment context")
			continue
		}
		handler, factory, factoryEvidence, reason := handlerFunction(server.Common().Args[1], source)
		if handler != fn {
			continue
		}
		if reason != "" {
			result.Fact = unknown(reason)
			continue
		}
		allowed := map[*ssa.Call]bool{}
		if factory != nil {
			allowed[factory] = true
		}
		start := prefix(main, server, allowed, source, false)
		if start.Status != "TRUE" {
			result.Fact = start
			continue
		}
		body := prefix(fn, sink, nil, source, true)
		if body.Status != "TRUE" {
			result.Fact = body
			continue
		}
		chain := append([]Evidence{}, start.Evidence...)
		chain = append(chain, factoryEvidence...)
		chain = append(chain, source.at(main, server.Pos(), "Typed net/http.ListenAndServe receives this exact HandlerFunc closure", server.String()))
		chain = append(chain, body.Evidence...)
		return EntryProof{Fact: fact("TRUE", "A checked main prefix supplies this exact closure to ListenAndServe; its supported successful-I/O path reaches the call under the explicit startup/I/O execution model", chain...), Entry: main.String(), Handler: fn.String(), Listener: constant.StringVal(server.Common().Args[0].(*ssa.Const).Value)}
	}
	return result
}

// A HandlerFunc conversion is essential. An arbitrary object implementing
// http.Handler does not establish that ServeHTTP invokes a stored function.
func handlerFunction(value ssa.Value, source evidenceSource) (*ssa.Function, *ssa.Call, []Evidence, string) {
	var factory *ssa.Call
	ev := []Evidence{}
	if call, ok := value.(*ssa.Call); ok {
		callee := call.Common().StaticCallee()
		if callee == nil || len(callee.Params) != 0 || len(callee.Blocks) == 0 {
			return nil, nil, ev, "Handler factory is not a supported parameterless source function"
		}
		var returned *ssa.Return
		for _, b := range callee.Blocks {
			for _, in := range b.Instrs {
				if r, ok := in.(*ssa.Return); ok {
					if returned != nil {
						return nil, nil, ev, "Multiple handler-factory returns are unsupported"
					}
					returned = r
				}
			}
		}
		if returned == nil || len(returned.Results) != 1 {
			return nil, nil, ev, "Handler factory must return one concrete handler"
		}
		checked := prefix(callee, returned, nil, source, false)
		if checked.Status != "TRUE" {
			return nil, nil, checked.Evidence, "Handler factory has an unsupported prefix"
		}
		factory = call
		value = returned.Results[0]
		ev = append(ev, checked.Evidence...)
	}
	handlerType := false
	for {
		if named, ok := value.Type().(*types.Named); ok && named.Obj().Pkg() != nil && named.Obj().Pkg().Path() == "net/http" && named.Obj().Name() == "HandlerFunc" {
			handlerType = true
		}
		switch v := value.(type) {
		case *ssa.MakeInterface:
			value = v.X
		case *ssa.ChangeType:
			value = v.X
		case *ssa.Function:
			if !handlerType || len(v.FreeVars) > 0 {
				return nil, factory, ev, "Handler must be a capture-free net/http.HandlerFunc"
			}
			return v, factory, ev, ""
		case *ssa.MakeClosure:
			f, ok := v.Fn.(*ssa.Function)
			if !handlerType || !ok || len(v.Bindings) > 0 {
				return nil, factory, ev, "Captured or unresolved handler closure is unsupported"
			}
			return f, factory, ev, ""
		default:
			return nil, factory, ev, fmt.Sprintf("Handler value %T is not resolved by the supported factory model", value)
		}
	}
}
