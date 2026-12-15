// Adapted from yaml_Yplus_Yminus_Yunknown_experiment.zip,
// yaml_probe/analyzer/main.go. Source identity and typed SSA checks are retained.
package main

import (
	"fmt"
	"go/constant"
	"go/token"
	"go/types"
	"golang.org/x/tools/go/ssa"
)

type slicer struct {
	source  evidenceSource
	fn      *ssa.Function
	sinkPos token.Pos
	sink    *ssa.Call
	seen    map[ssa.Value]bool
	tracked map[ssa.Value]bool
}

func (s *slicer) evidence(pos token.Pos, detail string) Evidence {
	if !pos.IsValid() {
		pos = s.sinkPos
		detail += " (constant has no source position; location is the candidate call)"
	}
	return s.source.at(s.fn, pos, detail, "")
}
func (s *slicer) unsupported(pos token.Pos, reason string) Fact {
	return Fact{Status: "UNKNOWN", Origin: "unresolved", Reason: reason, Evidence: []Evidence{s.evidence(pos, reason)}}
}
func isBytes(t types.Type) bool {
	sl, ok := t.Underlying().(*types.Slice)
	if !ok {
		return false
	}
	b, ok := sl.Elem().Underlying().(*types.Basic)
	return ok && b.Kind() == types.Uint8
}
func isString(t types.Type) bool {
	b, ok := t.Underlying().(*types.Basic)
	return ok && (b.Info()&types.IsString) != 0
}
func (s *slicer) origin(v ssa.Value) Fact {
	if s.seen[v] {
		return s.unsupported(v.Pos(), "cyclic value dependency")
	}
	s.seen[v] = true
	if isBytes(v.Type()) {
		s.tracked[v] = true
	}
	switch x := v.(type) {
	case *ssa.Const:
		if x.Value != nil && x.Value.Kind() == constant.String {
			return Fact{Status: "FALSE", Origin: "fixed_literal", Reason: "the concrete argument is derived solely from a compile-time string constant", Evidence: []Evidence{s.evidence(x.Pos(), "compile-time constant "+x.Value.ExactString())}}
		}
		if x.IsNil() && isBytes(x.Type()) {
			return Fact{Status: "FALSE", Origin: "fixed_empty_bytes", Reason: "nil byte slice is fixed and does not depend on external input", Evidence: []Evidence{s.evidence(x.Pos(), "constant nil byte slice")}}
		}
		return s.unsupported(x.Pos(), "constant kind outside the supported subset")
	case *ssa.Convert:
		if (isBytes(x.Type()) && isString(x.X.Type())) || (isString(x.Type()) && isBytes(x.X.Type())) {
			c := s.origin(x.X)
			c.Evidence = append(c.Evidence, s.evidence(x.Pos(), "preserving byte content through string/[]byte conversion"))
			return c
		}
		return s.unsupported(x.Pos(), "conversion outside the string/[]byte subset")
	case *ssa.ChangeType:
		if (isBytes(x.Type()) && isBytes(x.X.Type())) || (isString(x.Type()) && isString(x.X.Type())) {
			c := s.origin(x.X)
			c.Evidence = append(c.Evidence, s.evidence(x.Pos(), "change of named type with identical underlying byte/string representation"))
			return c
		}
		return s.unsupported(x.Pos(), "unsupported change of type")
	case *ssa.Extract:
		call, ok := x.Tuple.(*ssa.Call)
		if !ok || x.Index != 0 {
			return s.unsupported(x.Pos(), "unsupported tuple extraction")
		}
		if isFunction(call.Common(), "io", "ReadAll") && len(call.Common().Args) == 1 {
			return s.httpOrigin(call, call.Common().Args[0])
		}
		if isFunction(call.Common(), "os", "ReadFile") && len(call.Common().Args) == 1 {
			e := []Evidence{s.evidence(call.Pos(), "os.ReadFile returns the concrete argument bytes; file control is not supplied")}
			path := call.Common().Args[0]
			if pc, ok := path.(*ssa.Call); ok && isFunction(pc.Common(), "os", "Getenv") {
				e = append(e, s.evidence(pc.Pos(), "file path is read using os.Getenv; this is not evidence of external control of file content"))
			}
			return Fact{Status: "UNKNOWN", Origin: "file", Reason: "file origin is established, but deployment contents and external write control are unknown", Evidence: e}
		}
		return s.unsupported(call.Pos(), "return value of an unmodelled call")
	case *ssa.Phi:
		return s.unsupported(x.Pos(), "control-flow merge (Phi) requires path-sensitive reasoning")
	default:
		return s.unsupported(v.Pos(), fmt.Sprintf("unmodelled SSA value %T", v))
	}
}
func (s *slicer) httpOrigin(call *ssa.Call, v ssa.Value) Fact {
	for {
		ci, ok := v.(*ssa.ChangeInterface)
		if !ok {
			break
		}
		v = ci.X
	}
	load, ok := v.(*ssa.UnOp)
	if !ok || load.Op != token.MUL {
		return s.unsupported(call.Pos(), "io.ReadAll source is not a directly loaded HTTP Request.Body")
	}
	field, ok := load.X.(*ssa.FieldAddr)
	if !ok {
		return s.unsupported(call.Pos(), "io.ReadAll source is not a Request.Body field")
	}
	param, ok := field.X.(*ssa.Parameter)
	if !ok {
		return s.unsupported(call.Pos(), "Request receiver is not a direct function parameter")
	}
	ptr, ok := param.Type().(*types.Pointer)
	if !ok {
		return s.unsupported(call.Pos(), "Request receiver is not a pointer")
	}
	named, ok := ptr.Elem().(*types.Named)
	if !ok || named.Obj().Pkg() == nil || named.Obj().Pkg().Path() != "net/http" || named.Obj().Name() != "Request" {
		return s.unsupported(call.Pos(), "receiver type is not net/http.Request")
	}
	st := named.Underlying().(*types.Struct)
	if field.Field >= st.NumFields() || st.Field(field.Field).Name() != "Body" {
		return s.unsupported(call.Pos(), "HTTP request field is not Body")
	}
	// Reject mutations or escapes of the request parameter: there is no heap/alias solver.
	if refs := param.Referrers(); refs != nil {
		for _, u := range *refs {
			switch y := u.(type) {
			case *ssa.DebugRef:
			case *ssa.FieldAddr:
				if st.Field(y.Field).Name() == "Body" {
					if rr := y.Referrers(); rr != nil {
						for _, fu := range *rr {
							if z, ok := fu.(*ssa.UnOp); ok && z.Op == token.MUL {
								continue
							}
							if _, ok := fu.(*ssa.DebugRef); ok {
								continue
							}
							return s.unsupported(fu.Pos(), "Request.Body address is mutated or escapes")
						}
					}
				}
			default:
				return s.unsupported(u.Pos(), "HTTP request parameter escapes the supported direct-field subset")
			}
		}
	}
	return Fact{Status: "TRUE", Origin: "http_request_body", Reason: "the concrete argument is derived from io.ReadAll of the typed HTTP request Body", Evidence: []Evidence{s.evidence(param.Pos(), "parameter has type *net/http.Request"), s.evidence(field.Pos(), "read of net/http.Request.Body"), s.evidence(call.Pos(), "io.ReadAll result index 0 supplies the byte value")}}
}
func (s *slicer) findUnsafeUses() *Evidence {
	// Conservatively inspect every use, including after the sink; this can reject
	// harmless code but cannot silently accept a potentially mutated source slice.
	queue := []ssa.Value{}
	seen := map[ssa.Value]bool{}
	for v := range s.tracked {
		queue = append(queue, v)
	}
	for len(queue) > 0 {
		v := queue[0]
		queue = queue[1:]
		if seen[v] {
			continue
		}
		seen[v] = true
		refs := v.Referrers()
		if refs == nil {
			continue
		}
		for _, u := range *refs {
			switch x := u.(type) {
			case *ssa.DebugRef:
				continue
			case *ssa.Convert:
				if (isString(x.Type()) && isBytes(x.X.Type())) || (isBytes(x.Type()) && isString(x.X.Type())) {
					continue
				}
			case *ssa.ChangeType:
				if isBytes(x.Type()) {
					queue = append(queue, x)
					continue
				}
			case *ssa.Call:
				if x == s.sink {
					continue
				}
				if b, ok := x.Common().Value.(*ssa.Builtin); ok && (b.Name() == "len" || b.Name() == "cap") {
					continue
				}
			case *ssa.BinOp:
				if x.Op == token.EQL || x.Op == token.NEQ {
					continue
				}
			}
			e := s.evidence(u.Pos(), fmt.Sprintf("unmodelled use of tracked byte value: %T (%s)", u, u.String()))
			return &e
		}
	}
	return nil
}
