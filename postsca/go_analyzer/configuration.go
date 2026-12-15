package main

// The local types.Object tracking is adapted from bluemonday_probe/analyzer/main.go
// in the supplied bluemonday_Bplus_Bminus_experiment.zip. The request-driven
// predicate, audited baseline and protocol bindings are postsca additions.
import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"go/ast"
	"go/constant"
	"go/types"
	"path/filepath"
	"sort"
	"strings"

	"example.org/postsca-go-analyzer/internal/policyconfig"
	"example.org/postsca-go-analyzer/internal/values"
	"golang.org/x/tools/go/packages"
)

const bluePath = policyconfig.Module

type ConfigurationRequest struct {
	ID       string `json:"id"`
	Feature  string `json:"feature"`
	Operator string `json:"operator"`
	Expected any    `json:"expected"`
}
type bluePolicy struct {
	object      types.Object
	ident       *ast.Ident
	origin      *ast.CallExpr
	owner       ast.Node
	block       *ast.BlockStmt
	mutations   []*ast.CallExpr
	unsupported []Evidence
}
type blueScanner struct {
	source   evidenceSource
	pkg      *packages.Package
	parents  map[ast.Node]ast.Node
	policies map[types.Object]*bluePolicy
	sinks    []*ast.CallExpr
}
type blueBaseline = policyconfig.Baseline

func collectBlueConfigurations(req Request, pkg *packages.Package, baseline blueBaseline, source evidenceSource) []Candidate {
	s := &blueScanner{source: source, pkg: pkg, parents: map[ast.Node]ast.Node{}, policies: map[types.Object]*bluePolicy{}}
	for _, file := range pkg.Syntax {
		var stack []ast.Node
		ast.Inspect(file, func(n ast.Node) bool {
			if n == nil {
				stack = stack[:len(stack)-1]
				return true
			}
			if len(stack) > 0 {
				s.parents[n] = stack[len(stack)-1]
			}
			stack = append(stack, n)
			return true
		})
	}
	for _, file := range pkg.Syntax {
		ast.Inspect(file, func(n ast.Node) bool {
			a, ok := n.(*ast.AssignStmt)
			if !ok || len(a.Lhs) != 1 || len(a.Rhs) != 1 {
				return true
			}
			id, ok := a.Lhs[0].(*ast.Ident)
			if !ok {
				return true
			}
			call, ok := a.Rhs[0].(*ast.CallExpr)
			if !ok || !s.isUGC(call) {
				return true
			}
			obj := pkg.TypesInfo.ObjectOf(id)
			if obj == nil || !isBluePolicy(obj.Type()) {
				return true
			}
			owner, block := s.enclosingFunction(a)
			if old := s.policies[obj]; old != nil {
				old.unsupported = append(old.unsupported, s.ev(a, "Multiple assignments to the same policy binding"))
				return true
			}
			p := &bluePolicy{object: obj, ident: id, origin: call, owner: owner, block: block}
			if pkg.TypesInfo.Defs[id] == nil || s.parents[a] != block || owner == nil {
				p.unsupported = append(p.unsupported, s.ev(a, "Origin must be one local declaration directly in its builder function"))
			}
			s.policies[obj] = p
			return true
		})
	}
	for _, p := range s.policies {
		if p.block == nil {
			continue
		}
		ast.Inspect(p.block, func(n ast.Node) bool {
			if _, ok := n.(*ast.FuncLit); ok {
				return false
			}
			switch n.(type) {
			case *ast.IfStmt, *ast.ForStmt, *ast.RangeStmt, *ast.SwitchStmt, *ast.TypeSwitchStmt, *ast.SelectStmt, *ast.BranchStmt, *ast.LabeledStmt:
				p.unsupported = append(p.unsupported, s.ev(n, "Branching or looping in the policy builder is unsupported"))
			}
			return true
		})
	}
	for _, file := range pkg.Syntax {
		ast.Inspect(file, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok {
				if _, name, valid := s.policyMethod(call); valid && name == "Sanitize" {
					s.sinks = append(s.sinks, call)
				}
			}
			id, ok := n.(*ast.Ident)
			if !ok {
				return true
			}
			p := s.policies[pkg.TypesInfo.ObjectOf(id)]
			if p == nil || id == p.ident {
				return true
			}
			if sel, ok := s.parents[id].(*ast.SelectorExpr); ok && sel.X == id {
				if call, ok := s.parents[sel].(*ast.CallExpr); ok && call.Fun == sel {
					if recv, name, valid := s.policyMethod(call); valid && recv == id {
						if name == "Sanitize" {
							return true
						}
						if name == "AllowElements" {
							p.mutations = append(p.mutations, call)
							expr, ok := s.parents[call].(*ast.ExprStmt)
							if !ok || s.parents[expr] != p.block {
								p.unsupported = append(p.unsupported, s.ev(call, "AllowElements must be an unconditional direct statement of the builder"))
							}
							return true
						}
					}
				}
			}
			p.unsupported = append(p.unsupported, s.ev(id, "Unsupported use: reassignment, alias, escape, method value or another policy API"))
			return true
		})
	}
	var result []Candidate
	for _, sink := range s.sinks {
		result = append(result, s.candidate(req, sink, baseline))
	}
	return result
}

func (s *blueScanner) candidate(req Request, sink *ast.CallExpr, baseline blueBaseline) Candidate {
	location := s.ev(sink, "Typed call to (*bluemonday.Policy).Sanitize; the explicit argument index excludes the receiver")
	rel, _ := filepath.Rel(req.Directory, location.File)
	identity := fmt.Sprintf("%s:%d:%d:%s:%s:%s:%d", filepath.ToSlash(rel), location.Line, location.Column, location.SHA256, req.Module, req.Symbol, req.ArgumentIndex)
	digest := sha256.Sum256([]byte(identity))
	id := "call:" + hex.EncodeToString(digest[:12])
	contextID := id + ":context"
	unknownFact := func() Fact {
		return unknown("This adapter checks only receiver configuration; the remaining scenario condition is not implemented")
	}
	c := Candidate{ID: id, Bindings: map[string]any{}, Operation: unknownFact(), Control: unknownFact(), Shape: unknownFact(), Joint: unknownFact(), ConfigurationFacts: map[string]Fact{}}
	callBinding := map[string]any{"id": id, "kind": "operation", "symbol": req.Module + "." + req.Symbol, "location": location, "application_call": location, "declaration": nil}
	c.Bindings["call"] = callBinding
	c.Bindings["argument"] = map[string]any{"id": id + ":argument", "kind": "value", "index": req.ArgumentIndex, "ssa": "", "origin_ssa": ""}
	c.Bindings["actor"] = map[string]any{"id": id + ":actor", "kind": "principal", "role": "actor.untrusted", "status": "UNKNOWN", "context_ref": contextID}
	context := map[string]any{"id": contextID, "kind": "context", "entry": "", "handler": "", "call_chain": []Evidence{location}, "source_sha256": map[string]string{}, "constraints": []string{"Only configuration of the exact typed receiver is checked; invocation reachability, HTTP provenance and output context remain unknown"}}
	c.Bindings["context"] = context
	object := map[string]any{"id": id + ":receiver", "kind": "object", "type": "*" + bluePath + ".Policy", "status": "UNKNOWN", "origin": nil, "sink": location, "context_ref": contextID}
	c.Bindings["object"] = object
	recv, _, _ := s.policyMethod(sink)
	var policy *bluePolicy
	if recv != nil {
		policy = s.policies[s.pkg.TypesInfo.ObjectOf(recv)]
	}
	collected := []Evidence{location}
	reason := "No supported UGCPolicy origin for the exact Sanitize receiver"
	valid := false
	elements := map[string]bool{}
	if policy != nil {
		origin := s.ev(policy.origin, "Typed UGCPolicy origin of this exact local receiver object")
		originRelative, _ := filepath.Rel(req.Directory, origin.File)
		originID := fmt.Sprintf("%s:%d:%d:%s:%s", filepath.ToSlash(originRelative), origin.Line, origin.Column, origin.SHA256, policy.object.Name())
		d := sha256.Sum256([]byte(originID))
		object["id"] = "object:" + hex.EncodeToString(d[:12])
		object["origin"], object["name"] = origin, policy.object.Name()
		collected = append([]Evidence{origin}, collected...)
		problems := append([]Evidence{}, policy.unsupported...)
		owner, _ := s.enclosingFunction(sink)
		cutoff := sink.Pos()
		if owner != policy.owner {
			lit, ok := owner.(*ast.FuncLit)
			if !ok {
				problems = append(problems, s.ev(sink, "Sink is outside the originating builder"))
			} else {
				outer, _ := s.enclosingFunction(lit)
				if outer != policy.owner {
					problems = append(problems, s.ev(sink, "Only one directly capturing closure is supported"))
				}
				cutoff = lit.Pos()
				collected = append(collected, s.ev(lit, "Closure captures the same lexical types.Object; no alias or reassignment is admitted"))
			}
		}
		if policy.origin.Pos() >= cutoff {
			problems = append(problems, s.ev(sink, "Policy origin does not precede this sink or its capturing closure"))
		}
		for name := range baseline.Elements {
			elements[name] = true
		}
		for _, mutation := range policy.mutations {
			collected = append(collected, s.ev(mutation, "Unconditional AllowElements on this exact receiver"))
			if mutation.Pos() >= cutoff {
				problems = append(problems, s.ev(mutation, "Configuration after the sink or closure creation is unsupported"))
			}
			if mutation.Ellipsis.IsValid() {
				problems = append(problems, s.ev(mutation, "Spread arguments are unsupported"))
			}
			for _, arg := range mutation.Args {
				value := s.pkg.TypesInfo.Types[arg].Value
				if value == nil || value.Kind() != constant.String {
					problems = append(problems, s.ev(arg, "AllowElements requires compile-time string constants"))
					continue
				}
				elements[strings.ToLower(constant.StringVal(value))] = true
			}
		}
		collected = append(collected, baseline.Evidence...)
		collected = append(collected, problems...)
		valid = len(problems) == 0 && baseline.OK && req.ArgumentIndex == 0
		if valid {
			object["status"] = "TRUE"
			reason = "Exact typed receiver has an audited UGCPolicy baseline and only unconditional constant AllowElements additions"
		} else if len(problems) > 0 {
			reason = "Unsupported policy construction or receiver use: " + problems[0].Detail
		} else if !baseline.OK {
			reason = baseline.Reason
		} else {
			reason = "Requested explicit argument index is unsupported"
		}
	}
	snapshot := map[string]string{}
	for _, ev := range collected {
		if ev.SHA256 != "" {
			snapshot[ev.File] = ev.SHA256
		}
	}
	context["source_sha256"] = snapshot
	context["call_chain"] = collected
	object["evidence"] = collected
	for _, request := range req.Configurations {
		value := fact("UNKNOWN", reason, collected...)
		value.ContextID = contextID
		value.Proof = map[string]any{"object_binding": object["id"], "call_binding": id, "feature": request.Feature, "operator": request.Operator, "source_sha256": snapshot}
		value.Proof["provider"] = "bluemonday.policy.allowed_elements"
		value.Proof["evaluator"] = "values.CompareLiteral"
		expected, ok := configurationStrings(request.Expected)
		if request.Feature != "bluemonday.policy.allowed_elements" || request.Operator != "contains_all" || !ok {
			value.Reason = "Unsupported configuration feature/operator or expected value; contains_all requires a string array"
		} else if valid {
			missing := []string{}
			for _, name := range expected {
				if !elements[name] {
					missing = append(missing, name)
				}
			}
			names := []string{}
			actual := values.Value{Kind: "set"}
			for name := range elements {
				names = append(names, name)
				actual.Items = append(actual.Items, values.Value{Kind: "string", String: name})
			}
			sort.Strings(names)
			match, err := values.CompareLiteral("value.string_set", request.Operator, actual, expected)
			switch {
			case err != nil:
				value.Reason = err.Error()
			case match:
				value.Status = "TRUE"
				value.Reason = "The same receiver's exact allowed-element set contains every element requested by the profile"
			default:
				value.Status = "FALSE"
				value.Reason = "The audited baseline and complete supported additions lack at least one requested element"
			}
			value.Proof["allowed_elements"] = names
			value.Proof["expected_elements"] = expected
			value.Proof["missing_elements"] = missing
			value.Proof["baseline"] = "UGCPolicy@v1.0.15"
		}
		c.ConfigurationFacts[request.ID] = value
	}
	return c
}

func configurationStrings(value any) ([]string, bool) {
	switch value := value.(type) {
	case []string:
		return value, true
	case []any:
		result := make([]string, 0, len(value))
		for _, item := range value {
			text, ok := item.(string)
			if !ok {
				return nil, false
			}
			result = append(result, text)
		}
		return result, true
	}
	return nil, false
}
func isBluePolicy(t types.Type) bool {
	ptr, ok := t.(*types.Pointer)
	if !ok {
		return false
	}
	named, ok := ptr.Elem().(*types.Named)
	return ok && named.Obj().Pkg() != nil && named.Obj().Pkg().Path() == bluePath && named.Obj().Name() == "Policy"
}
func (s *blueScanner) isUGC(call *ast.CallExpr) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	fn, ok := s.pkg.TypesInfo.Uses[sel.Sel].(*types.Func)
	return ok && fn.Pkg() != nil && fn.Pkg().Path() == bluePath && fn.Name() == "UGCPolicy" && len(call.Args) == 0
}
func (s *blueScanner) policyMethod(call *ast.CallExpr) (*ast.Ident, string, bool) {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return nil, "", false
	}
	selection := s.pkg.TypesInfo.Selections[sel]
	if selection == nil || selection.Kind() != types.MethodVal {
		return nil, "", false
	}
	fn, ok := selection.Obj().(*types.Func)
	if !ok || fn.Pkg() == nil || fn.Pkg().Path() != bluePath {
		return nil, "", false
	}
	sig, ok := fn.Type().(*types.Signature)
	if !ok || sig.Recv() == nil || !isBluePolicy(sig.Recv().Type()) {
		return nil, "", false
	}
	id, _ := sel.X.(*ast.Ident)
	return id, fn.Name(), true
}
func (s *blueScanner) enclosingFunction(node ast.Node) (ast.Node, *ast.BlockStmt) {
	for p := s.parents[node]; p != nil; p = s.parents[p] {
		switch f := p.(type) {
		case *ast.FuncDecl:
			return f, f.Body
		case *ast.FuncLit:
			return f, f.Body
		}
	}
	return nil, nil
}
func (s *blueScanner) ev(node ast.Node, detail string) Evidence {
	ev := s.source.at(nil, node.Pos(), detail, "")
	owner, _ := s.enclosingFunction(node)
	if fn, ok := owner.(*ast.FuncDecl); ok {
		ev.Function = s.pkg.PkgPath + "." + fn.Name.Name
	} else if owner != nil {
		position := s.pkg.Fset.PositionFor(owner.Pos(), false)
		ev.Function = fmt.Sprintf("%s.closure@%d:%d", s.pkg.PkgPath, position.Line, position.Column)
	}
	return ev
}
