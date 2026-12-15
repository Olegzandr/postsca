// postsca-go-analyzer reports facts for individual typed call contexts.
// It never assigns CVE or scenario verdicts.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"
)

const wrapperPath = "sigs.k8s.io/yaml"

type Request struct {
	Inventory      bool                   `json:"inventory"`
	Directory      string                 `json:"directory"`
	Package        string                 `json:"package"`
	Tags           []string               `json:"tags"`
	Module         string                 `json:"module"`
	Symbol         string                 `json:"symbol"`
	ArgumentIndex  int                    `json:"argument_index"`
	Configurations []ConfigurationRequest `json:"configurations,omitempty"`
	ClassQuery     *ClassQuery            `json:"class_query,omitempty"`
}
type Evidence = protocol.Evidence
type Fact struct {
	Status    string         `json:"status"`
	Reason    string         `json:"reason"`
	Evidence  []Evidence     `json:"evidence"`
	Origin    string         `json:"origin,omitempty"`
	ContextID string         `json:"context_id,omitempty"`
	Proof     map[string]any `json:"proof,omitempty"`
}
type Diagnostic struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}
type Module struct {
	Path    string
	Version string
	Dir     string
	GoMod   string
	Main    bool
	Replace *Module `json:",omitempty"`
}
type Candidate struct {
	ID                 string          `json:"id"`
	Bindings           map[string]any  `json:"bindings"`
	Operation          Fact            `json:"operation"`
	Control            Fact            `json:"control"`
	Shape              Fact            `json:"shape"`
	Joint              Fact            `json:"joint"`
	ConfigurationFacts map[string]Fact `json:"configuration_facts,omitempty"`
}
type Report struct {
	RunStatus      string       `json:"run_status"`
	Diagnostics    []Diagnostic `json:"diagnostics"`
	Modules        []Module     `json:"modules"`
	Candidates     []Candidate  `json:"candidates"`
	SearchComplete bool         `json:"search_complete"`
	StatesComplete bool         `json:"states_complete"`
}

func unknown(reason string) Fact {
	return Fact{Status: "UNKNOWN", Reason: reason, Evidence: []Evidence{}}
}
func fact(status, reason string, ev ...Evidence) Fact {
	if ev == nil {
		ev = []Evidence{}
	}
	return Fact{Status: status, Reason: reason, Evidence: ev}
}

type evidenceSource struct {
	session *program.Session
	fset    *token.FileSet
}

// Coordinates and digest come from the same parser invocation as the SSA.
func (source evidenceSource) at(fn *ssa.Function, pos token.Pos, detail, instruction string) Evidence {
	if !pos.IsValid() && fn != nil {
		pos = fn.Pos()
		detail += " (instruction has no exact source position; location anchors the containing function)"
	}
	e, err := source.session.Evidence(source.fset, pos, detail)
	if err != nil {
		// analyze converts failures during SSA/evidence construction to a
		// technical error. Never attach another file's digest to this fact.
		panic(err)
	}
	e.SSA = instruction
	if fn != nil {
		e.Function = fn.String()
	}
	return e
}
func isFunction(call *ssa.CallCommon, path, name string) bool {
	fn := call.StaticCallee()
	if fn == nil {
		return false
	}
	obj, ok := fn.Object().(*types.Func)
	return ok && obj.Pkg() != nil && obj.Pkg().Path() == path && obj.Name() == name && fn.Signature.Recv() == nil
}
func calls(fn *ssa.Function) []*ssa.Call {
	var out []*ssa.Call
	for _, b := range fn.Blocks {
		for _, in := range b.Instrs {
			if c, ok := in.(*ssa.Call); ok {
				out = append(out, c)
			}
		}
	}
	return out
}
func moduleMetadata(m *packages.Module) Module {
	result := Module{Path: m.Path, Version: m.Version, Dir: m.Dir, GoMod: m.GoMod, Main: m.Main}
	if m.Replace != nil {
		replacement := moduleMetadata(m.Replace)
		result.Replace = &replacement
	}
	return result
}

func moduleInventory(all []*packages.Package) []Module {
	byPath := map[string]Module{}
	for _, pkg := range all {
		if pkg.Module != nil {
			byPath[pkg.Module.Path] = moduleMetadata(pkg.Module)
		}
	}
	modules := make([]Module, 0, len(byPath))
	for _, item := range byPath {
		modules = append(modules, item)
	}
	sort.Slice(modules, func(i, j int) bool { return modules[i].Path < modules[j].Path })
	return modules
}

func analyze(req Request) (result Report) {
	result = Report{RunStatus: "OK", Diagnostics: []Diagnostic{}, Modules: []Module{}, Candidates: []Candidate{}}
	defer func() {
		if recovered := recover(); recovered != nil {
			result.RunStatus = "ERROR"
			result.Diagnostics = append(result.Diagnostics, Diagnostic{"SSA_ERROR", fmt.Sprint(recovered)})
		}
	}()
	if req.Directory == "" || (!req.Inventory && (req.Module == "" || req.Symbol == "" || req.ArgumentIndex < 0)) {
		result.RunStatus = "ERROR"
		result.Diagnostics = append(result.Diagnostics, Diagnostic{"INVALID_REQUEST", "directory is required; analysis also requires module, symbol and a nonnegative argument_index"})
		return
	}
	if req.Package == "" {
		req.Package = "."
	}
	session := program.NewSession(protocol.ProjectRef{Directory: req.Directory, Package: req.Package, Tags: req.Tags})
	loaded, _, err := session.Load(context.Background())
	if err != nil {
		result.RunStatus = "ERROR"
		result.Diagnostics = append(result.Diagnostics, Diagnostic{"LOAD_ERROR", err.Error()})
		return
	}
	all := []*packages.Package{}
	packages.Visit(loaded, nil, func(p *packages.Package) {
		all = append(all, p)
	})
	result.Modules = moduleInventory(all)
	if req.Inventory {
		return
	}
	selected := []*packages.Package{}
	project := map[string]bool{}
	initializationOK := true
	for _, p := range all {
		if p.Module != nil && p.Module.Main {
			project[p.PkgPath] = true
			selected = append(selected, p)
			initializationOK = initializationOK && simpleInitialization(p)
		} else if p.PkgPath == wrapperPath || p.PkgPath == req.Module {
			selected = append(selected, p)
			if p.Module != nil && p.Module.Replace != nil {
				initializationOK = false
			}
		} else if p.Module != nil {
			initializationOK = initializationOK && simpleInitialization(p)
		}
	}
	if req.Module == bluePath && req.Symbol == "(*Policy).Sanitize" {
		baseline := blueBaselineFor(session, all)
		for _, pkg := range all {
			if pkg.Module != nil && pkg.Module.Main {
				result.Candidates = append(result.Candidates, collectBlueConfigurations(req, pkg, baseline, evidenceSource{session, pkg.Fset})...)
			}
		}
		sort.Slice(result.Candidates, func(i, j int) bool { return result.Candidates[i].ID < result.Candidates[j].ID })
		result.Diagnostics = append(result.Diagnostics, Diagnostic{"PARTIAL_SCOPE", "The configuration collector binds one local policy to each typed Sanitize call; reachability, input, output context and complete search/state coverage are not established"})
		return
	}
	prog, roots := ssautil.Packages(selected, ssa.SanityCheckFunctions)
	prog.Build()
	var wrapper, target *ssa.Package
	mains := []*ssa.Function{}
	for _, p := range roots {
		if p == nil {
			continue
		}
		if p.Pkg.Path() == wrapperPath {
			wrapper = p
		}
		if p.Pkg.Path() == req.Module {
			target = p
		}
		if p.Pkg.Name() == "main" {
			if main := p.Func("main"); main != nil {
				mains = append(mains, main)
			}
		}
	}
	source := evidenceSource{session, prog.Fset}
	forward := verifyForwarding(source, wrapper, target, req)
	functions := ssautil.AllFunctions(prog)
	for fn := range functions {
		if fn.Pkg == nil || !project[fn.Pkg.Pkg.Path()] || len(fn.Blocks) == 0 {
			continue
		}
		for _, call := range calls(fn) {
			direct := isFunction(call.Common(), req.Module, req.Symbol)
			viaWrapper := isFunction(call.Common(), wrapperPath, "YAMLToJSON")
			if !direct && !viaWrapper {
				continue
			}
			result.Candidates = append(result.Candidates, inspectCandidate(req, source, fn, call, direct, forward, mains, initializationOK))
		}
	}
	sort.Slice(result.Candidates, func(i, j int) bool { return result.Candidates[i].ID < result.Candidates[j].ID })
	// The current adapter proves individual contexts. It makes no claim that
	// dynamic dispatch, arbitrary helpers or every execution state were covered.
	result.Diagnostics = append(result.Diagnostics, Diagnostic{"PARTIAL_SCOPE", "Search/state completeness is not established outside the supported call contexts"})
	result.Diagnostics = append(result.Diagnostics, Diagnostic{"EXECUTION_MODEL", "Positive reachability assumes normal Go standard-library/selected-dependency initialization, successful local listener startup on a free port and a finite successful I/O operation; no deployment availability or CPU timing is proved"})
	return
}

func simpleInitialization(p *packages.Package) bool {
	for _, file := range p.Syntax {
		for _, decl := range file.Decls {
			if f, ok := decl.(*ast.FuncDecl); ok && f.Name.Name == "init" {
				return false
			}
			if g, ok := decl.(*ast.GenDecl); ok && g.Tok == token.VAR {
				for _, spec := range g.Specs {
					v := spec.(*ast.ValueSpec)
					for _, value := range v.Values {
						if p.TypesInfo.Types[value].Value == nil {
							return false
						}
					}
				}
			}
		}
	}
	return true
}

func inspectCandidate(req Request, source evidenceSource, fn *ssa.Function, call *ssa.Call, direct bool, forward Forwarding, mains []*ssa.Function, initializationOK bool) Candidate {
	location := source.at(fn, call.Pos(), "Application call selecting this target context", call.String())
	rel, _ := filepath.Rel(req.Directory, location.File)
	identity := fmt.Sprintf("%s:%d:%d:%s:%s:%s:%d", filepath.ToSlash(rel), location.Line, location.Column, location.SHA256, req.Module, req.Symbol, req.ArgumentIndex)
	sum := sha256.Sum256([]byte(identity))
	id := "call:" + hex.EncodeToString(sum[:12])
	c := Candidate{ID: id, Bindings: map[string]any{}, Operation: unknown("No supported entry path proven"), Control: unknown("Argument origin not proven"), Shape: unknown("Input class not proven"), Joint: unknown("One compatible context has not been proven")}
	callBinding := map[string]any{"id": id, "kind": "operation", "symbol": req.Module + "." + req.Symbol, "location": nil, "application_call": location, "declaration": nil}
	argumentBinding := map[string]any{"id": id + ":argument", "kind": "value", "index": req.ArgumentIndex, "ssa": "", "origin_ssa": ""}
	context := map[string]any{"id": id + ":context", "kind": "context", "entry": "", "handler": "", "call_chain": []Evidence{}, "constraints": []string{}, "source_sha256": map[string]string{}}
	c.Bindings["call"], c.Bindings["argument"], c.Bindings["context"] = callBinding, argumentBinding, context
	actor := map[string]any{"id": id + ":actor", "kind": "principal", "role": "actor.untrusted", "status": "UNKNOWN", "model": "No concrete untrusted-client context proved", "context_ref": id + ":context"}
	c.Bindings["actor"] = actor
	if direct {
		callBinding["location"] = location
		if terminal := call.Common().StaticCallee(); terminal != nil {
			callBinding["declaration"] = source.at(terminal, terminal.Pos(), "Requested target declaration", terminal.String())
		}
	}
	index := req.ArgumentIndex
	if !direct {
		index = 0
	}
	if index >= len(call.Common().Args) {
		c.Operation = unknown("Requested argument index is outside the call signature")
		return c
	}
	arg := call.Common().Args[index]
	argumentBinding["origin_ssa"] = arg.String()
	if direct {
		argumentBinding["ssa"] = arg.String()
	}
	if !direct && !forward.OK {
		c.Operation = unknown(forward.Reason)
		c.Operation.Evidence = forward.Evidence
		return c
	}
	if !direct {
		callBinding["location"] = forward.Invocation
		callBinding["declaration"] = forward.Declaration
		argumentBinding["ssa"] = forward.ArgumentSSA
	}
	path := proveEntry(source, fn, call, mains, initializationOK)
	c.Operation = path.Fact
	if c.Operation.Status == "TRUE" && !direct {
		c.Operation.Evidence = append(c.Operation.Evidence, forward.Evidence...)
	}
	chain := append([]Evidence{}, c.Operation.Evidence...)
	context["entry"], context["handler"], context["call_chain"] = path.Entry, path.Handler, chain
	context["listener_address"] = path.Listener
	if path.Fact.Status == "TRUE" && path.Handler != "" {
		actor["status"] = "TRUE"
		actor["model"] = "HTTP client outside the application trust boundary; a loopback client is sufficient, external-network exposure is not claimed"
	}
	constraints := []string{"One supported entry prefix and one concrete handler/call context", "Only successful finite I/O error-gate continuations before the call", "At most one direct source read and no unsupported guards, loops, limits or validation", "No tracked byte mutation/escape; wrapper transfer checked on the selected source", "Normal standard-library/dependency initialization and successful local listener startup on a free port are execution-model assumptions", "The attacker model is an untrusted client able to reach this loopback or wildcard listener"}
	context["constraints"] = constraints
	s := slicer{source: source, fn: fn, sinkPos: call.Pos(), sink: call, seen: map[ssa.Value]bool{}, tracked: map[ssa.Value]bool{}}
	c.Control = s.origin(arg)
	if c.Control.Origin != "unresolved" {
		if ev := s.findUnsafeUses(); ev != nil {
			c.Control = unknown("Tracked bytes have a mutation or escape outside the supported subset")
			c.Control.Origin = "unresolved_mutation_or_escape"
			c.Control.Evidence = append(c.Control.Evidence, *ev)
		}
	}
	if c.Control.Status == "TRUE" && (path.Fact.Status != "TRUE" || path.Handler == "") {
		c.Control = unknown("HTTP Request parameter is not linked to a supported registered handler context")
	}
	if req.Module != "gopkg.in/yaml.v2" || req.Symbol != "Unmarshal" || req.ArgumentIndex != 0 {
		c.Shape = unknown("No registered YAML shape contract for this requested API/argument")
	} else if c.Control.Status == "TRUE" && c.Operation.Status == "TRUE" {
		shapeEvidence := append(append([]Evidence{}, chain...), c.Control.Evidence...)
		c.Shape = fact("TRUE", "The same unmodified, unrestricted HTTP byte stream admits finite inputs with arbitrarily nested YAML flow collections along this checked path; no CPU timing threshold or service denial is claimed", shapeEvidence...)
	} else if c.Control.Status == "FALSE" {
		if text, ok := constantText(arg); ok && plainMapping(text) {
			c.Shape = fact("FALSE", "The exact compile-time argument is a plain scalar mapping without flow nesting", location)
		}
	}
	if req.ClassQuery != nil {
		c.Shape = evaluateObservedClass(*req.ClassQuery, c.Shape, id, constraints, location)
	} else if c.Shape.Status == "TRUE" {
		// Older collector clients do not send a class query.
		c.Shape.ContextID = id + ":context"
		c.Shape.Proof = map[string]any{"class": "yaml.scanner_pathological_nesting",
			"constraints": constraints, "argument_binding": id + ":argument"}
	}
	if c.Operation.Status == "TRUE" && c.Control.Status == "TRUE" && c.Shape.Status == "TRUE" {
		c.Joint = fact("TRUE", "All three facts refer to this one registered handler, the same SSA argument and the same checked transfer path", c.Shape.Evidence...)
		c.Joint.ContextID = id + ":context"
		c.Joint.Proof = map[string]any{"call_binding": id, "argument_binding": id + ":argument", "constraints": constraints}
	}
	snapshots := map[string]string{}
	for _, ev := range append(chain, c.Control.Evidence...) {
		if ev.SHA256 != "" {
			snapshots[ev.File] = ev.SHA256
		}
	}
	context["source_sha256"] = snapshots
	if c.Joint.Proof != nil {
		c.Joint.Proof["source_sha256"] = snapshots
	}
	return c
}
func constantText(value ssa.Value) (string, bool) {
	switch v := value.(type) {
	case *ssa.Const:
		if v.Value != nil && v.Value.Kind() == constant.String {
			return constant.StringVal(v.Value), true
		}
	case *ssa.Convert:
		return constantText(v.X)
	case *ssa.ChangeType:
		return constantText(v.X)
	}
	return "", false
}

var scalarMapping = regexp.MustCompile(`^[A-Za-z0-9_-]+:[ \t]+[A-Za-z0-9_. -]+$`)

func plainMapping(text string) bool {
	text = strings.TrimSpace(text)
	if text == "" {
		return false
	}
	for _, line := range strings.Split(text, "\n") {
		if !scalarMapping.MatchString(strings.TrimSuffix(line, "\r")) {
			return false
		}
	}
	return true
}
func main() {
	if len(os.Args) == 3 && os.Args[1] == "--session" {
		os.Exit(runWireSession(os.Stdin, os.Stdout, os.Stderr, os.Args[2]))
	}
	if len(os.Args) == 3 && os.Args[1] == "--check" {
		os.Exit(runCheckProtocol(os.Stdin, os.Stdout, os.Args[2]))
	}
	if len(os.Args) == 2 && os.Args[1] == "--capabilities" {
		os.Exit(runCapabilitiesProtocol(os.Stdin, os.Stdout))
	}
	if len(os.Args) == 2 && os.Args[1] == "--operation" {
		os.Exit(runOperationProtocol(os.Stdin, os.Stdout))
	}
	var req Request
	decoder := json.NewDecoder(os.Stdin)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		json.NewEncoder(os.Stdout).Encode(Report{RunStatus: "ERROR", Diagnostics: []Diagnostic{{"INVALID_REQUEST", err.Error()}}, Modules: []Module{}, Candidates: []Candidate{}})
		os.Exit(2)
	}
	result := analyze(req)
	if err := json.NewEncoder(os.Stdout).Encode(result); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if result.RunStatus == "ERROR" {
		os.Exit(2)
	}
}
