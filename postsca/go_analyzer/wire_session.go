package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/types"
	"io"
	"path/filepath"
	"reflect"
	"sort"
	"strings"

	"example.org/postsca-go-analyzer/internal/classmodels"
	"example.org/postsca-go-analyzer/internal/handlers"
	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
	"golang.org/x/tools/go/packages"
)

// A snapshot ID names this process's parsed build, not a mutable directory.
type wireSnapshot struct {
	extendedInventory bool
	extendedCoverage  bool
	httpInstances     bool
	instances         map[string]wireHTTPInstance
	httpJoint         bool
	domainStatic      bool
	httpCases         map[string]httpObservedCase
	parserReceipts    map[string]protocol.ParserDependency
	id                string
	program           *program.Session
	registry          *handlers.Registry
	cases             map[string]observedCase
	requests          map[string][32]byte
}

func (s *wireSnapshot) checkOperation(req OperationRequest) OperationResponse {
	return s.registry.Check(context.Background(), s.program, req)
}

// OperationPresent searches only initial packages. The import closure of this
// exact parse also contains packages that could hide calls outside that search.
type operationScope struct {
	Initial            []string `json:"initial_packages"`
	Outside            []string `json:"outside_initial_packages"`
	Opaque             []string `json:"opaque_initial_packages"`
	OutsideExecutables []string `json:"outside_executable_builds"`
}

func typedSourcesCoverPackage(pkg *packages.Package) bool {
	if len(pkg.OtherFiles) > 0 || len(pkg.Syntax) == 0 || len(pkg.Syntax) != len(pkg.CompiledGoFiles) ||
		pkg.TypesInfo == nil || pkg.IllTyped {
		return false
	}
	for _, file := range pkg.Syntax {
		for _, decl := range file.Decls {
			if f, ok := decl.(*ast.FuncDecl); ok && f.Body == nil {
				return false
			}
		}
	}
	return true
}

func operationSearchScope(initial []*packages.Package, closure map[string]*packages.Package) operationScope {
	scope := operationScope{Initial: []string{}, Outside: []string{}, Opaque: []string{}, OutsideExecutables: []string{}}
	searched := make(map[string]bool, len(initial))
	var executables []*packages.Package
	for _, pkg := range initial {
		searched[pkg.PkgPath] = true
		scope.Initial = append(scope.Initial, pkg.PkgPath)
		if pkg.Name == "main" && pkg.Types != nil {
			if main, ok := pkg.Types.Scope().Lookup("main").(*types.Func); ok {
				sig := main.Signature()
				if sig.Params().Len() == 0 && sig.Results().Len() == 0 {
					executables = append(executables, pkg)
				}
			}
		}
		if !typedSourcesCoverPackage(pkg) {
			scope.Opaque = append(scope.Opaque, pkg.PkgPath)
		}
	}
	for path := range closure {
		if !searched[path] {
			scope.Outside = append(scope.Outside, path)
		}
	}
	// A library selected on its own cannot bound its external callers.
	linked := make(map[string]bool)
	packages.Visit(executables, func(pkg *packages.Package) bool { linked[pkg.PkgPath] = true; return true }, nil)
	for _, path := range scope.Initial {
		if !linked[path] {
			scope.OutsideExecutables = append(scope.OutsideExecutables, path)
		}
	}
	sort.Strings(scope.Initial)
	sort.Strings(scope.Outside)
	sort.Strings(scope.Opaque)
	sort.Strings(scope.OutsideExecutables)
	return scope
}

func (contract wireContract) openProject(open map[string]any) (protocol.ProjectRef, error) {
	if open["protocol_version"] != wireVersion || open["query"] != "open" {
		return protocol.ProjectRef{}, fmt.Errorf("expected protocol_version %s, query open and project_ref", wireVersion)
	}
	for field := range open {
		switch field {
		case "coverage_extension":
			if open[field] != "call-coverage/1" && open[field] != "call-coverage/2" {
				return protocol.ProjectRef{}, fmt.Errorf("unknown call coverage extension")
			}
		case "instances_extension":
			if open[field] != "http-instances/1" {
				return protocol.ProjectRef{}, fmt.Errorf("unknown HTTP instances extension")
			}
		case "joint_extension":
			if open[field] != "http-joint/1" {
				return protocol.ProjectRef{}, fmt.Errorf("unknown HTTP joint extension")
			}
		case "parser_extension":
			if open[field] != "parser-class/1" {
				return protocol.ProjectRef{}, fmt.Errorf("unknown parser-class extension")
			}
		case "shape_extension":
			if open[field] != "shape/1" {
				return protocol.ProjectRef{}, fmt.Errorf("unknown class shape extension")
			}
		case "inventory_extension":
			if open[field] != "receiver-inventory/1" && open[field] != "receiver-inventory/2" {
				return protocol.ProjectRef{}, fmt.Errorf("unknown receiver inventory extension")
			}
		case "http_extension":
			if open[field] != "http-path/1" {
				return protocol.ProjectRef{}, fmt.Errorf("unknown HTTP path extension")
			}
		case "evidence_extension":
			if open[field] != "recorded-checks/1" {
				return protocol.ProjectRef{}, fmt.Errorf("unknown session evidence extension")
			}
		case "domain_static_extension":
			if open[field] != "domain-static/1" {
				return protocol.ProjectRef{}, fmt.Errorf("unknown domain static extension")
			}
		case "query", "protocol_version", "project_ref", "trace_context", "control_context", "target_context", "build_parameters":
		case "allow_partial_observations", "search_repository_settings":
			if _, ok := open[field].(bool); !ok {
				return protocol.ProjectRef{}, fmt.Errorf("%s must be boolean", field)
			}
		default:
			return protocol.ProjectRef{}, fmt.Errorf("unrecognized open field %q", field)
		}
	}
	if err := contract.projectRef.Validate(open["project_ref"]); err != nil {
		return protocol.ProjectRef{}, err
	}
	ref := wireProjectRef(open["project_ref"])
	if !filepath.IsAbs(ref.Directory) {
		return ref, fmt.Errorf("project_ref.directory must be absolute for an open session")
	}
	return ref, validateWirePackage(ref.Package)
}

// The optional documents may be rejected independently. A malformed controller
// envelope is still a protocol error; an empty one requests target identity only.
func observationEnvelope(value any, rawField string, rawRequired bool) (map[string]any, error) {
	ctx, ok := value.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("observation context must be an object")
	}
	if len(ctx) == 0 {
		return ctx, nil
	}
	_, doc := ctx["json_utf8"].(string)
	binary, _ := ctx["binary_sha256"].(string)
	digest := strings.TrimPrefix(binary, "sha256:")
	data, err := hex.DecodeString(digest)
	if !doc || binary == digest || err != nil || len(data) != sha256.Size || hex.EncodeToString(data) != digest {
		return nil, fmt.Errorf("observation context requires json_utf8 and a canonical binary_sha256")
	}
	_, present := ctx[rawField]
	_, raw := ctx[rawField].(string)
	if present && !raw || rawRequired && !present || len(ctx) != 2 && !(len(ctx) == 3 && present) {
		return nil, fmt.Errorf("invalid observation envelope fields or %s", rawField)
	}
	return ctx, nil
}

func (contract wireContract) parseTrace(envelope map[string]any) (*program.RunTrace, string, error) {
	t := &program.RunTrace{}
	if len(envelope) == 0 {
		return t, "", nil
	}
	t.BuildID = envelope["binary_sha256"].(string)
	txt := []byte(envelope["json_utf8"].(string))
	var value map[string]any
	if err := json.Unmarshal(txt, &value); err != nil {
		return nil, "document", err
	}
	if err := contract.trace.Validate(value); err != nil {
		return nil, "document", err
	}
	if err := json.Unmarshal(txt, &t.Document); err != nil {
		return nil, "document", err
	}
	digest := sha256.Sum256(txt)
	t.SHA256 = hex.EncodeToString(digest[:])
	if t.Document.Provenance.Source == "postsca.go.events/v1" {
		raw, ok := envelope["native_utf8"].(string)
		if !ok {
			return nil, "document", fmt.Errorf("native event trace requires its exact recording")
		}
		sum := sha256.Sum256([]byte(raw))
		if t.Document.Provenance.Locator != "sha256:"+hex.EncodeToString(sum[:]) {
			return nil, "raw", fmt.Errorf("native event capture digest differs from trace provenance")
		}
		var recorded map[string]any
		if err := json.Unmarshal([]byte(raw), &recorded); err != nil {
			return nil, "raw", err
		}
		for _, field := range []string{"target_id", "build_id", "run_id", "streams", "objects", "events", "order", "coverage"} {
			if !reflect.DeepEqual(recorded[field], value[field]) {
				return nil, "raw", fmt.Errorf("native capture /%s differs from trace", field)
			}
		}
		t.NativeEvents = true
	} else if _, present := envelope["native_utf8"]; present {
		return nil, "document", fmt.Errorf("unexpected native recording for this trace source")
	}
	if counters, present := envelope["coverage_utf8"].(string); present {
		if err := t.AttachCounters(counters); err != nil {
			return nil, "raw", err
		}
	}
	return t, "", nil
}

func executableOperations(request map[string]any) ([]protocol.Binding, error) {
	raw, exists := request["operations"]
	if !exists && len(request) == 4 {
		return nil, nil
	}
	list, ok := raw.([]any)
	if !ok || len(request) != 5 {
		return nil, fmt.Errorf("invalid executable operation list")
	}
	var result []protocol.Binding
	for _, row := range list {
		fields, ok := row.([]any)
		if !ok || len(fields) != 3 {
			return nil, fmt.Errorf("expected module, package and symbol")
		}
		module, _ := fields[0].(string)
		pkg, _ := fields[1].(string)
		symbol, _ := fields[2].(string)
		if module == "" || pkg == "" || symbol == "" {
			return nil, fmt.Errorf("empty or non-string executable selector")
		}
		result = append(result, protocol.Binding{Module: module, Package: pkg, Symbol: symbol})
	}
	return result, nil
}

// --session accepts one open message followed by v2 requests, emitting a JSON
// object per line. EOF closes the session. Terminal errors emit one diagnostic
// and exit, so a client cannot silently resume on a different snapshot.
func runWireSession(input io.Reader, output, log io.Writer, schemaRoot string) int {
	dec, enc, journal := json.NewDecoder(input), json.NewEncoder(output), json.NewEncoder(log)
	dec.UseNumber()
	openError := func(code string, err error) int {
		enc.Encode(map[string]any{"protocol_version": wireVersion, "status": "ERROR", "basis": emptyWireBasis(code, err.Error())})
		return 2
	}
	contract, err := readContract(schemaRoot)
	if err != nil {
		return openError("schema_error", err)
	}
	var open map[string]any
	if err := dec.Decode(&open); err != nil {
		return openError("invalid_request", err)
	}
	ref, err := contract.openProject(open)
	if err != nil {
		return openError("invalid_request", err)
	}
	var nonce [16]byte
	rand.Read(nonce[:])
	recordedChecks := open["evidence_extension"] == "recorded-checks/1"
	legacyInventory := open["inventory_extension"] == "receiver-inventory/1"
	extendedInventory := open["inventory_extension"] == "receiver-inventory/2"
	extendedCoverage := open["coverage_extension"] == "call-coverage/2"
	inventoryChecks := legacyInventory || extendedInventory
	if extendedInventory && open["coverage_extension"] == "call-coverage/1" {
		return openError("invalid_request", fmt.Errorf("call-coverage/1 cannot carry receiver-inventory/2 sites"))
	}
	httpPaths := open["http_extension"] == "http-path/1"
	classShapes := open["shape_extension"] == "shape/1"
	parserClasses := open["parser_extension"] == "parser-class/1"
	httpJoint := open["joint_extension"] == "http-joint/1"
	httpInstances := open["instances_extension"] == "http-instances/1"
	if httpInstances && !httpPaths {
		return openError("invalid_request", fmt.Errorf("http-instances/1 requires http-path/1"))
	}
	if httpJoint && !httpPaths {
		return openError("invalid_request", fmt.Errorf("http-joint/1 requires http-path/1"))
	}
	snapshot := wireSnapshot{id: hex.EncodeToString(nonce[:]), program: program.NewSession(ref), registry: handlers.SessionWithReaderProtocol(recordedChecks, inventoryChecks, httpPaths, classShapes, parserClasses, legacyInventory),
		extendedInventory: extendedInventory, extendedCoverage: extendedCoverage,
		cases: make(map[string]observedCase), requests: make(map[string][32]byte), httpJoint: httpJoint, httpCases: make(map[string]httpObservedCase), httpInstances: httpInstances, instances: map[string]wireHTTPInstance{}}
	snapshot.program.HTTPPaths = httpPaths
	snapshot.program.CallCoverage = extendedCoverage || open["coverage_extension"] == "call-coverage/1"
	snapshot.program.ClassShapes = classShapes
	snapshot.program.ParserClasses = parserClasses
	snapshot.domainStatic = open["domain_static_extension"] == "domain-static/1"
	snapshot.program.SearchRepositorySettings = open["search_repository_settings"] == true
	initial, dependencies, loadErr := snapshot.program.Load(context.Background())
	if err := journal.Encode(map[string]any{"event": "project_load", "snapshot_id": snapshot.id, "project_ref": ref,
		"project_loads": snapshot.program.LoadCount()}); err != nil {
		return openError("journal_error", err)
	}
	if loadErr != nil {
		return openError("package_load_error", loadErr)
	}
	all := make([]*packages.Package, 0, len(dependencies))
	for _, pkg := range dependencies {
		all = append(all, pkg)
	}
	inventory := Report{RunStatus: "OK", Modules: moduleInventory(all), Diagnostics: []Diagnostic{}, Candidates: []Candidate{}}
	hello := map[string]any{"protocol_version": wireVersion, "status": "OK", "snapshot_id": snapshot.id,
		"project_loads": snapshot.program.LoadCount(), "capabilities": snapshot.registry.Capabilities(), "inventory": inventory,
		"operation_scope": operationSearchScope(initial, dependencies), "joint_capabilities": []string{"local_receiver_pair"}}
	if httpInstances {
		hello["instances_extension"] = "http-instances/1"
	}
	if snapshot.domainStatic {
		hello["domain_static_extension"] = "domain-static/1"
	}
	if snapshot.program.CallCoverage {
		hello["coverage_extension"] = open["coverage_extension"]
		hello["executable_scope_extension"] = "executable-scope/1"
		hello["executable_operations_extension"] = "executable-operations/1"
	}
	if httpJoint {
		hello["joint_extension"] = "http-joint/1"
		hello["joint_capabilities"] = []string{"local_receiver_pair", "http_argument_joint"}
	}
	allowPartial, _ := open["allow_partial_observations"].(bool)
	if recordedChecks {
		hello["evidence_extension"] = open["evidence_extension"]
	}
	if inventoryChecks {
		hello["inventory_extension"] = open["inventory_extension"]
	}
	if httpPaths {
		hello["http_extension"] = "http-path/1"
	}
	if classShapes {
		hello["shape_extension"] = "shape/1"
	}
	if parserClasses {
		snapshot.parserReceipts = handlers.ParserModelReceipts(context.Background(), snapshot.program)
		hello["parser_extension"] = "parser-class/1"
		hello["parser_receipts"] = snapshot.parserReceipts
		hello["parser_models"] = map[string]string{classmodels.ModelID: classmodels.ModelSHA256()}
	}
	rejected := map[string]map[string]string{}
	if raw, ok := open["build_parameters"]; ok {
		params, err := wireBuildParameters(raw, ref)
		if err != nil {
			return openError("invalid_request", err)
		}
		snapshot.program.BuildParameters = params
	}
	if raw, ok := open["target_context"]; ok {
		result, err := contract.attachTargetContext(snapshot.program, raw)
		if err != nil {
			return openError("invalid_request", err)
		}
		if result.identity != nil {
			hello["context_identity"] = result.identity
		}
		if result.observationErr != nil {
			if !allowPartial {
				return openError("invalid_request", result.observationErr)
			}
			rejected["context"] = map[string]string{"part": "document", "reason": result.observationErr.Error()}
		}
	}
	if raw, ok := open["trace_context"]; ok {
		field := "coverage_utf8"
		if _, native := wireMap(raw)["native_utf8"]; native {
			field = "native_utf8"
		}
		envelope, err := observationEnvelope(raw, field, false)
		if err != nil {
			return openError("invalid_request", err)
		}
		t, part, err := contract.parseTrace(envelope)
		if err != nil {
			if !allowPartial {
				return openError("invalid_request", err)
			}
			rejected["trace"] = map[string]string{"part": part, "reason": err.Error()}
		} else {
			t.Expected, err = snapshot.program.TraceIdentity(context.Background())
			if err != nil {
				return openError("snapshot_unavailable", err)
			}
			snapshot.program.RunTrace = t
			hello["trace_identity"] = t.Expected
		}
	}
	if raw, ok := open["control_context"]; ok {
		envelope, err := observationEnvelope(raw, "trials_utf8", true)
		if err != nil {
			return openError("invalid_request", err)
		}
		expected, err := snapshot.program.TraceIdentity(context.Background())
		if err != nil {
			return openError("snapshot_unavailable", err)
		}
		hello["control_identity"] = expected
		if len(envelope) != 0 {
			trials, part, err := program.ParseControlTrials(envelope["json_utf8"].(string),
				envelope["trials_utf8"].(string), envelope["binary_sha256"].(string))
			if err != nil {
				if !allowPartial {
					return openError("invalid_request", err)
				}
				rejected["control_experiment"] = map[string]string{"part": part, "reason": err.Error()}
			} else {
				trials.Expected = expected
				snapshot.program.ControlTrials = trials
			}
		}
	}
	if len(rejected) > 0 {
		hello["rejected_observations"] = rejected
	}
	if err := enc.Encode(hello); err != nil {
		return 2
	}
	for {
		var request, response map[string]any
		err := dec.Decode(&request)
		if err == io.EOF {
			return 0
		}
		if err == nil && request["query"] == "executable_scope" {
			operations, parseErr := executableOperations(request)
			if !snapshot.program.CallCoverage || parseErr != nil || request["protocol_version"] != wireVersion ||
				request["snapshot_id"] != snapshot.id || request["request_id"] != "executable-scope" {
				err = fmt.Errorf("invalid executable scope request")
			} else {
				proof, problem := handlers.ExecutableScope(snapshot.program, ref, operations)
				response = map[string]any{"request_id": request["request_id"], "protocol_version": wireVersion, "snapshot_id": snapshot.id, "status": "OK", "proof": proof}
				if problem != nil {
					response["status"] = "UNKNOWN"
					response["reason"] = problem.Error()
				}
			}
		} else if err == nil && request["query"] == "domain_static_paths" {
			response, err = snapshot.domainPaths(request, ref)
		} else if err == nil {
			response, err = contract.check(request, &snapshot)
		}
		if err != nil {
			response = wireResult(request, "ERROR", emptyWireBasis("invalid_request", err.Error()))
		}
		event := map[string]any{"event": "check", "snapshot_id": snapshot.id, "request_id": response["request_id"],
			"project_loads": snapshot.program.LoadCount(), "status": response["status"]}
		if request["query"] == "joint_feasibility" || request["query"] == "http_instances" || request["instance_ref"] != nil {
			event["request"], event["response"] = request, response
		}
		if err := journal.Encode(event); err != nil {
			return 2
		}
		if err := enc.Encode(response); err != nil || response["status"] == "ERROR" {
			return 2
		}
	}
}
