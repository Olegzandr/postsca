package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"example.org/postsca-go-analyzer/internal/protocol"
	"github.com/santhosh-tekuri/jsonschema/v5"
)

const wireVersion = "2.0.0"

type wireContract struct {
	request, response, projectRef, trace, targetContext *jsonschema.Schema
	recordedEvidence                                    *jsonschema.Schema
	receiverInventory                                   *jsonschema.Schema
	callCoverage                                        *jsonschema.Schema
	receiverInventoryV2, callCoverageV2                 *jsonschema.Schema
	httpPath                                            *jsonschema.Schema
	classProperty                                       *jsonschema.Schema
	parserClass                                         *jsonschema.Schema
	httpCase, httpJoint                                 *jsonschema.Schema
	httpInstancesResponse, httpInstance                 *jsonschema.Schema
	profile, catalog                                    map[string]any
}

func readContract(root string) (wireContract, error) {
	var contract wireContract
	compiler := jsonschema.NewCompiler()
	compiler.LoadURL = func(url string) (io.ReadCloser, error) {
		return nil, fmt.Errorf("unknown local schema %s", url)
	}
	paths := []string{"profiles/0.3.0/profile.schema.json", "analysis/1.0.0/response.schema.json",
		"analysis/2.0.0/call-coverage.schema.json",
		"analysis/2.0.0/call-coverage-v2.schema.json", "analysis/2.0.0/receiver-inventory-v2.schema.json",
		"analysis/2.0.0/request.schema.json", "analysis/2.0.0/response.schema.json", "analysis/2.0.0/trace.schema.json",
		"analysis/2.0.0/context.schema.json", "analysis/2.0.0/recorded-evidence.schema.json", "analysis/2.0.0/receiver-inventory.schema.json", "analysis/2.0.0/http-path.schema.json", "analysis/2.0.0/class-property.schema.json", "analysis/2.0.0/parser-class.schema.json", "analysis/2.0.0/http-case.schema.json", "analysis/2.0.0/http-joint.schema.json", "analysis/2.0.0/http-instances.schema.json", "analysis/2.0.0/http-instances-response.schema.json", "analysis/2.0.0/http-instance.schema.json"}
	for _, name := range paths {
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(name)))
		if err != nil {
			return contract, err
		}
		var doc map[string]any
		if err = json.Unmarshal(data, &doc); err != nil {
			return contract, err
		}
		if strings.HasPrefix(name, "profiles/") {
			contract.profile = doc
		}
		if err = compiler.AddResource(wireText(doc["$id"]), bytes.NewReader(data)); err != nil {
			return contract, err
		}
	}
	var err error
	contract.callCoverage, err = compiler.Compile("urn:postsca:analysis:call-coverage:1")
	if err != nil {
		return contract, err
	}
	contract.callCoverageV2, err = compiler.Compile("urn:postsca:analysis:call-coverage:2")
	if err != nil {
		return contract, err
	}
	contract.receiverInventoryV2, err = compiler.Compile("urn:postsca:analysis:receiver-inventory:2")
	if err != nil {
		return contract, err
	}
	contract.httpInstancesResponse, err = compiler.Compile("urn:postsca:analysis:http-instances-response:1")
	if err != nil {
		return contract, err
	}
	contract.httpInstance, err = compiler.Compile("urn:postsca:analysis:http-instance:1")
	if err != nil {
		return contract, err
	}
	contract.httpCase, err = compiler.Compile("urn:postsca:analysis:http-case:1")
	if err != nil {
		return contract, err
	}
	contract.httpJoint, err = compiler.Compile("urn:postsca:analysis:http-joint:1")
	if err != nil {
		return contract, err
	}
	contract.request, err = compiler.Compile("urn:postsca:analysis:request:" + wireVersion)
	if err != nil {
		return contract, err
	}
	contract.projectRef, err = compiler.Compile("urn:postsca:analysis:request:" + wireVersion + "#/$defs/project")
	if err != nil {
		return contract, err
	}
	contract.response, err = compiler.Compile("urn:postsca:analysis:response:" + wireVersion)
	if err != nil {
		return contract, err
	}
	contract.trace, err = compiler.Compile("urn:postsca:analysis:trace:" + wireVersion)
	if err != nil {
		return contract, err
	}
	contract.recordedEvidence, err = compiler.Compile("urn:postsca:analysis:recorded-evidence:1")
	if err != nil {
		return contract, err
	}
	contract.targetContext, err = compiler.Compile("urn:postsca:analysis:context:" + wireVersion)
	if err != nil {
		return contract, err
	}
	contract.receiverInventory, err = compiler.Compile("urn:postsca:analysis:receiver-inventory:1")
	if err != nil {
		return contract, err
	}
	contract.httpPath, err = compiler.Compile("urn:postsca:analysis:http-path:1")
	if err != nil {
		return contract, err
	}
	contract.classProperty, err = compiler.Compile("urn:postsca:analysis:class-property:1")
	if err != nil {
		return contract, err
	}
	contract.parserClass, err = compiler.Compile("urn:postsca:analysis:parser-class:1")
	if err != nil {
		return contract, err
	}
	catalog, err := os.ReadFile(filepath.Join(root, "catalogs", "0.3.0", "catalog.json"))
	if err != nil {
		return contract, err
	}
	err = json.Unmarshal(catalog, &contract.catalog)
	return contract, err
}

func correlateWireResponse(response, request map[string]any) error {
	for _, key := range []string{"protocol_version", "request_id", "snapshot_id"} {
		if response[key] != request[key] {
			return fmt.Errorf("response %s differs from the request", key)
		}
	}
	return nil
}

func wireResult(request map[string]any, status string, basis protocol.Basis) map[string]any {
	return map[string]any{"protocol_version": wireVersion, "request_id": wireText(request["request_id"]),
		"snapshot_id": wireText(request["snapshot_id"]), "status": status, "basis": basis}
}

func emptyWireBasis(code, reason string) protocol.Basis {
	return protocol.Basis{Code: code, Reason: reason, Evidence: []protocol.Evidence{}}
}

// Project only selectors whose semantics the typed handlers understand.
func projectWireCondition(request wireObject) (OperationRequest, bool) {
	condition := wireMap(request["condition"])
	params := wireMap(condition["parameters"])
	bindings, _ := wireIndex(wireItems(request["bindings"]))
	comps, _ := wireIndex(wireItems(request["components"]))
	binding := bindings[wireText(params["subject"])]
	projected := OperationCondition{ID: wireText(condition["id"]), Kind: wireText(condition["kind"]), State: wireText(params["state"])}
	switch projected.Kind {
	case "operation":
	case "sequence":
		check, ok := projectSequence(params, bindings, comps)
		if !ok {
			return OperationRequest{}, false
		}
		projected.Sequence = check
	case "protection":
		check, ok := projectProtection(params, bindings, comps, wireItems(request["related_conditions"]))
		if !ok {
			return OperationRequest{}, false
		}
		projected.Protection = check
		binding = bindings[wireText(params["protected_operation"])]
	case "authorization":
		check, ok := projectAuthorization(params, bindings)
		if !ok {
			return OperationRequest{}, false
		}
		projected.Authorization = check
		projected.State = wireText(params["decision"])
		binding = bindings[wireText(params["at"])]
	case "environment":
		check, ok := projectEnvironment(params, bindings)
		if !ok {
			return OperationRequest{}, false
		}
		projected.Environment = check
	case "data_control":
		contexts := wireItems(request["related_conditions"])
		actor := bindings[wireText(params["actor"])]
		role := wireMap(actor["selector"])
		if actor["kind"] != "principal" || role["kind"] != "role" || role["role"] != "actor.untrusted" {
			return OperationRequest{}, false
		}
		if len(contexts) == 0 {
			arg := wireMap(binding["selector"])
			if binding["kind"] != "value" || arg["kind"] != "argument" || arg["of"] != params["at"] {
				return OperationRequest{}, false
			}
			projected.Control = &protocol.FiniteControl{Index: argumentIndex(arg["index"]), Actor: "actor.untrusted", Extent: wireText(params["extent"]), SourceModel: "http_request_input"}
			binding = bindings[wireText(params["at"])]
			break
		}
		if len(contexts) != 1 {
			return OperationRequest{}, false
		}
		link := wireMap(contexts[0])
		p := wireMap(link["parameters"])
		if link["kind"] != "data_flow" || p["relation"] != "derived_from" || p["at"] != params["at"] || p["to"] != params["subject"] ||
			wireMap(link["support"])["basis"] == "hypothesis" {
			return OperationRequest{}, false
		}
		from := bindings[wireText(p["from"])]
		res, arg := wireMap(from["selector"]), wireMap(binding["selector"])
		src, ok := wireSymbol(bindings[wireText(res["of"])], comps)
		if !ok || from["kind"] != "value" || res["kind"] != "result" || argumentIndex(res["index"]) != 0 ||
			binding["kind"] != "value" || arg["kind"] != "argument" || arg["of"] != params["at"] {
			return OperationRequest{}, false
		}
		projected.Control = &protocol.FiniteControl{Source: src, Index: argumentIndex(arg["index"]), Actor: wireText(role["role"]), Extent: wireText(params["extent"])}
		binding = bindings[wireText(params["at"])]
	case "data_flow":
		from, to := bindings[wireText(params["from"])], bindings[wireText(params["to"])]
		result, argument := wireMap(from["selector"]), wireMap(to["selector"])
		if from["kind"] != "value" || result["kind"] != "result" || argumentIndex(result["index"]) != 0 ||
			to["kind"] != "value" || argument["kind"] != "argument" || argument["of"] != params["at"] {
			return OperationRequest{}, false
		}
		source, ok := wireSymbol(bindings[wireText(result["of"])], comps)
		if !ok {
			return OperationRequest{}, false
		}
		projected.StringFlow = &protocol.StringFlow{Source: source, Index: argumentIndex(argument["index"]), Relation: wireText(params["relation"])}
		binding = bindings[wireText(params["at"])]
	case "data_property":
		argSelector := wireMap(binding["selector"])
		literal, ok := wireMap(params["expected"])["literal"].(string)
		binding = bindings[wireText(params["at"])]
		op, valid := wireSymbol(binding, comps)
		if valid && protocol.GoSymbolForm(op.Symbol) == "go_function" && argSelector["kind"] == "argument" &&
			argSelector["of"] == params["at"] && params["feature"] == "value.string" &&
			params["operator"] == "eq" && params["interpretation"] == "actual" && ok {
			projected.StringArgument = &protocol.StringArgument{Index: argumentIndex(argSelector["index"]), Literal: literal}
		} else {
			projected.Property, valid = projectProperty(projected.Kind, params, bindings)
			if !valid {
				return OperationRequest{}, false
			}
		}
	case "configuration":
		check, valid := projectProperty(projected.Kind, params, bindings)
		if !valid {
			return OperationRequest{}, false
		}
		projected.Property = check
		binding = bindings[wireText(params["at"])]
	default:
		return OperationRequest{}, false
	}
	if projected.Environment == nil && projected.Sequence == nil {
		target, ok := wireSymbol(binding, comps)
		if !ok {
			return OperationRequest{}, false
		}
		projected.Binding = target
	}
	return OperationRequest{ProtocolVersion: protocol.Version, RequestID: wireText(request["request_id"]),
		ProjectRef: wireProjectRef(request["project_ref"]), Condition: projected}, true
}

func wireSymbol(binding wireObject, comps map[string]wireObject) (OperationBinding, bool) {
	sel := wireMap(binding["selector"])
	names := wireItems(sel["names"])
	comp := comps[wireText(sel["component"])]
	if binding["kind"] != "operation" || sel["kind"] != "symbol" || len(names) != 1 || comp["ecosystem"] != "Go" {
		return OperationBinding{}, false
	}
	return OperationBinding{ID: wireText(binding["id"]), ComponentID: wireText(comp["id"]),
		Module: wireText(comp["name"]), Package: wireText(sel["package"]), Symbol: wireText(names[0])}, true
}

// JSON Schema permits 1, 1.0 and 1e0 as integer indices. An index larger than
// a Go slice can represent cannot identify an actual argument.
func argumentIndex(value any) int {
	key := wireScalarKey(json.Number(fmt.Sprint(value))).(decisionNumber)
	shift, err := strconv.Atoi(key.exponent)
	if err != nil || shift < 0 || shift > 19 || len(key.coefficient)+shift > 19 {
		return -1
	}
	index, err := strconv.Atoi(key.coefficient + strings.Repeat("0", shift))
	if err != nil {
		return -1
	}
	return index
}

func dispatchWire(request map[string]any, snapshot *wireSnapshot) map[string]any {
	if ref := wireText(request["instance_ref"]); ref != "" && snapshot != nil {
		projected, ok := projectWireCondition(request)
		supported := ok && (projected.Condition.Kind == "operation" && projected.Condition.State == "reachable" || projected.Condition.Kind == "data_control" && projected.Condition.Control != nil && projected.Condition.Control.SourceModel == "http_request_input" || projected.Condition.Kind == "data_property" && projected.Condition.Property != nil && projected.Condition.Property.Operator == "matches_class" && projected.Condition.Property.Subject != nil && projected.Condition.Property.Subject.Kind == "argument")
		if !supported {
			record := snapshot.instances[ref]
			basis := emptyWireBasis("unsupported", "No handler evaluates this condition form for an explicitly selected call instance")
			basis.Instance = &protocol.InstanceReceipt{InstanceRef: ref, EnumerationRequestID: record.requestID, SnapshotID: snapshot.id}
			return wireResult(request, "UNKNOWN", basis)
		}
	}
	if request["query"] == "condition" {
		if projected, ok := projectWireCondition(request); ok {
			var observed OperationResponse
			if snapshot == nil {
				observed = checkTypedOperation(projected)
			} else {
				observed = snapshot.checkOperation(projected)
				if ref := wireText(request["instance_ref"]); ref != "" {
					record := snapshot.instances[ref]
					observed.Basis.Instance = &protocol.InstanceReceipt{InstanceRef: ref, EnumerationRequestID: record.requestID, SnapshotID: snapshot.id}
				}
				snapshot.recordCases(request, projected, observed)
				snapshot.recordHTTPCase(request, projected, &observed)
			}
			return wireResult(request, observed.Status, observed.Basis)
		}
	}
	if request["query"] == "joint_feasibility" && snapshot != nil {
		return snapshot.checkJoint(request)
	}
	return wireResult(request, "UNKNOWN", emptyWireBasis("unsupported", "No registered analyzer capability can evaluate this query and binding form"))
}

func wireProjectRef(value any) protocol.ProjectRef {
	project := wireMap(value)
	tags := []string{}
	for _, tag := range wireItems(project["tags"]) {
		tags = append(tags, wireText(tag))
	}
	return protocol.ProjectRef{Directory: wireText(project["directory"]), Package: wireText(project["package"]), Tags: tags}
}

func validateWirePackage(path string) error {
	if path != "." && !strings.HasPrefix(path, "./") {
		return fmt.Errorf("invalid project_ref.package")
	}
	for _, part := range strings.Split(strings.ReplaceAll(path, "\\", "/"), "/") {
		if part == ".." {
			return fmt.Errorf("project_ref.package leaves project")
		}
	}
	return nil
}

func (contract wireContract) check(request map[string]any, snapshot *wireSnapshot) (map[string]any, error) {
	baseRequest, err := instanceBaseRequest(request, snapshot)
	if err != nil {
		return nil, err
	}
	if err := contract.request.Validate(decisionSchemaRequest(baseRequest)); err != nil {
		return nil, err
	}
	project := wireProjectRef(request["project_ref"])
	if err := validateWirePackage(project.Package); err != nil {
		return nil, err
	}
	if snapshot != nil {
		if request["snapshot_id"] != snapshot.id {
			return nil, fmt.Errorf("snapshot_id differs from the open snapshot")
		}
		if !snapshot.program.Matches(project) {
			return nil, fmt.Errorf("project_ref differs from the open snapshot directory, package or build tags")
		}
	}
	for _, ref := range wireItems(request["external_refs"]) {
		if wireMap(ref)["snapshot_id"] != request["snapshot_id"] {
			return nil, fmt.Errorf("external artifact snapshot_id differs from request")
		}
	}
	kind := wireText(wireMap(request["condition"])["kind"])
	if snapshot != nil && (kind == "environment" || kind == "authorization" || kind == "protection") {
		refs := wireItems(request["external_refs"])
		attached := snapshot.program.TargetContext
		if attached != nil {
			if len(refs) != 1 || wireMap(refs[0])["kind"] != "context" || wireMap(refs[0])["sha256"] != attached.SHA256 {
				return nil, fmt.Errorf("external_refs must identify the target context attached to this snapshot")
			}
		} else if len(refs) != 0 {
			return nil, fmt.Errorf("no target context is attached to this snapshot")
		}
	}
	if snapshot != nil && kind == "data_control" {
		refs := wireItems(request["external_refs"])
		trials := snapshot.program.ControlTrials
		projected, ok := projectWireCondition(request)
		httpControl := ok && projected.Condition.Control != nil && projected.Condition.Control.SourceModel == "http_request_input"
		if httpControl {
			if len(refs) != 0 {
				return nil, fmt.Errorf("static HTTP control must not cite a finite trial document")
			}
		} else if trials != nil {
			if len(refs) != 1 || wireMap(refs[0])["kind"] != "context" || wireMap(refs[0])["sha256"] != trials.SHA256 {
				return nil, fmt.Errorf("control request must refer to the exact finite trial document in the open session")
			}
		} else if len(refs) != 0 {
			return nil, fmt.Errorf("control request refers to a missing trial document")
		}
	}
	if snapshot != nil && (kind == "sequence" || wireMap(wireMap(request["condition"])["parameters"])["state"] == "executed") {
		refs := wireItems(request["external_refs"])
		tr := snapshot.program.RunTrace
		if tr != nil && tr.Document != nil {
			if len(refs) != 1 || wireMap(refs[0])["kind"] != "trace" || wireMap(refs[0])["sha256"] != tr.SHA256 {
				return nil, fmt.Errorf("external_refs must identify the trace bytes attached to this session")
			}
		} else if len(refs) != 0 {
			return nil, fmt.Errorf("no trace is attached to the session")
		}
	}
	if err := validateWireLinks(baseRequest, contract.profile, parserCatalog(contract.catalog)); err != nil {
		return nil, err
	}
	if snapshot != nil {
		// Replays of the same request may reuse its immutable observations.
		// Reusing an ID for a different body would rebind an existing case ref.
		body, err := json.Marshal(request)
		if err != nil {
			return nil, err
		}
		id, digest := wireText(request["request_id"]), sha256.Sum256(body)
		if previous, exists := snapshot.requests[id]; exists && previous != digest {
			return nil, fmt.Errorf("request_id %q is already bound to a different request in this snapshot", id)
		}
		snapshot.requests[id] = digest
	}
	if request["query"] == "http_instances" {
		response, err := snapshot.enumerateHTTPInstances(request)
		if err != nil {
			return nil, err
		}
		if err = contract.httpInstancesResponse.Validate(frozenObject(response)); err != nil {
			return nil, err
		}
		return response, correlateWireResponse(response, request)
	}
	if ref := wireText(request["instance_ref"]); ref != "" {
		record := snapshot.instances[ref]
		selection := record.instance.Selection
		snapshot.program.HTTPInstance = &selection
		defer func() { snapshot.program.HTTPInstance = nil }()
	}
	response := dispatchWire(request, snapshot)
	// The schema implementation accepts JSON values, not Go structs.
	output, err := json.Marshal(response)
	if err != nil {
		return nil, err
	}
	var document map[string]any
	if err = json.Unmarshal(output, &document); err != nil {
		return nil, err
	}
	// Validate the optional record against its own contract, then the remaining
	// response against the original strict v2 schema. Return the original bytes' values.
	basis := wireMap(document["basis"])
	if coverage, ok := basis["call_coverage"]; ok {
		if snapshot == nil || !snapshot.program.CallCoverage || request["instance_ref"] != nil || (document["status"] != "FALSE" && document["status"] != "TRUE") || request["query"] != "condition" {
			return nil, fmt.Errorf("call coverage requires a negotiated, snapshot-wide definite condition result")
		}
		schema := contract.callCoverage
		if snapshot.extendedCoverage {
			schema = contract.callCoverageV2
		}
		if err := schema.Validate(coverage); err != nil {
			return nil, err
		}
		delete(basis, "call_coverage")
	}
	if err := contract.validateInstanceResult(request, document, snapshot); err != nil {
		return nil, err
	}
	if err := contract.validateHTTPJointResult(request, document, snapshot); err != nil {
		return nil, err
	}
	delete(basis, "http_case")
	delete(basis, "http_joint")
	delete(basis, "instance")
	if err := contract.validateParserResult(request, document, snapshot); err != nil {
		return nil, err
	}
	delete(basis, "parser_class")
	if err := contract.validateClassResult(request, document, snapshot); err != nil {
		return nil, err
	}
	delete(basis, "class_property")
	if proof, ok := basis["http_path"]; ok {
		if snapshot == nil || !snapshot.program.HTTPPaths {
			return nil, fmt.Errorf("HTTP evidence requires negotiated http-path/1")
		}
		if err := contract.httpPath.Validate(proof); err != nil {
			return nil, err
		}
		delete(basis, "http_path")
	}
	if inventory, ok := basis["receiver_inventory"]; ok {
		if kind != "configuration" || wireMap(wireMap(request["condition"])["parameters"])["feature"] != protocol.PolicyElements {
			return nil, fmt.Errorf("receiver inventory does not belong to the requested configuration")
		}
		schema := contract.receiverInventory
		if snapshot != nil && snapshot.extendedInventory {
			schema = contract.receiverInventoryV2
		}
		if err := schema.Validate(inventory); err != nil {
			return nil, err
		}
		delete(basis, "receiver_inventory")
	}
	for _, name := range []string{"sequence", "protection"} {
		if scope, present := basis[name]; present {
			if name != kind {
				return nil, fmt.Errorf("recorded %s evidence in a %s response", name, kind)
			}
			if err := contract.recordedEvidence.Validate(map[string]any{name: scope}); err != nil {
				return nil, err
			}
			delete(basis, name)
		}
	}
	if err = contract.response.Validate(document); err != nil {
		return nil, err
	}
	return response, correlateWireResponse(response, request)
}

func runCheckProtocol(input io.Reader, output io.Writer, schemaRoot string) int {
	var request, response map[string]any
	decoder := json.NewDecoder(input)
	decoder.UseNumber()
	err := decoder.Decode(&request)
	if err == nil && decoder.Decode(new(any)) != io.EOF {
		err = fmt.Errorf("expected exactly one request")
	}
	code := "invalid_request"
	if err == nil {
		var contract wireContract
		contract, err = readContract(schemaRoot)
		if err != nil {
			code = "schema_error"
		} else {
			response, err = contract.check(request, nil)
		}
	}
	if err != nil {
		response = wireResult(request, "ERROR", emptyWireBasis(code, err.Error()))
	}
	if err := json.NewEncoder(output).Encode(response); err != nil || response["status"] == "ERROR" {
		return 2
	}
	return 0
}
