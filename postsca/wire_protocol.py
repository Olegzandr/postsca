"""Contract 2.0.0: one condition or selected cases in an identified snapshot."""
from copy import deepcopy
from functools import lru_cache
import json

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from .analysis_protocol import ProtocolError, UnsupportedOperation
from .condition_parameters import validate_condition_parameters
from .decision_json import decision_validation_view, load_decision_document
from .profile_bindings import go_symbol_form, iter_binding_references, valid_go_package
from .profile_resources import ROOT, load_resources
from .profile_validation import json_path, validate_profile
from .value_bindings import control_descriptor
from .class_protocol import validate_class_property
from .parser_class_protocol import parser_catalog, validate_parser_class
from .http_joint_protocol import validate_http_case, validate_http_joint
from .http_instances_protocol import (QUERY as INSTANCES_QUERY, base_request,
    validate_enumeration, validate_instance_response)

VERSION = "2.0.0"
PROFILE_PAIR = ("0.3.0", "0.3.0")
PLANNER_PROFILE_PAIRS = frozenset((PROFILE_PAIR, ("0.4.0", "0.3.0"), ("0.4.1", "0.3.1"),
                                   ("0.4.2", "0.3.2"), ("0.4.3", "0.3.3"), ("0.4.4", "0.3.4"),
                                   ("0.4.5", "0.3.4"), ("0.4.6", "0.3.5"), ("0.4.7", "0.3.6"), ("0.4.8", "0.3.7"), ("0.4.9", "0.3.8"), ("0.4.10", "0.3.9"), ("0.4.11", "0.3.10"), ("0.4.12", "0.3.11"), ("0.4.13", "0.3.12"), ("0.4.14", "0.3.13"), ("0.4.15", "0.3.14"), ("0.4.16", "0.3.15"), ("0.4.17", "0.3.16"), ("0.4.20", "0.3.17"), ("0.4.21", "0.3.18"), ("0.4.22", "0.3.19"), ("0.4.23", "0.3.20"), ("0.4.24", "0.3.21"), ("0.4.25", "0.3.21")))


class UnsupportedGoSymbolOwner(UnsupportedOperation):
    def __init__(self, selectors):
        self.selectors = selectors
        super().__init__("No Go symbol handler verifies ownership of this standard-library or toolchain declaration")


@lru_cache(maxsize=32)
def _validator(name):
    profile, _ = load_resources(*PROFILE_PAIR)
    legacy_response = json.loads((ROOT / "analysis/1.0.0/response.schema.json").read_bytes())
    documents = [profile, legacy_response]
    if name in ("call-coverage", "call-coverage-v2"):
        inventory = "receiver-inventory-v2" if name.endswith("-v2") else "receiver-inventory"
        documents.append(json.loads((ROOT / "analysis" / VERSION / f"{inventory}.schema.json").read_bytes()))
    if name in ("http-joint", "http-instances", "http-instances-response"):
        documents.append(json.loads((ROOT / "analysis/2.0.0/http-case.schema.json").read_bytes()))
    if name == "http-instances-response":
        documents.append(json.loads((ROOT / "analysis/2.0.0/http-instances.schema.json").read_bytes()))
    registry = Registry().with_resources(
        (doc["$id"], Resource.from_contents(doc)) for doc in documents)
    schema = json.loads((ROOT / "analysis" / VERSION / f"{name}.schema.json").read_bytes())
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema, registry=registry)


def _shape(name, document):
    error = next(_validator(name).iter_errors(document), None)
    if error is not None:
        raise ProtocolError(f"Invalid {name} at {error.json_path}: {error.message}")


def _index(rows, label):
    result = {row["id"]: row for row in rows}
    if len(result) != len(rows):
        raise ProtocolError(f"Duplicate {label} id")
    return result


def _joint_links(request):
    cases, bindings = set(request["cases"]), request["bindings"]
    for item in request["constraints"]:
        if item["kind"] == "same_instance":
            if not set(item["bindings"]) <= bindings.keys():
                raise ProtocolError("same_instance references an unknown binding")
            if len({bindings[name] for name in item["bindings"]}) > 1:
                raise ProtocolError("same_instance binding assignments disagree")
        else:
            refs = item.get("cases") or [item["before"], item["after"]]
            if not set(refs) <= cases or len(set(refs)) != len(refs):
                raise ProtocolError("Case constraint requires distinct selected cases")


def _refs(node, definition):
    schema, catalog = load_resources(*PROFILE_PAIR)
    catalog = parser_catalog(catalog)
    try:
        return list(iter_binding_references(node, schema, catalog, definition, require_catalog=True))
    except ValueError as exc:
        raise ProtocolError(str(exc)) from exc


def _condition_links(request):
    _, catalog = load_resources(*PROFILE_PAIR)
    catalog = parser_catalog(catalog)
    components = _index(request["components"], "component")
    bindings = _index(request["bindings"], "binding")
    conditions = _index([request["condition"], *request.get("related_conditions", [])], "condition")

    def targets(node, definition, path):
        refs = _refs(node, definition)
        for ref in refs:
            target = bindings.get(ref.identifier)
            if target is None or (ref.kinds is not None and target["kind"] not in ref.kinds):
                raise ProtocolError(f"Unknown or incompatible binding {ref.identifier!r} at {json_path(path + list(ref.path))}")
        return [ref.identifier for ref in refs]

    edges = {}
    for index, (ident, binding) in enumerate(bindings.items()):
        selector, kind = binding["selector"], binding["kind"]
        edges[ident] = targets(selector, "selector", ["bindings", index, "selector"])
        form = selector["kind"]
        allowed = {"symbol": {"operation"}, "root_context": {"context"}, "receiver": {"object"},
                   "argument": {"value", "object"}, "result": {"value", "object"},
                   "context": {"context"}, "event": {"event"}, "element": {"value", "object"},
                   "member": {"context", "object", "value"}}.get(form)
        if form == "symbol":
            component = components.get(selector["component"])
            if component is None:
                raise ProtocolError("Unknown symbol component")
            if component["ecosystem"] == "Go":
                path, module = selector["package"], component["name"]
                if not valid_go_package(path) or not (path == module or path.startswith(module + "/")):
                    raise ProtocolError("Invalid package for selected Go module")
                if any(go_symbol_form(name) is None for name in selector["names"]):
                    raise ProtocolError("Invalid Go symbol")
        elif form == "role":
            allowed = {catalog["roles"].get(selector["role"], {}).get("kind")}
        elif form == "related":
            allowed = {catalog["relations"].get(selector["relation"], {}).get("to_kind")}
        elif form == "root_context" and selector["name"] not in catalog["root_contexts"]:
            raise ProtocolError("Unknown external context root")
        elif form == "member" and kind == "context" and bindings[selector["of"]]["kind"] != "context":
            raise ProtocolError("Only a context member can yield a context")
        if allowed is not None and kind not in allowed:
            raise ProtocolError(f"Incompatible output kind {kind!r} for selector {form!r}")

    # Resolve only structural edges; a matching string literal is opaque.
    from graphlib import CycleError, TopologicalSorter
    try:
        tuple(TopologicalSorter(edges).static_order())
    except CycleError as exc:
        raise ProtocolError(f"Cyclic binding derivation: {exc}") from exc
    def invalid_parameter(code, path, message):
        raise ProtocolError(f"{code} at {json_path(path)}: {message}")

    for index, condition in enumerate(conditions.values()):
        path = ["condition"] if index == 0 else ["related_conditions", index - 1]
        validate_condition_parameters(condition, path, catalog=catalog, schema_version=PROFILE_PAIR[0],
                                      bindings=bindings, conditions=conditions, error=invalid_parameter)
        targets(condition, "condition", path)


def read_request(raw):
    """Decode original JSON bytes or text before inspecting or sending a wire request."""
    try:
        return load_decision_document(raw)
    except (ValueError, RecursionError) as exc:
        raise ProtocolError(f"Invalid request JSON: {exc}") from exc


def validate_request(request):
    if isinstance(request, (str, bytes)):
        request = read_request(request)
    else:
        try:
            request = decision_validation_view(request)
        except (ValueError, RecursionError) as exc:
            raise ProtocolError(f"Invalid request JSON: {exc}") from exc
    request = base_request(request)
    _shape("request", request)
    path = request["project_ref"]["package"]
    if (path != "." and not path.startswith("./")) or ".." in path.replace("\\", "/").split("/"):
        raise ProtocolError("project_ref.package must remain inside the project")
    for ref in request.get("external_refs", []):
        if ref["snapshot_id"] != request["snapshot_id"]:
            raise ProtocolError("External artifact snapshot_id does not match the request")
    if request["query"] == "joint_feasibility":
        _joint_links(request)
    else:
        _condition_links(request)


def _validate_call_coverage(response, request, extended_coverage):
    basis = response["basis"]
    proof = basis["call_coverage"]
    _shape("call-coverage-v2" if extended_coverage else "call-coverage", proof)
    status = response.get("status")
    if (status not in ("TRUE", "FALSE") or request.get("query") != "condition"
            or "instance_ref" in request or "instance" in basis):
        raise ProtocolError("Call coverage requires a snapshot-wide definite condition result")
    condition = request["condition"]
    params = condition["parameters"]
    sites = proof["receiver_sites"]
    bindings = {b["id"]: b.get("selector", {}) for b in request["bindings"]}
    if condition["kind"] == "operation":
        op = params.get("subject")
        state = params.get("state")
        codes = ("typed_call_absent", "declaring_package_absent") if state in ("reachable", "executed") else ("typed_call_absent",)
        if (state not in ("present", "reachable", "executed") or basis.get("code") not in codes
                or sites or status != "FALSE"):
            raise ProtocolError("Absent operation coverage cannot report a remaining call")
        if state == "executed" and request.get("external_refs"):
            raise ProtocolError("Static execution absence requires a build-only request")
    elif condition["kind"] == "configuration":
        op = params.get("at")
        receiver = bindings.get(params.get("subject"), {})
        if (receiver.get("kind") != "receiver" or receiver.get("of") != op
                or params.get("feature") != "bluemonday.policy.allowed_elements"
                or params.get("operator") != "contains_all" or not sites
                or basis.get("code") != ("receiver_inventory_known" if len(sites) == 1 else "receiver_inventory_all_" + status.lower())
                or len(sites) == 1 and sites[0] != basis.get("receiver_inventory")):
            raise ProtocolError("Receiver coverage does not describe the requested comparison")
    else:
        raise ProtocolError("Call coverage belongs to an unsupported condition")
    symbol = bindings.get(op, {})
    components = {c["id"]: c for c in request["components"]}
    if (symbol.get("kind") != "symbol" or symbol.get("names") != [proof["symbol"]]
            or symbol.get("package") != proof["package"]
            or components.get(symbol.get("component"), {}).get("name") != proof["module"]):
        raise ProtocolError("Call coverage refers to a different profiled operation")
    evidence = basis.get("evidence")
    if (not isinstance(evidence, list) or any(i >= len(evidence) for i in proof["scope_evidence"])
            or not all(isinstance(e, dict) and e.get("sha256") for e in evidence)):
        raise ProtocolError("Call coverage has unresolved build evidence")
    scope_points = [evidence[i] for i in proof["scope_evidence"]]
    if {p.get("function") for p in scope_points} != {pkg + ".<source-scope>" for pkg in proof["packages"]}:
        raise ProtocolError("Call coverage source files do not match the inspected package list")
    if basis["code"] == "declaring_package_absent":
        name = proof["symbol"]
        package = proof["package"]
        declaration = evidence[0].get("function", "")
        if go_symbol_form(name) == "function":
            matches = declaration == package + "." + name
        else:
            # An alias in the same package may select a method of a differently named type.
            matches = (isinstance(declaration, str)
                       and declaration.startswith(("(" + package + ".", "(*" + package + "."))
                       and declaration.endswith(")." + name.rsplit(".", 1)[-1]))
        if not matches or 0 in proof["scope_evidence"] or package in proof["packages"]:
            raise ProtocolError("Package absence requires a separate source location for the selected declaration")
    scope_files = {(p.get("file"), p.get("sha256")) for p in scope_points}
    locations = set()
    for site in sites:
        required = params.get("expected", {}).get("literal")
        if (not isinstance(required, list) or not all(isinstance(x, str) for x in required)
                or set(required).issubset(site["elements"]) != (status == "TRUE") or site["module"] != proof["module"]
                or site["symbol"] != proof["symbol"]):
            raise ProtocolError("Receiver coverage includes a site without the reported comparison result")
        refs = [site["call_evidence"], site["origin_evidence"], *site["mutation_evidence"]]
        if len(set(refs)) != len(refs) or any(i >= len(evidence) for i in refs):
            raise ProtocolError("Receiver coverage has unresolved or ambiguous site evidence")
        call = evidence[site["call_evidence"]]
        location = tuple(call.get(k) for k in ("file", "line", "column", "sha256"))
        if location in locations or (call.get("file"), call.get("sha256")) not in scope_files:
            raise ProtocolError("Receiver coverage counted a repeated or out-of-scope call")
        locations.add(location)


def validate_response(response, request, *, extended_inventory=False, extended_coverage=False):
    if request.get("query") == INSTANCES_QUERY:
        validate_enumeration(response, request)
        return
    original = response
    basis = response.get("basis") if isinstance(response, dict) else None
    if isinstance(basis, dict) and "call_coverage" in basis:
        _validate_call_coverage(response, request, extended_coverage)
        basis = {k: v for k, v in basis.items() if k != "call_coverage"}
        response = {**response, "basis": basis}
    elif isinstance(basis, dict):
        if basis.get("code") in ("receiver_inventory_all_true", "receiver_inventory_all_false", "declaring_package_absent"):
            raise ProtocolError("A build-wide result requires a call coverage proof")
        condition = request.get("condition", {})
        if (condition.get("kind") == "operation" and condition.get("parameters", {}).get("state") == "executed"
                and response.get("status") in ("TRUE", "FALSE")):
            trace_code = "trace_event_observed" if response["status"] == "TRUE" else "trace_run_absent"
            refs = request.get("external_refs", [])
            if basis.get("code") != trace_code or len(refs) != 1 or refs[0].get("kind") != "trace":
                raise ProtocolError("A definite execution result requires a trace or complete static absence proof")
    validate_instance_response(response, request)
    if isinstance(basis, dict) and "instance" in basis:
        basis = {key: value for key, value in basis.items() if key != "instance"}
        response = {**response, "basis": basis}
    http_case = basis.get("http_case") if isinstance(basis, dict) else None
    http_joint = basis.get("http_joint") if isinstance(basis, dict) else None
    if isinstance(basis, dict) and str(basis.get("code", "")).startswith("http_joint_") and http_joint is None:
        raise ProtocolError("HTTP joint outcome requires its correlated proof")
    if http_case is not None or http_joint is not None:
        if http_case is not None and http_joint is not None:
            raise ProtocolError("A condition case cannot also be a joint proof")
        field, proof = ("http_case", http_case) if http_case is not None else ("http_joint", http_joint)
        _shape(field.replace("_", "-"), proof)
        basis = {k: v for k, v in basis.items() if k != field}
        response = {**response, "basis": basis}
    parser_proof = basis.get("parser_class") if isinstance(basis, dict) else None
    if parser_proof is not None:
        if "class_property" in basis:
            raise ProtocolError("Parser-class and shape proofs are mutually exclusive")
        _shape("parser-class", parser_proof)
        validate_parser_class(response, request)
        basis = {k: v for k, v in basis.items() if k != "parser_class"}
        response = {**response, "basis": basis}
    class_proof = basis.get("class_property") if isinstance(basis, dict) else None
    if class_proof is not None:
        _shape("class-property", class_proof)
        validate_class_property(response, request)
        basis = {k: v for k, v in basis.items() if k != "class_property"}
        response = {**response, "basis": basis}
    if (isinstance(basis, dict) and request.get("condition", {}).get("kind") == "data_control"
            and (control_descriptor(request) or {}).get("binding", {}).get("source") == "http_request_input"
            and response.get("status") in ("TRUE", "FALSE") and "http_path" not in basis):
        raise ProtocolError("A definite HTTP control result requires its path proof")
    if isinstance(basis, dict) and "http_path" in basis:
        proof = basis["http_path"]
        _shape("http-path", proof)
        condition = request.get("condition", {})
        params = condition.get("parameters", {})
        points = basis.get("evidence", [])
        indices = proof["chain_evidence"] + [proof["target_evidence"]]
        if "argument_evidence" in proof:
            indices.append(proof["argument_evidence"])
        if (not isinstance(points, list) or any(i >= len(points) for i in indices)
                or proof["chain_evidence"][-1] != proof["target_evidence"]
                or any(not isinstance(point, dict) or not point.get("sha256") for point in points)):
            raise ProtocolError("HTTP path evidence references are unresolved")
        if condition.get("kind") == "operation":
            if (params.get("state") != "reachable" or "argument_index" in proof
                    or basis.get("code") != "reachable_call_chain" or response.get("status") != "TRUE"):
                raise ProtocolError("HTTP path does not support this operation result")
        elif condition.get("kind") == "data_control":
            subject = next((b for b in request["bindings"] if b["id"] == params["subject"]), {})
            if proof.get("argument_index") != subject.get("selector", {}).get("index"):
                raise ProtocolError("HTTP proof identifies a different argument")
            relation = proof["byte_relation"]
            expected = ("TRUE" if relation == "identity" else "FALSE" if relation == "independent"
                        else "TRUE" if relation == "influence" and params["extent"] == "influence" else "UNKNOWN")
            expected_code = ("http_argument_identity" if relation == "identity" else "http_argument_independent" if relation == "independent"
                             else "http_argument_influence" if expected == "TRUE" else "http_argument_unknown")
            if (response.get("status") != expected or basis.get("code") != expected_code
                    or relation in ("identity", "influence") and proof["scope"] != "admitted_request"):
                raise ProtocolError("HTTP status disagrees with the byte relation and requested extent")
        elif condition.get("kind") == "data_property" and (class_proof is not None or parser_proof is not None):
            # Correlated class/domain semantics are independently checked above;
            # a byte-origin relation is not itself proof of class membership.
            pass
        else:
            raise ProtocolError("HTTP path belongs to a different condition kind")
        basis = {k: v for k, v in basis.items() if k != "http_path"}
        response = {**response, "basis": basis}
    if isinstance(basis, dict) and basis.get("code") == "receiver_inventory_known" and "receiver_inventory" not in basis:
        raise ProtocolError("Known receiver configuration requires an inventory")
    if isinstance(basis, dict) and "receiver_inventory" in basis:
        proof = basis["receiver_inventory"]
        _shape("receiver-inventory-v2" if extended_inventory else "receiver-inventory", proof)
        cond = request.get("condition", {})
        params = cond.get("parameters", {})
        symbol = next((b["selector"] for b in request.get("bindings", []) if b["id"] == params.get("at")), {})
        component = next((c for c in request.get("components", []) if c["id"] == symbol.get("component")), {})
        if (cond.get("kind") != "configuration" or params.get("feature") != "bluemonday.policy.allowed_elements"
                or params.get("operator") != "contains_all" or basis.get("code") != "receiver_inventory_known"
                or symbol.get("names") != [proof["symbol"]] or symbol.get("package") != proof["module"]
                or component.get("name") != proof["module"]):
            raise ProtocolError("Receiver inventory does not identify the selected configuration")
        required = params.get("expected", {}).get("literal")
        if not isinstance(required, list) or not all(isinstance(name, str) for name in required):
            raise ProtocolError("Receiver inventory requires a literal list of element names")
        expected = "TRUE" if set(required).issubset(proof["elements"]) else "FALSE"
        if response.get("status") != expected:
            raise ProtocolError("Response status differs from the comparison of the recorded receiver state")
        refs = [proof["call_evidence"], proof["origin_evidence"], *proof["mutation_evidence"]]
        if (len(set(refs)) != len(refs) or not isinstance(basis.get("evidence"), list)
                or any(index >= len(basis["evidence"]) for index in refs)
                or not all(isinstance(ev, dict) and ev.get("sha256") for ev in basis["evidence"])):
            raise ProtocolError("Receiver inventory evidence is unresolved or ambiguous")
        basis = {k: v for k, v in basis.items() if k != "receiver_inventory"}
        response = {**response, "basis": basis}
    additions = {k: basis[k] for k in ("sequence", "protection") if isinstance(basis, dict) and k in basis}
    if additions:
        _shape("recorded-evidence", additions)
        kind = request.get("condition", {}).get("kind")
        if kind not in additions:
            raise ProtocolError("Recorded evidence kind differs from the request")
        if kind == "sequence":
            proof = additions[kind]
            if not any(r["kind"] == "trace" and r["sha256"] == proof["trace_sha256"]
                       for r in request.get("external_refs", [])):
                raise ProtocolError("Sequence evidence refers to a different trace")
            first, second = request["condition"]["parameters"]["events"]
            if (proof["first_binding"], proof["second_binding"], proof["context_binding"]) != (
                    first, second, request["condition"]["parameters"]["context"]):
                raise ProtocolError("Sequence evidence refers to different profile bindings")
        elif not basis.get("observations"):
            raise ProtocolError("Protection evidence must identify its target context records")
        _shape("response", {**response, "basis": {k: v for k, v in basis.items() if k not in additions}})
    else:
        _shape("response", response)
    for key in ("protocol_version", "request_id", "snapshot_id"):
        if response[key] != request[key]:
            raise ProtocolError(f"Response {key} differs from the request")
    documents = {ref["sha256"] for ref in request.get("external_refs", []) if ref["kind"] == "context"}
    for ref in response["basis"].get("observations", []):
        if ref["sha256"] not in documents:
            raise ProtocolError("Observation evidence refers to a different context document")
    if http_case is not None:
        validate_http_case(original, request)
    if http_joint is not None:
        validate_http_joint(original, request)


def _header(query, request_id, snapshot_id, project_ref, external_refs):
    header = {"protocol_version": VERSION, "request_id": request_id, "snapshot_id": snapshot_id,
              "query": query, "project_ref": deepcopy(project_ref)}
    if external_refs is not None:
        header["external_refs"] = deepcopy(external_refs)
    return header


def condition_request(profile, scenario_id, condition_id, *, request_id, snapshot_id,
                      project_ref, external_refs=None):
    """Validate a standalone profile before constructing its wire request."""
    errors = validate_profile(profile)
    if errors:
        raise ProtocolError(f"Invalid profile: {errors[0]}")
    return project_condition(profile, scenario_id, condition_id, request_id=request_id,
                             snapshot_id=snapshot_id, project_ref=project_ref, external_refs=external_refs)


def wire_condition(condition):
    """Projection used both at dispatch and when binding the reply to its profile."""
    return {key: value for key, value in condition.items() if key != "manual_question"}


def project_condition(profile, scenario_id, condition_id, *, request_id, snapshot_id,
                      project_ref, external_refs=None):
    """Project a selected profile snapshot and validate the condition's wire representation."""
    if (profile.get("schema_version"), profile.get("catalog_version")) not in PLANNER_PROFILE_PAIRS:
        raise ProtocolError("Unsupported profile/catalog pair for wire 2.0.0")
    try:
        scenario = _index(profile["scenarios"], "scenario")[scenario_id]
        conditions = _index(scenario["conditions"], "condition")
        condition = conditions[condition_id]
    except KeyError as exc:
        raise ProtocolError(f"Unknown scenario or condition {exc}") from exc
    request = _header("condition", request_id, snapshot_id, project_ref, external_refs)
    selected = [condition]
    if condition["kind"] == "protection":
        selected.append(conditions[condition["parameters"]["input_property"]])
    elif condition["kind"] == "data_control":
        params = condition["parameters"]
        flows = [c for c in conditions.values() if c["kind"] == "data_flow"
                 and c["parameters"]["relation"] == "derived_from"
                 and c["parameters"]["at"] == params["at"] and c["parameters"]["to"] == params["subject"]]
        # Retain the selected profile's source constraints even when they are
        # hypothetical or ambiguous. Dropping them would look like a condition
        # with no source and could silently select a different source model.
        selected.extend(flows)
    # Manual questions belong to the report. The Go wire contract only carries
    # the predicates to execute, including any supporting predicates.
    wire_conditions = [deepcopy(wire_condition(item)) for item in selected]
    if len(wire_conditions) > 1:
        request["related_conditions"] = wire_conditions[1:]
    request["condition"] = wire_conditions[0]
    all_bindings = _index(scenario["bindings"], "binding")
    pending = [ref.identifier for item in selected for ref in _refs(item, "condition")]
    if condition["kind"] == "operation":
        operation = condition["parameters"]["subject"]
        for constraint in scenario.get("constraints", []):
            for ident in constraint["bindings"]:
                if all_bindings[ident]["selector"] == {"kind": "receiver", "of": operation}:
                    pending.append(ident)
    used = set()
    while pending:
        ident = pending.pop()
        if ident not in used:
            used.add(ident)
            pending.extend(ref.identifier for ref in _refs(all_bindings[ident]["selector"], "selector"))
    request["bindings"] = [deepcopy(b) for b in scenario["bindings"] if b["id"] in used]
    request["components"] = [{key: c[key] for key in ("id", "name", "ecosystem")}
                             for c in profile["components"] if c["id"] in scenario["component_refs"]]
    pseudo = {c["id"] for c in request["components"] if c["name"] in {"stdlib", "toolchain"} and c["ecosystem"] == "Go"}
    unsupported = [b["selector"] for b in request["bindings"]
                   if b["selector"]["kind"] == "symbol" and b["selector"]["component"] in pseudo]
    if unsupported:
        raise UnsupportedGoSymbolOwner(unsupported)
    validate_request(request)
    return request


def joint_request(*, request_id, snapshot_id, project_ref, cases, bindings, constraints, external_refs=None):
    request = _header("joint_feasibility", request_id, snapshot_id, project_ref, external_refs)
    request.update(cases=deepcopy(cases), bindings=deepcopy(bindings), constraints=deepcopy(constraints))
    validate_request(request)
    return request
