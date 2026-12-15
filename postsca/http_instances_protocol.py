"""Negotiated finite HTTP/local invocation search and immutable selection receipts."""
from copy import deepcopy

from .analysis_protocol import ProtocolError
from .profile_bindings import go_symbol_form

EXTENSION = "http-instances/1"
QUERY = "http_instances"
SCOPE = "bounded_main_and_admitted_http/1"
DEFAULT_LIMITS = {"max_steps": 4096, "max_instances": 128}


def _require(test, reason):
    if not test:
        raise ProtocolError("HTTP instances: " + reason)


def _site(point):
    return tuple(point.get(k) for k in ("file", "sha256", "line", "column"))


def operation_selection(request):
    condition = request.get("condition", {})
    parameters = condition.get("parameters", {})
    binding_id = parameters.get("subject") if condition.get("kind") == "operation" else parameters.get("at")
    binding = next((b for b in request.get("bindings", []) if b["id"] == binding_id), {})
    selector = binding.get("selector", {})
    component = next((c for c in request.get("components", []) if c["id"] == selector.get("component")), {})
    if (binding.get("kind") != "operation" or selector.get("kind") != "symbol"
            or component.get("ecosystem") != "Go" or len(selector.get("names", [])) != 1):
        return None
    return binding_id, {"module": component["name"], "package": selector["package"], "symbol": selector["names"][0]}


def enumeration_request(condition_request, *, limits=None):
    result = deepcopy(condition_request)
    result["query"] = QUERY
    if limits is not None:
        result["limits"] = deepcopy(limits)
    from .wire_protocol import validate_request
    validate_request(result)
    return result


def base_request(request):
    """Validate extension fields, returning a copy for the immutable base schema."""
    _require(isinstance(request, dict), "request must be an object")
    result = dict(request)
    if result.get("query") == QUERY:
        _require("instance_ref" not in result, "an enumeration cannot select an earlier instance")
        _require(not result.get("external_refs"), "the finite search does not consume external observations")
        condition = result.get("condition", {})
        _require(condition.get("kind") == "operation" and condition.get("parameters", {}).get("state") == "reachable",
                 "enumeration requires an operation/reachable template")
        _require(operation_selection(result) is not None, "enumeration needs one typed Go symbol binding")
        limits = result.pop("limits", DEFAULT_LIMITS)
        _require(isinstance(limits, dict) and set(limits) <= set(DEFAULT_LIMITS), "unknown instance traversal limit")
        for key, value in limits.items():
            _require(type(value) is int and 1 <= value <= DEFAULT_LIMITS[key], f"invalid limits.{key}")
        result["query"] = "condition"
    if "instance_ref" in result:
        value = result.pop("instance_ref")
        _require(result.get("query") == "condition" and isinstance(value, str) and bool(value),
                 "instance_ref is supported only on condition requests")
    return result


def validate_enumeration(response, request):
    from .wire_protocol import _shape
    _require(isinstance(response, dict), "response must be an object")
    if response.get("status") == "ERROR":
        _shape("response", response)
    else:
        _shape("http-instances-response", response)
    for key in ("protocol_version", "request_id", "snapshot_id"):
        _require(response.get(key) == request[key], f"response changes {key}")
    if response["status"] == "ERROR":
        return
    proof = response["basis"]["instances"]
    selection = operation_selection(request)
    _require(selection is not None and proof["binding_id"] == selection[0], "search identifies another operation binding")
    scope = proof["inspected_scope"]
    _require(scope["package"] == request["project_ref"]["package"], "search scope changes the package selection")
    _require(scope["limits"] == {**DEFAULT_LIMITS, **request.get("limits", {})}, "search changes requested traversal limits")
    complete = proof["search_complete"] and proof["states_complete"]
    _require(complete == (not proof["reasons"]), "incomplete traversal needs reasons; complete traversal cannot retain stop reasons")
    records = proof["instances"]
    _require(len(records) <= scope["limits"]["max_instances"], "enumeration exceeds its recorded instance limit")
    for ordinal, record in enumerate(records):
        expected = f"{request['snapshot_id']}/{request['request_id']}/instance/{ordinal}"
        _require(record["ordinal"] == ordinal and record["instance_ref"] == expected, "instance reference/ordinal is not its original enumeration position")
        _require(_site(record["chain"][-1]) == _site(record["call"]), "instance call chain ends at a different call")
        points = [record["call"], *record["chain"]]
        _require(all(p.get("sha256") for p in points), "instance evidence lacks parsed-source SHA-256")
        seed = record["seed"]
        _require((seed is not None) == (record["scope"] == "admitted_request"), "HTTP execution seed scope differs from the enumerated instance")
        if seed is not None:
            _require(seed["operation"] == selection[1], "enumerated seed changes the requested operation")
            _require(seed["scope"] == record["scope"] and _site(seed["call"]) == _site(record["call"])
                     and seed["chain"] == record["chain"], "enumerated seed changes the call or context chain")
            declaration = seed["declaration"]
            _require(declaration["module"] == selection[1]["module"], "enumerated declaration belongs to another module")
            _require(go_symbol_form(declaration["symbol"]) == go_symbol_form(selection[1]["symbol"]),
                     "enumerated declaration changes function/method form")


def remember_enumeration(cache, request, response):
    if response["status"] != "OK":
        return
    # One private receipt for the entire enumeration avoids quadratic copies
    # while preserving a separate immutable snapshot from the returned object.
    receipt = {"request": deepcopy(request), "response": deepcopy(response)}
    for record in receipt["response"]["basis"]["instances"]["instances"]:
        row = {**receipt, "instance": record}
        old = cache.get(record["instance_ref"])
        _require(old is None or old == row, "an instance reference was rebound to another search or context")
        cache[record["instance_ref"]] = row


def require_instance(request, cache):
    reference = request["instance_ref"]
    _require(reference in cache, "selected instance is absent from this session")
    row = cache[reference]
    original = row["request"]
    _require(request["snapshot_id"] == original["snapshot_id"] and request["project_ref"] == original["project_ref"],
             "selected instance belongs to another snapshot or build")
    selection, wanted = operation_selection(request), operation_selection(original)
    _require(selection is not None and wanted is not None and selection[1] == wanted[1],
             "selected condition identifies another operation than the enumeration")
    return row


def validate_instance_response(response, request, cache=None):
    from .wire_protocol import _shape
    _require(isinstance(response, dict), "response must be an object")
    proof = response.get("basis", {}).get("instance")
    selected = request.get("instance_ref")
    if selected is None:
        _require(proof is None, "unselected condition received an instance receipt")
        return
    if response.get("status") == "ERROR" and proof is None:
        return
    _require(proof is not None, "selected condition lacks its instance receipt")
    _shape("http-instance", proof)
    _require(proof["instance_ref"] == selected and proof["snapshot_id"] == request["snapshot_id"],
             "condition receipt changes the instance or snapshot")
    prefix = f"{request['snapshot_id']}/{proof['enumeration_request_id']}/instance/"
    _require(selected.startswith(prefix) and selected[len(prefix):].isdigit(), "instance receipt changes its enumeration request")
    if cache is None:
        return
    row = require_instance(request, cache)
    _require(proof["enumeration_request_id"] == row["request"]["request_id"], "condition receipt identifies another enumeration")
    record = row["instance"]
    basis = response["basis"]
    case = basis.get("http_case")
    if case is not None:
        _require(record["seed"] is not None and case["seed"] == record["seed"], "condition case changes the immutable enumerated seed")
    path = basis.get("http_path")
    if path is not None:
        points = basis["evidence"]
        _require(path["scope"] == record["scope"] and _site(points[path["target_evidence"]]) == _site(record["call"])
                 and [_site(points[i]) for i in path["chain_evidence"]] == [_site(p) for p in record["chain"]],
                 "condition evidence points to a different enumerated call or chain")
    elif response["status"] in ("TRUE", "FALSE"):
        points = basis["evidence"]
        _require(any(_site(p) == _site(record["call"]) for p in points),
                 "definite selected condition lacks the enumerated call anchor")
        if request["condition"]["kind"] == "operation":
            _require(response["status"] == "TRUE" and [_site(p) for p in points] == [_site(p) for p in record["chain"]],
                     "selected reachability changes the enumerated invocation chain")
        class_proof = basis.get("class_property") or basis.get("parser_class")
        if class_proof is not None:
            _require(_site(points[class_proof["target_evidence"]]) == _site(record["call"]),
                     "selected property refers to another target call")
