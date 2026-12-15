"""Correlate negotiated HTTP joint receipts with the actual session observations.

Body and query-parameter proofs use the replay seed for the selected request.
"""
from base64 import urlsafe_b64encode, urlsafe_b64decode
from copy import deepcopy
from hashlib import sha256
import json

from .analysis_protocol import ProtocolError
from .class_protocol import shape_request, _member
from .parser_class_protocol import _decode, parser_class_request, parser_model, witness_bytes
from .value_bindings import control_descriptor
from .profile_bindings import go_symbol_form

EXTENSION = "http-joint/1"
MODEL = "http-admitted-joint/1"
CAPABILITY = "http_argument_joint"


def _require(ok, reason):
    if not ok:
        raise ProtocolError("HTTP joint: " + reason)


def _site(point):
    return tuple(point.get(k) for k in ("file", "sha256", "line", "column"))


def selected_http_case(request):
    condition = request.get("condition", {})
    p = condition.get("parameters", {})
    bindings = {b["id"]: b for b in request.get("bindings", [])}
    index = None
    if condition.get("kind") == "operation" and p.get("state") == "reachable":
        kind, operation_id = "reachable", p.get("subject")
    elif (condition.get("kind") == "data_control"
          and (control_descriptor(request) or {}).get("binding", {}).get("source") == "http_request_input"):
        kind, operation_id = "control", p.get("at")
        index = bindings.get(p.get("subject"), {}).get("selector", {}).get("index")
    elif shape_request(request) is not None:
        kind, operation_id, index = "json_class", p.get("at"), shape_request(request)[1]
    elif parser_class_request(request) is not None:
        kind, operation_id, index = "parser_class", p.get("at"), parser_class_request(request)[2]
    else:
        return None
    operation = bindings.get(operation_id, {}).get("selector", {})
    component = next((c for c in request.get("components", []) if c["id"] == operation.get("component")), {})
    names = operation.get("names", [])
    if len(names) != 1:
        return None
    return kind, index, {"module": component.get("name"), "package": operation.get("package"), "symbol": names[0]}


def _route_source(seed, source):
    route = seed["route"]
    if not source or source == route["source_id"]:
        return True
    if seed["model"] != "http-request-input/1" or not route["request_id"] or not route["source_id"]:
        return False

    def encode(raw):
        return urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    prefix = f"http-query/{encode(route['request_id'].encode())}/{encode(route['source_id'].encode())}/"
    if not source.startswith(prefix):
        return False
    key = source[len(prefix):]
    try:
        return encode(urlsafe_b64decode(key + "=" * (-len(key) % 4))) == key
    except ValueError:
        return False


def _domain(seed, argument):
    source = argument["source_id"]
    return next((d for d in seed["domains"] if d["source_id"] == source), None)


def validate_http_case(response, request):
    case = response["basis"]["http_case"]
    selected = selected_http_case(request)
    _require(selected is not None and request.get("query") == "condition", "case belongs to an unsupported request")
    kind, index, operation = selected
    _require(case["kind"] == kind and case["argument_index"] == index, "case changes the selected condition or argument")
    _require(case["request_id"] == request["request_id"] == response["request_id"]
             and case["snapshot_id"] == request["snapshot_id"] == response["snapshot_id"], "case belongs to another request or snapshot")
    expected_ref = f"{request['snapshot_id']}/{request['request_id']}/http/0"
    _require(case["case_ref"] == expected_ref, "case_ref is not the original observation reference")
    seed = case["seed"]
    _require(seed["operation"] == operation, "seed changes the selected Go declaration")
    declaration = seed["declaration"]
    _require(declaration["module"] == operation["module"]
             and (declaration["package"] == declaration["module"] or declaration["package"].startswith(declaration["module"] + "/")),
             "resolved declaration belongs to a different module")
    form, resolved_form = go_symbol_form(operation["symbol"]), go_symbol_form(declaration["symbol"])
    _require(form == resolved_form and form is not None, "resolved declaration changes the function or method form")
    if form == "function":
        _require(declaration == operation, "a function declaration cannot be renamed by a receiver alias")
    else:
        _require(operation["symbol"].rsplit(".", 1)[-1] == declaration["symbol"].rsplit(".", 1)[-1],
                 "resolved declaration changes the method name")
    _require((go_symbol_form(operation["symbol"]) == "method") == (seed["receiver_id"] is not None),
             "seed receiver does not match the function or method form")
    proof = response["basis"].get("http_path")
    _require(proof is not None, "typed HTTP case requires the corresponding HTTP path proof")
    _require(seed["model"] == proof["model"] and seed["path_id"] == proof["path_id"] and seed["scope"] == proof["scope"], "seed and path proof disagree")
    points = response["basis"]["evidence"]
    _require(_site(seed["call"]) == _site(points[proof["target_evidence"]]), "seed identifies another call")
    _require([_site(p) for p in seed["chain"]] == [_site(points[i]) for i in proof["chain_evidence"]], "seed changes the call chain")
    _require(_site(seed["chain"][-1]) == _site(seed["call"]), "seed chain does not terminate at its call")
    _require(len(seed["arguments"]) == len(seed["argument_sites"]), "argument values and source expressions differ")
    sources = [d["source_id"] for d in seed["domains"]]
    _require(len(sources) == len(set(sources)), "duplicate source domain")
    for d in seed["domains"]:
        _require(d["max_bytes"] is None or d["max_bytes"] >= d["min_bytes"], "individual source domain is empty")
    for argument in seed["arguments"]:
        _decode(argument["value_base64"])
        _decode(argument["suffix_base64"])
        _require(not argument["source_id"] or argument["source_id"] in sources, "argument source has no domain")
    for frame in seed["frames"]:
        names = [v["name"] for v in frame["values"]]
        _require(len(names) == len(set(names)), "duplicate frame value")
        for v in frame["values"]:
            try:
                json.loads(v["value"])
            except (ValueError, RecursionError) as exc:
                raise ProtocolError("HTTP joint: frame value is not canonical symbolic JSON") from exc
    all_points = [seed["call"], *seed["chain"], *seed["argument_sites"], seed["route"]["serving"],
                  *(p for d in seed["domains"] for p in d["constraints"])]
    _require(all(p.get("sha256") for p in all_points), "seed contains evidence without its parsed-source hash")
    if index is None:
        return
    _require(index < len(seed["arguments"]) and index == proof.get("argument_index"), "selected argument is outside the replay seed")
    _require(_site(seed["argument_sites"][index]) == _site(points[proof["argument_evidence"]]), "seed changes the selected argument expression")
    argument = seed["arguments"][index]
    if argument["source_id"].startswith("http-query/"):
        _require(_route_source(seed, argument["source_id"]), "query value belongs to a different request")
    relation = ("unknown" if argument["kind"] not in ("text", "bytes") else
                "independent" if not argument["source_id"] else "identity" if argument["identity"] else "influence")
    _require(relation == proof["byte_relation"], "seed and byte-origin observation disagree")
    class_proof = response["basis"].get("class_property") or response["basis"].get("parser_class")
    if class_proof is None:
        return
    domain = class_proof["domain"]
    if domain["kind"] == "singleton":
        value = domain.get("value")
        expected = value.encode("utf-8") if value is not None else _decode(domain["value_base64"])
        _require(not argument["source_id"] and expected == _decode(argument["value_base64"]), "class singleton differs from the replay argument")
    elif domain["kind"] == "http_body":
        source = _domain(seed, argument)
        suffix = domain.get("suffix", "").encode("utf-8") if "class_property" in response["basis"] else _decode(domain["suffix_base64"])
        _require(source is not None and source["min_bytes"] == domain.get("min_bytes", 0)
                 and source["max_bytes"] == domain.get("max_bytes") and suffix == _decode(argument["suffix_base64"]),
                 "class domain differs from the same-path argument domain")


def remember_http_case(cache, request, response):
    """Store copies only after all protocol and snapshot checks succeeded."""
    case = response.get("basis", {}).get("http_case")
    if case is None:
        return
    row = {"case_ref": case["case_ref"], "request_id": request["request_id"],
           "request": deepcopy(request), "response": deepcopy(response)}
    old = cache.get(case["case_ref"])
    _require(old is None or old == row, "case reference was reused for different bytes or semantics")
    cache[case["case_ref"]] = row


def require_recorded_http_cases(request, cache):
    for ref in request["cases"]:
        _require(ref in cache, f"case {ref!r} is absent from this session")
        _require(cache[ref]["request"]["snapshot_id"] == request["snapshot_id"], "case belongs to another snapshot")


def validate_http_joint(response, request, cache=None):
    """Validate complete receipts first; the outcome checker is shared below."""
    # Imported here to avoid a wire-protocol import cycle.
    from .wire_protocol import validate_request, validate_response
    proof = response["basis"]["http_joint"]
    _require(request.get("query") == "joint_feasibility", "joint proof requires a joint query")
    _require(proof["case_refs"] == request["cases"] and proof["bindings"] == request["bindings"]
             and proof["constraints"] == request["constraints"], "proof changes selected references, bindings or constraints")
    receipts = proof["cases"]
    _require([r["case_ref"] for r in receipts] == request["cases"], "proof cases differ from the selected case order")
    for row in receipts:
        rq, rs = row["request"], row["response"]
        _require(rq.get("query") == "condition" and "http_joint" not in rs.get("basis", {}), "nested joint receipts are not conditions")
        validate_request(rq)
        validate_response(rs, rq)
        case = rs.get("basis", {}).get("http_case")
        _require(case is not None and row["case_ref"] == case["case_ref"] and row["request_id"] == rq["request_id"], "receipt does not identify its original case")
        _require(rq["snapshot_id"] == request["snapshot_id"] and rq["project_ref"] == request["project_ref"], "receipt changes the snapshot or build selection")
        if cache is not None:
            _require(cache.get(row["case_ref"]) == row, "receipt differs from the immutable session observation")
    original_points = {_site(point) for row in receipts for point in row["response"]["basis"]["evidence"]}
    _require(all(_site(point) in original_points for point in response["basis"]["evidence"]),
             "joint evidence does not resolve to a selected original observation")
    validate_http_joint_outcome(response, request)


def validate_http_joint_outcome(response, request):
    proof = response["basis"]["http_joint"]
    rows = proof["cases"]
    cases = [r["response"]["basis"]["http_case"] for r in rows]
    code, status = proof["outcome_code"], response["status"]
    _require(response["basis"]["code"] == "http_joint_" + code, "basis code differs from the joint outcome")
    exact_constraint = request["constraints"] == [{"kind": "same_path", "cases": request["cases"]}]
    unsupported = len(cases) < 2 or bool(request.get("external_refs")) or not exact_constraint or all(c["argument_index"] is None for c in cases)
    if code == "unsupported_combination":
        _require(status == "UNKNOWN" and unsupported, "unsupported_combination does not describe this query")
        _require(proof["seed"] is None and proof["argument_index"] is None and proof["common_witness"] is None,
                 "unsupported combination cannot assert a common variant")
        return
    _require(not unsupported, "query constraints or case combination are outside the negotiated HTTP slice")
    wanted_bindings = {}
    for row in rows:
        p = row["request"]["condition"]["parameters"]
        operation = p["subject"] if row["request"]["condition"]["kind"] == "operation" else p["at"]
        wanted_bindings[operation] = "shared_http_call"
        if row["response"]["basis"]["http_case"]["argument_index"] is not None:
            wanted_bindings[p["subject"]] = "shared_http_argument"
    _require(request["bindings"] == wanted_bindings, "query does not bind exactly the recorded operation and argument bindings")
    positive = all(row["response"]["status"] == "TRUE" for row in rows)
    indices = {c["argument_index"] for c in cases if c["argument_index"] is not None}
    selected_index = next(iter(indices)) if len(indices) == 1 else None
    if code == "indeterminate_case":
        _require(status == "UNKNOWN" and not positive, "indeterminate_case requires an unresolved or false individual condition")
    elif code == "incompatible_argument":
        _require(status == "FALSE" and positive and len(indices) > 1, "argument incompatibility requires distinct selected argument indices")
    elif code == "incompatible_context":
        first = cases[0]["seed"]
        conflict = any(s["declaration"] != first["declaration"] or _site(s["call"]) != _site(first["call"])
                       or s["receiver_id"] not in (None, "unknown") and first["receiver_id"] not in (None, "unknown") and s["receiver_id"] != first["receiver_id"]
                       for s in (c["seed"] for c in cases[1:]))
        _require(status == "FALSE" and positive and conflict, "context incompatibility lacks distinct calls, declarations or known receivers")
    elif code == "incompatible_domain":
        _require(status == "FALSE" and positive and selected_index is not None,
                 "domain incompatibility requires definite selected argument cases")
        _require(_domain_contradiction(cases, selected_index), "no proven contradiction in the selected value domains")
    elif code in ("context_not_established", "no_common_witness"):
        _require(status == "UNKNOWN", "uncertain compatibility cannot be promoted to a definite result")
    elif code == "witness_valid":
        _require(status == "TRUE" and positive and selected_index is not None, "positive joint requires individually true selected argument cases")
        _require(proof["argument_index"] == selected_index, "joint witness selects another argument")
        first = cases[0]["seed"]
        _require(first["receiver_id"] != "unknown", "positive joint requires an established method receiver")
        identity_fields = ("model", "scope", "declaration", "call", "chain", "frames", "receiver_id", "route", "arguments", "argument_sites", "domains")
        _require(all(all(c["seed"][k] == first[k] for k in identity_fields) for c in cases),
                 "positive joint lacks identical typed call, route, frames, objects and argument values")
        _require(proof["seed"] == first, "common seed is not the original selected typed execution")
        selected_value = first["arguments"][selected_index]
        _require(_route_source(first, selected_value["source_id"]),
                 "common value comes from a different HTTP request")
        witness = proof["common_witness"]
        _require(witness is not None, "positive joint has no common value witness")
        _validate_common_witness(witness, rows, selected_index)
    else:
        raise ProtocolError("HTTP joint: unsupported outcome code " + repr(code))
    if code != "witness_valid":
        _require(proof["common_witness"] is None, "a nonpositive joint cannot carry a common witness")
        _require(proof["seed"] is None and proof["argument_index"] is None,
                 "a nonpositive joint cannot assert an agreed execution seed")


def _domain_contradiction(cases, index):
    minimum, maximum = 0, None
    singletons = set()
    for case in cases:
        seed = case["seed"]
        value = seed["arguments"][index]
        if value["kind"] not in ("text", "bytes"):
            return False
        if not value["source_id"]:
            singletons.add(_decode(value["value_base64"]))
        else:
            d = _domain(seed, value)
            if d is None:
                return False
            # Domains bound the source before appending the suffix. Compare
            # output lengths when asking whether one argument can satisfy both.
            suffix_size = len(_decode(value["suffix_base64"]))
            minimum = max(minimum, d["min_bytes"] + suffix_size)
            if d["max_bytes"] is not None:
                bound = d["max_bytes"] + suffix_size
                maximum = bound if maximum is None else min(maximum, bound)
    if len(singletons) > 1 or maximum is not None and maximum < minimum:
        return True
    if singletons:
        value = next(iter(singletons))
        for case in cases:
            seed = case["seed"]
            argument = seed["arguments"][index]
            if argument["source_id"]:
                domain = _domain(seed, argument)
                suffix = _decode(argument["suffix_base64"])
                if not value.endswith(suffix):
                    return True
                preimage = value[:-len(suffix)] if suffix else value
                if len(preimage) < domain["min_bytes"] or domain["max_bytes"] is not None and len(preimage) > domain["max_bytes"]:
                    return True
    return False


def _validate_common_witness(witness, rows, index):
    if witness["kind"] == "parser_recipe":
        model, _ = parser_model()
        _require(witness.get("recipe_id") == model["recipe"]["id"] and "value_base64" not in witness,
                 "common parser witness identifies another recipe")
        data = witness_bytes(model)
    else:
        _require("recipe_id" not in witness and "value_base64" in witness, "explicit common witness lacks its exact bytes")
        data = _decode(witness["value_base64"])
    _require(witness["byte_length"] == len(data) and witness["sha256"] == sha256(data).hexdigest(),
             "common witness bytes differ from their length or SHA-256")
    source_values = []
    property_kinds = set()
    for row in rows:
        basis = row["response"]["basis"]
        case = basis["http_case"]
        seed, argument = case["seed"], case["seed"]["arguments"][index]
        _require(argument["kind"] in ("text", "bytes"), "joint witness does not describe a supported byte value")
        if argument["source_id"]:
            source = _domain(seed, argument)
            suffix = _decode(argument["suffix_base64"])
            _require(source is not None and data.endswith(suffix), "common witness has no same-path source preimage")
            preimage = data[:-len(suffix)] if suffix else data
            _require(len(preimage) >= source["min_bytes"] and (source["max_bytes"] is None or len(preimage) <= source["max_bytes"]),
                     "common witness violates a selected source constraint")
        else:
            _require(data == _decode(argument["value_base64"]), "common witness changes a fixed actual argument")
            preimage = data
        source_values.append(preimage)
        if "class_property" in basis:
            property_kinds.add("json")
            shape = basis["class_property"]
            try:
                text = data.decode("utf-8")
            except UnicodeError as exc:
                raise ProtocolError("HTTP joint: JSON witness contains non-UTF-8 bytes") from exc
            _require(_member(text), "common witness fails a selected JSON class predicate")
            if shape["interpretation"] == "actual":
                _require(shape["domain"]["kind"] == "singleton" and shape["domain"]["value"] == text,
                         "actual property cannot be satisfied by substituting a feasible value")
        if "parser_class" in basis:
            property_kinds.add("parser_recipe")
            model, _ = parser_model()
            _require(data == witness_bytes(model) and witness["kind"] == "parser_recipe", "common witness lacks the parser-class membership basis")
    _require(all(s == source_values[0] for s in source_values), "selected observations require different preimages of the common value")
    preimage = source_values[0]
    _require(witness["source_byte_length"] == len(preimage) and witness["source_sha256"] == sha256(preimage).hexdigest(),
             "common source preimage differs from its length or SHA-256")
    _require(witness["kind"] in property_kinds if property_kinds else witness["kind"] == "admitted_bytes",
             "common witness kind does not match the selected properties")
