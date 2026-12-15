"""Semantic checks for a negotiated shape/1 response, separate from its schema."""
import json

from .analysis_protocol import ProtocolError


def shape_request(request):
    condition = request.get("condition", {})
    p = condition.get("parameters", {})
    if (condition.get("kind") != "data_property" or p.get("feature") != "value.string"
            or p.get("operator") != "matches_class" or p.get("expected") != {"literal": "json.array_of_strings"}
            or p.get("interpretation") not in ("actual", "feasible")):
        return None
    binding = next((b for b in request.get("bindings", []) if b["id"] == p.get("subject")), {})
    selector = binding.get("selector", {})
    if binding.get("kind") != "value" or selector.get("kind") != "argument" or selector.get("of") != p.get("at"):
        return None
    return p, selector["index"]


def _bytes(text):
    try:
        return text.encode("utf-8")
    except UnicodeError as exc:
        raise ProtocolError("Class property contains invalid Unicode text") from exc


def _member(text):
    _bytes(text)
    try:
        value = json.loads(text)
    except ValueError:
        return False
    return isinstance(value, list) and all(isinstance(x, str) for x in value)


def validate_class_property(response, request):
    basis, scope = response["basis"], response["basis"]["class_property"]
    selected = shape_request(request)
    if selected is None:
        raise ProtocolError("Class property does not match the requested feature or binding")
    p, index = selected
    if not scope["reason"].strip() or any(not item.strip() for item in scope["constraints"]):
        raise ProtocolError("Class proof requires a reason and nonempty constraint explanations")
    if (scope["class_id"] != p["expected"]["literal"] or scope["interpretation"] != p["interpretation"]
            or scope["argument_index"] != index):
        raise ProtocolError("Class property identifies a different class, interpretation or argument")
    points = basis.get("evidence", [])
    if scope["target_evidence"] == scope["argument_evidence"]:
        raise ProtocolError("Class argument must identify a distinct source expression")
    refs = [*scope["chain_evidence"], scope["target_evidence"], scope["argument_evidence"]]
    if (scope["chain_evidence"][-1] != scope["target_evidence"]
            or any(i >= len(points) or not isinstance(points[i], dict) or not points[i].get("sha256") for i in refs)):
        raise ProtocolError("Class property evidence references are unresolved")
    call, argument = points[scope["target_evidence"]], points[scope["argument_evidence"]]
    if (call["file"], call["sha256"]) != (argument["file"], argument["sha256"]):
        raise ProtocolError("Class argument and call refer to different source bytes")
    http = basis.get("http_path")
    if scope["scope"] == "local_main":
        if http is not None:
            raise ProtocolError("Local class proof must not claim an HTTP scope")
    elif (not isinstance(http, dict) or any(http.get(key) != scope[key] for key in (
            "path_id", "scope", "target_evidence", "argument_evidence", "argument_index", "chain_evidence"))):
        raise ProtocolError("Class property is not linked to the same HTTP argument path")
    d = scope["domain"]
    expected = "UNKNOWN"
    witness, source = scope.get("witness_value"), scope.get("witness_source")
    if d["kind"] == "singleton":
        expected = "TRUE" if _member(d["value"]) else "FALSE"
        if p["interpretation"] == "feasible" and expected == "TRUE" and witness != d["value"]:
            raise ProtocolError("Feasibility witness differs from the singleton value")
        if source is not None:
            raise ProtocolError("A singleton proof has no variable source preimage")
    elif d["kind"] in ("all_strings", "http_body"):
        if scope["scope"] != "admitted_request":
            raise ProtocolError("Arbitrary input requires the admitted-request model")
        minimum, maximum, suffix = d.get("min_bytes", 0), d.get("max_bytes"), d.get("suffix", "")
        suffix_size = len(_bytes(suffix))
        if maximum is not None and maximum < minimum:
            raise ProtocolError("Inconsistent class-domain length bounds")
        if p["interpretation"] == "feasible":
            tail = suffix.rstrip(" \t\r\n")
            disjoint = maximum is not None and maximum + suffix_size < 2 or bool(tail) and not tail.endswith("]")
            if disjoint:
                expected = "FALSE"
            elif witness is not None and source is not None:
                size = len(_bytes(source))
                if (size < minimum or maximum is not None and size > maximum
                        or witness != source + suffix or not _member(witness)):
                    raise ProtocolError("Witness is outside the established source domain or class")
                expected = "TRUE"
    if p["interpretation"] != "feasible" or expected != "TRUE":
        if witness is not None or source is not None:
            raise ProtocolError("A witness is only permitted for feasible TRUE")
    if response["status"] != expected:
        raise ProtocolError("Class status disagrees with the domain and witness")
