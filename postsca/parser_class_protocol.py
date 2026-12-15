"""Parser-dependent class contracts negotiated as parser-class/1.

The immutable descriptor belongs to the analyzer model, not the CVE profile.
It adds a precise interpretation to the wire validation view without changing
any historical profile/catalog bytes or the independent shape/1 contract.
"""
from base64 import b64decode, b64encode
from copy import deepcopy
from functools import lru_cache
from hashlib import sha256
import json
from pathlib import Path

from .analysis_protocol import ProtocolError

MODEL_PATH = Path(__file__).parent / "go_analyzer/internal/classmodels/yaml_scanner_model.json"


@lru_cache(maxsize=1)
def parser_model():
    data = MODEL_PATH.read_bytes()
    return json.loads(data), sha256(data).hexdigest()


def registered_parser_class(condition):
    model, _ = parser_model()
    p = condition.get("parameters", {})
    if (condition.get("kind") == "data_property" and p.get("feature") == model["feature"]
            and p.get("operator") == "matches_class" and p.get("interpretation") == model["interpretation"]
            and p.get("expected") == {"literal": model["class_id"]}):
        return model
    return None


def parser_class_request(request):
    model = registered_parser_class(request.get("condition", {}))
    if model is None:
        return None
    p = request["condition"]["parameters"]
    bindings = {b["id"]: b for b in request.get("bindings", [])}
    subject, operation = bindings.get(p.get("subject"), {}), bindings.get(p.get("at"), {})
    sel = subject.get("selector", {})
    op = operation.get("selector", {})
    if (subject.get("kind") != "value" or sel.get("kind") != "argument" or sel.get("of") != p["at"]
            or operation.get("kind") != "operation" or op.get("kind") != "symbol"):
        return None
    component = next((c for c in request.get("components", []) if c["id"] == op.get("component")), {})
    return model, p, sel["index"], op, component


def parser_catalog(catalog):
    """Only a local validation overlay; the published catalog is immutable."""
    model, digest = parser_model()
    out = deepcopy(catalog)
    out["features"][model["feature"]] = {
        "condition_kinds": ["data_property"], "subject_kinds": ["value"],
        "value_type": "string", "operators": ["matches_class"], "meaning": model["meaning"],
    }
    out["classes"][model["class_id"]] = {"feature": model["feature"], "meaning": model["meaning"],
        "definition": {"parser_model": model["id"], "sha256": digest}}
    return out


def _decode(value):
    try:
        decoded = b64decode(value, validate=True)
        if b64encode(decoded).decode("ascii") != value:
            raise ValueError("noncanonical base64")
        return decoded
    except (ValueError, TypeError) as exc:
        raise ProtocolError("Parser-class byte value is not canonical base64") from exc


def witness_bytes(model):
    recipe = model["recipe"]
    data = (b"- " + b"[" * recipe["depth"] + b"]" * recipe["depth"] + b"\n") * recipe["repetitions"]
    if len(data) != recipe["byte_length"] or sha256(data).hexdigest() != recipe["sha256"]:
        raise ProtocolError("Registered parser-class recipe does not reproduce its pinned witness")
    return data


def dependency_supported(receipt, model):
    expected = model["dependency"]
    return (receipt["module"] == expected["module"] and receipt["version"] == expected["version"]
            and receipt["replacement"] == "" and receipt["files"] == expected["files"])


def validate_parser_receipts(receipts, inventory):
    """The hello receipt must describe the module inventory of this snapshot."""
    modules = {module["Path"]: module for module in inventory["modules"]}
    for receipt in receipts.values():
        paths = [entry["path"] for entry in receipt["files"]]
        if paths != sorted(set(paths)):
            raise ProtocolError("Parser receipt source paths must be sorted and unique")
        if not receipt["module"]:
            if receipt["version"] or receipt["replacement"] or receipt["files"]:
                raise ProtocolError("An unavailable parser cannot claim source or version receipts")
            continue
        module = modules.get(receipt["module"], {})
        replacement = module.get("Replace", {})
        replaced = replacement.get("Path", "")
        if replacement.get("Version"):
            replaced += "@" + replacement["Version"]
        if not module or receipt["version"] != module.get("Version", "") or receipt["replacement"] != replaced:
            raise ProtocolError("Parser receipt differs from the selected module inventory")


def validate_parser_class(response, request, receipts=None):
    selected = parser_class_request(request)
    if selected is None:
        raise ProtocolError("Parser-class proof belongs to a different request")
    model, p, index, op, component = selected
    _, model_hash = parser_model()
    basis, proof = response["basis"], response["basis"]["parser_class"]
    wanted_code = "parser_class_known" if response.get("status") in ("TRUE", "FALSE") else "parser_class_unknown"
    if basis.get("code") != wanted_code:
        raise ProtocolError("Parser-class basis code disagrees with its status")
    if (proof["model_id"] != model["id"] or proof["model_sha256"] != model_hash
            or proof["model_sources"] != model["sources"]):
        raise ProtocolError("Parser-class model or source references differ from the registered model")
    if (proof["feature"] != p["feature"] or proof["class_id"] != p["expected"]["literal"]
            or proof["interpretation"] != p["interpretation"] or proof["argument_index"] != index):
        raise ProtocolError("Parser-class proof identifies different profile parameters")
    if receipts is not None and proof["dependency"] != receipts.get(model["id"]):
        raise ProtocolError("Parser dependency differs from the parsed snapshot receipt")
    if not proof["reason"].strip() or any(not s.strip() for s in proof["constraints"]):
        raise ProtocolError("Parser-class proof has an empty explanation")
    points = basis.get("evidence", [])
    refs = [*proof["chain_evidence"], proof["target_evidence"], proof["argument_evidence"]]
    if (proof["target_evidence"] == proof["argument_evidence"]
            or proof["chain_evidence"][-1] != proof["target_evidence"]
            or any(i >= len(points) or not points[i].get("sha256") for i in refs)):
        raise ProtocolError("Parser-class evidence references are unresolved or ambiguous")
    target, argument = points[proof["target_evidence"]], points[proof["argument_evidence"]]
    if (target["file"], target["sha256"]) != (argument["file"], argument["sha256"]):
        raise ProtocolError("Parser argument and call refer to different source bytes")
    http = basis.get("http_path")
    if proof["scope"] == "local_main":
        if http is not None:
            raise ProtocolError("A local parser-class proof cannot claim an HTTP scope")
    elif not isinstance(http, dict) or any(http.get(k) != proof[k] for k in (
            "path_id", "scope", "target_evidence", "argument_evidence", "argument_index", "chain_evidence")):
        raise ProtocolError("Parser-class proof is not correlated with the same HTTP path")
    expected = "UNKNOWN"
    operation = model["operation"]
    applicable = (component.get("ecosystem") == "Go" and component.get("name") == operation["module"]
                  and op.get("package") == operation["package"] and op.get("names") == [operation["symbol"]]
                  and index == operation["argument_index"] and dependency_supported(proof["dependency"], model))
    domain, witness = proof["domain"], proof.get("witness")
    source = None
    data = witness_bytes(model)
    if domain["kind"] == "singleton":
        value = _decode(domain["value_base64"])
        if applicable:
            if value == data:
                expected, source = "TRUE", value
            elif all(b < 128 for b in value) and b"[" not in value and b"{" not in value:
                expected = "FALSE"
    elif domain["kind"] == "http_body":
        if proof["scope"] != "admitted_request":
            raise ProtocolError("An arbitrary byte domain requires the admitted-request model")
        minimum, maximum = domain.get("min_bytes", 0), domain.get("max_bytes")
        suffix = _decode(domain["suffix_base64"])
        if maximum is not None and maximum < minimum:
            raise ProtocolError("Parser-class source byte bounds contradict each other")
        if applicable:
            if maximum is not None and maximum + len(suffix) < 2:
                expected = "FALSE"
            elif data.endswith(suffix):
                candidate = data[:-len(suffix)] if suffix else data
                if len(candidate) >= minimum and (maximum is None or len(candidate) <= maximum):
                    expected, source = "TRUE", candidate
    if expected == "TRUE":
        wanted = {"recipe_id": model["recipe"]["id"], "byte_length": len(data), "sha256": sha256(data).hexdigest(),
                  "source_byte_length": len(source), "source_sha256": sha256(source).hexdigest()}
        if witness != wanted:
            raise ProtocolError("Parser-class witness or preimage does not reproduce the registered recipe")
    elif witness is not None:
        raise ProtocolError("Only a supported feasible TRUE may carry a parser-class witness")
    if response["status"] != expected:
        raise ProtocolError("Parser-class status differs from model applicability, domain and witness")
