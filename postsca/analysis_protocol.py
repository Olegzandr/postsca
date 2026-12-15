"""Versioned Python/Go exchange for one operation observation.

This resolves a binding from an existing profile, not a scenario verdict. The
caller remains responsible for profile support and combining conditions.
"""
from functools import lru_cache
import json
from pathlib import Path

from jsonschema import Draft202012Validator

from .profile_bindings import go_symbol_form
from .profile_resources import resolve_resources


PROTOCOL_VERSION = "1.0.0"
SCHEMAS = Path(__file__).resolve().parent / "schemas" / "analysis" / PROTOCOL_VERSION


class ProtocolError(ValueError):
    pass


class UnsupportedOperation(ProtocolError):
    """A profile selection cannot be represented by the single-symbol request."""


@lru_cache(maxsize=None)
def _validator(name, version=PROTOCOL_VERSION):
    schema = json.loads((SCHEMAS.parent / version / f"{name}.schema.json").read_bytes())
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def _validate(name, document, version=PROTOCOL_VERSION):
    error = next(_validator(name, version).iter_errors(document), None)
    if error is not None:
        pointer = "/".join(str(p).replace("~", "~0").replace("/", "~1") for p in error.absolute_path)
        raise ProtocolError(f"Invalid {name} at /{pointer}: {error.message}")


def validate_request(request):
    _validate("request", request)
    package = request["project_ref"]["package"]
    if (package != "." and not package.startswith("./")) or any(
            part == ".." for part in package.replace("\\", "/").split("/")):
        raise ProtocolError("project_ref.package must remain inside the project (. or ./package)")


def validate_response(response, request):
    _validate("response", response)
    _correlate(response, request)


def _correlate(response, request):
    if response["request_id"] != request["request_id"]:
        raise ProtocolError("Response request_id does not match the request")
    if response["protocol_version"] != request["protocol_version"]:
        raise ProtocolError("Response protocol_version does not match the request")


def capabilities_request(request_id):
    request = {"protocol_version": PROTOCOL_VERSION, "request_id": request_id, "query": "capabilities"}
    _validate("capabilities-request", request)
    return request


def _symbol_form(name):
    form = go_symbol_form(name)
    if form == "method":
        return "go_pointer_method" if name.startswith("(*") else "go_value_method"
    return "go_function" if form == "function" else None


def _validate_names(capabilities):
    for capability in capabilities:
        if capability["kind"] != "operation":
            continue
        selector = capability["binding"]["symbol"]
        for name in selector.get("names", []):
            if _symbol_form(name) != selector["form"]:
                raise ProtocolError(f"Capability name {name!r} is invalid for {selector['form']}")


def validate_capabilities_response(response, request):
    _validate("capabilities", response)
    _correlate(response, request)
    _validate_names(response["capabilities"])


def validate_session_capabilities(capabilities, *, extended_inventory=False):
    if not isinstance(capabilities, list):
        raise ProtocolError("Expected an array of session capabilities")
    legacy, recorded, inventory, shapes, parsers = [], [], [], [], []
    for cap in capabilities:
        if isinstance(cap, dict) and cap.get("handler_id") == "data_property.parser_class":
            parsers.append(cap)
            continue
        if isinstance(cap, dict) and cap.get("kind") == "data_property" and cap.get("interpretation") == "feasible":
            shapes.append(cap)
            continue
        if isinstance(cap, dict) and cap.get("handler_id") == "configuration.receiver_inventory":
            inventory.append(cap)
            continue
        group = recorded if isinstance(cap, dict) and cap.get("kind") in ("sequence", "protection") else legacy
        group.append(cap)
    _validate("session-capabilities", legacy, "2.0.0")
    if recorded:
        _validate("recorded-capabilities", recorded, "2.0.0")
    if inventory:
        _validate("inventory-capabilities-v2" if extended_inventory else "inventory-capabilities", inventory, "2.0.0")
    if shapes:
        _validate("shape-capabilities", shapes, "2.0.0")
    if parsers:
        _validate("parser-capabilities", parsers, "2.0.0")
    _validate_names(capabilities)


def matching_capabilities(request, capabilities, *, session=False):
    """Match all dimensions of one registered descriptor in the selected protocol."""
    validate_request(request)
    if session:
        # The handshake already checked this particular session's negotiated version.
        validate_session_capabilities(capabilities, extended_inventory=True)
    else:
        validate_capabilities_response(
            {"protocol_version": PROTOCOL_VERSION, "request_id": request["request_id"],
             "status": "OK", "capabilities": capabilities, "diagnostics": []}, request)
    condition = request["condition"]
    symbol = condition["binding"]["symbol"]
    matches = []
    for capability in capabilities:
        if capability["kind"] != condition["kind"]:
            continue
        constraint = capability["binding"]["symbol"]
        if (condition["state"] == capability["state"]
                and constraint["form"] == _symbol_form(symbol)
                and ("names" not in constraint or symbol in constraint["names"])):
            matches.append(capability)
    return matches


def unsupported_response(request):
    condition = request["condition"]
    return {"protocol_version": PROTOCOL_VERSION, "request_id": request["request_id"],
            "status": "UNKNOWN", "basis": {"code": "unsupported", "evidence": [],
            "reason": f"No registered handler supports {condition['kind']}/{condition['state']} "
                      f"with binding.symbol={condition['binding']['symbol']!r}"}}


def _one(rows, identifier, label):
    if not isinstance(rows, list):
        raise ProtocolError(f"{label} collection must be an array")
    matches = [row for row in rows if isinstance(row, dict) and row.get("id") == identifier]
    if len(matches) != 1:
        raise ProtocolError(f"Expected exactly one {label} with id {identifier!r}; found {len(matches)}")
    return matches[0]


def operation_request(profile, scenario_id, condition_id, *, request_id, project_ref):
    """Resolve a single symbol binding without altering or re-admitting a profile.

    Version 0.2.0 names the package independently of the component/module.
    Earlier profiles retain their module-root package interpretation. Canonical
    method names remain intact for capability matching; they are not functions.
    """
    try:
        resolve_resources(profile["schema_version"], profile["catalog_version"])
        scenario = _one(profile["scenarios"], scenario_id, "scenario")
        condition = _one(scenario["conditions"], condition_id, "condition")
        if condition["kind"] != "operation":
            raise ProtocolError("Only an operation condition is accepted")
        params = condition["parameters"]
        if not isinstance(params, dict) or set(params) != {"subject", "state"}:
            raise ProtocolError("An operation requires exactly subject and state parameters")
        binding = _one(scenario["bindings"], params["subject"], "binding")
        selector = binding["selector"]
        if binding["kind"] != "operation":
            raise UnsupportedOperation("Protocol 1.0.0 requires an operation symbol binding; "
                                       f"binding kind {binding['kind']!r} has no operation executor")
        if selector["kind"] != "symbol":
            raise UnsupportedOperation("Protocol 1.0.0 requires a symbol selector; "
                                       f"selector {selector['kind']!r} has no operation executor")
        extended = profile["catalog_version"] in {"0.2.0", "0.3.0", "0.3.1", "0.3.2", "0.3.3", "0.3.4", "0.3.5", "0.3.6", "0.3.7", "0.3.8", "0.3.9", "0.3.10", "0.3.11", "0.3.12", "0.3.13", "0.3.14", "0.3.15", "0.3.16", "0.3.17", "0.3.18", "0.3.19", "0.3.20", "0.3.21"}
        fields = {"kind", "component", "names"} | ({"package"} if extended else set())
        if set(selector) != fields:
            raise ProtocolError("Unsupported symbol selector parameters")
        names = selector["names"]
        if not isinstance(names, list) or not names:
            raise ProtocolError("Symbol names must be a nonempty array")
        if len(names) != 1:
            raise UnsupportedOperation("Protocol 1.0.0 supports exactly one symbol; "
                                       "a multi-symbol selector has no executor")
        component = _one(profile["components"], selector["component"], "component")
        if component["id"] not in scenario["component_refs"]:
            raise ProtocolError("The binding component is outside the scenario component_refs")
        if component["ecosystem"] != "Go":
            raise UnsupportedOperation("This adapter requires the Go ecosystem")
        package = selector["package"] if extended else component["name"]
        if extended:
            from .profile_bindings import go_symbol_form, valid_go_package
            if go_symbol_form(names[0]) is None:
                raise ProtocolError("The symbol is not a canonical Go function or method")
            if not valid_go_package(package):
                raise ProtocolError("The symbol package is not a valid Go import path")
        request = {
            "protocol_version": PROTOCOL_VERSION,
            "request_id": request_id,
            "project_ref": dict(project_ref),
            "condition": {
                "id": condition["id"], "kind": "operation", "state": params["state"],
                "binding": {"id": binding["id"], "component_id": component["id"],
                            "module": component["name"], "package": package,
                            "symbol": names[0]},
            },
        }
        validate_request(request)
        return request
    except ProtocolError:
        raise
    except (KeyError, TypeError, ValueError) as exc:
        raise ProtocolError(f"Cannot resolve the operation from the profile: {exc}") from exc
