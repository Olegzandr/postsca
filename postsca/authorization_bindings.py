"""Capabilities for observed access decisions at an explicitly selected Go call."""
from .profile_bindings import go_symbol_form


def authorization_descriptor(request):
    params = request["condition"]["parameters"]
    bindings = {b["id"]: b["selector"] for b in request["bindings"]}
    source = params.get("decision_source")
    if not source or source["operation"] != params["at"]:
        return None
    result = bindings[source["result"]]
    if result["kind"] != "result" or result["of"] != params["at"]:
        return None
    role, resource = bindings[params["principal"]], bindings[params["resource"]]
    if (role != {"kind": "role", "role": "actor.untrusted"} or resource["kind"] != "related"
            or resource["relation"] != "http.credential_resource"):
        return None
    member = bindings[resource["of"]]
    if member["kind"] != "member":
        return None
    while member["kind"] == "member":
        member = bindings[member["of"]]
    if member != {"kind": "root_context", "name": "runtime"}:
        return None
    symbol = bindings[params["at"]]
    if symbol["kind"] != "symbol" or len(symbol["names"]) != 1:
        return None
    component = next(c for c in request["components"] if c["id"] == symbol["component"])
    name = symbol["names"][0]
    form = go_symbol_form(name)
    if component["ecosystem"] != "Go" or not form:
        return None
    symbol_form = "go_function" if form == "function" else "go_pointer_method" if name.startswith("(*") else "go_value_method"
    return {"kind": "authorization", "state": params["decision"],
            "binding": {"symbol": {"form": symbol_form}, "subject": "role_and_related_runtime_member",
                        "at": "same_operation", "source": "observed_arguments_result"}}
