"""Select the v2 forms which relate a local Go result to one argument."""
from .profile_bindings import go_symbol_form


def _go_function(binding, components):
    selector = binding["selector"]
    if (binding["kind"] != "operation" or selector["kind"] != "symbol"
            or len(selector["names"]) != 1 or go_symbol_form(selector["names"][0]) != "function"):
        return None
    component = components[selector["component"]]
    return component["name"] if component["ecosystem"] == "Go" else None


def flow_descriptor(request):
    params = request["condition"]["parameters"]
    bindings = {b["id"]: b for b in request["bindings"]}
    components = {c["id"]: c for c in request["components"]}
    origin, destination = bindings[params["from"]], bindings[params["to"]]
    source, arg = origin["selector"], destination["selector"]
    if (origin["kind"] != "value" or source["kind"] != "result" or source["index"] != 0
            or destination["kind"] != "value" or arg["kind"] != "argument" or arg["of"] != params["at"]):
        return None
    module = _go_function(bindings[source["of"]], components)
    if module is None or _go_function(bindings[params["at"]], components) != module:
        return None
    return {"kind": "data_flow", "relation": params["relation"],
            "binding": {"symbol": {"form": "go_function"}, "subject": "argument",
                        "at": "same_operation", "source": "local_function_result_0"}}


def control_descriptor(request):
    """The profile selects the observed source through its corresponding flow condition."""
    params = request["condition"]["parameters"]
    related = request.get("related_conditions", [])
    if not related:
        bindings = {b["id"]: b for b in request["bindings"]}
        actor = bindings.get(params["actor"], {})
        argument = bindings.get(params["subject"], {})
        operation = bindings.get(params["at"], {})
        selector = operation.get("selector", {})
        names = selector.get("names", [])
        form = go_symbol_form(names[0]) if len(names) == 1 else None
        forms = {"function": "go_function", "method": "go_pointer_method" if names and names[0].startswith("(*") else "go_value_method"}
        if (actor.get("kind") != "principal" or actor.get("selector") != {"kind": "role", "role": "actor.untrusted"}
                or argument.get("kind") != "value" or argument.get("selector", {}).get("kind") != "argument"
                or argument["selector"].get("of") != params["at"] or operation.get("kind") != "operation"
                or selector.get("kind") != "symbol" or form not in forms):
            return None
        component = next((c for c in request["components"] if c["id"] == selector["component"]), {})
        if component.get("ecosystem") != "Go":
            return None
        return {"kind": "data_control", "extent": params["extent"],
                "binding": {"symbol": {"form": forms[form]}, "subject": "argument", "at": "same_operation",
                            "source": "http_request_input", "actor": "actor.untrusted"}}
    if len(related) != 1 or related[0]["kind"] != "data_flow":
        return None
    flow = related[0]
    links = flow["parameters"]
    if (flow["support"]["basis"] == "hypothesis" or links["relation"] != "derived_from"
            or (links["at"], links["to"]) != (params["at"], params["subject"])
            or flow_descriptor({**request, "condition": flow}) is None):
        return None
    actor = next(b for b in request["bindings"] if b["id"] == params["actor"])
    if actor["kind"] != "principal" or actor["selector"] != {"kind": "role", "role": "actor.untrusted"}:
        return None
    return {"kind": "data_control", "extent": params["extent"],
            "binding": {"symbol": {"form": "go_function"}, "subject": "argument", "at": "same_operation",
                        "source": "trial_driver_result_0", "actor": "actor.untrusted"}}
