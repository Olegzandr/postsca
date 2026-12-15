"""Selectors implemented by the finite, observed input-rejection audit."""
from .profile_bindings import go_symbol_form


def protection_descriptor(request):
    p = request["condition"]["parameters"]
    bindings = {row["id"]: row["selector"] for row in request["bindings"]}
    related = request.get("related_conditions", [])
    if len(related) != 1 or related[0]["kind"] != "data_property" or related[0]["id"] != p["input_property"]:
        return None
    prop = related[0]["parameters"]
    pred = p["predicate"]
    if (p["mechanism"] != "input.rejection" or p["at"] != p["protected_operation"]
            or p["protects"] != [prop["subject"]] or prop["at"] != p["at"]
            or prop["interpretation"] != "actual" or prop["feature"] != "value.string"
            or prop["operator"] not in ("eq", "in") or "literal" not in prop["expected"]
            or pred["feature"] != "value.boolean" or pred["operator"] not in ("eq", "ne")
            or type(pred["expected"].get("literal")) is not bool):
        return None
    for ident, kind, operation in ((p["subject"], "argument", p["check"]),
                                   (prop["subject"], "argument", p["at"]),
                                   (pred["binding"], "result", p["check"])):
        sel = bindings[ident]
        if sel["kind"] != kind or sel["of"] != operation:
            return None
    forms = []
    components = {c["id"]: c for c in request["components"]}
    for ident in (p["check"], p["at"]):
        sel = bindings[ident]
        if sel["kind"] != "symbol" or len(sel["names"]) != 1 or components[sel["component"]]["ecosystem"] != "Go":
            return None
        name, = sel["names"]
        form = go_symbol_form(name)
        if not form:
            return None
        forms.append("go_function" if form == "function" else "go_pointer_method" if name.startswith("(*") else "go_value_method")
    if forms[0] != forms[1] or forms[1] not in ("go_function", "go_pointer_method") or p["check"] == p["at"]:
        return None
    return {"kind": "protection", "feature": "value.boolean", "operator": pred["operator"], "operand": "literal",
            "binding": {"symbol": {"form": forms[1]}, "subject": "check_string_argument",
                        "at": "protected_string_argument", "source": "finite_native_trials"}}
