"""Match a property request to the capability for its projected binding graph."""
from functools import lru_cache

from .profile_bindings import go_symbol_form
from .parser_class_protocol import registered_parser_class


_POLICY_READERS = {"(*Policy).Sanitize", "(*Policy).SanitizeBytes", "(*Policy).SanitizeReader", "(*Policy).SanitizeReaderToWriter"}


def property_descriptor(request):
    condition = request["condition"]
    kind, p = condition["kind"], condition["parameters"]
    bindings = {b["id"]: b for b in request["bindings"]}
    point = bindings[p["at"]]
    symbol = point["selector"]
    if point["kind"] != "operation" or symbol["kind"] != "symbol" or len(symbol["names"]) != 1:
        return None
    component = next(c for c in request["components"] if c["id"] == symbol["component"])
    name = symbol["names"][0]
    form = go_symbol_form(name)
    if component["ecosystem"] != "Go" or form is None:
        return None
    if kind == "configuration" and form != "method":
        return None
    go_form = "go_function" if form == "function" else "go_pointer_method" if name.startswith("(*") else "go_value_method"
    subject_root = "receiver" if kind == "configuration" else "argument"

    @lru_cache(maxsize=None)
    def rooted(identifier, root):
        sel = bindings[identifier]["selector"]
        if sel["kind"] == root:
            return sel["of"] == p["at"]
        if sel["kind"] not in ("member", "element") or not rooted(sel["of"], root):
            return False
        key = sel.get("key", {})
        return "binding" not in key or rooted(key["binding"], "argument") or rooted(key["binding"], root)

    subject = p["subject"]
    expected = p["expected"]
    if model := registered_parser_class(condition):
        if (go_form != "go_function" or symbol["names"] != [model["operation"]["symbol"]]
                or bindings[subject]["selector"].get("kind") != "argument"
                or bindings[subject]["selector"].get("of") != p["at"]):
            return None
        return {"kind": kind, "feature": p["feature"], "operator": p["operator"],
                "interpretation": p["interpretation"], "operand": "literal",
                "binding": {"symbol": {"form": go_form, "names": [name]}, "subject": "argument",
                            "at": "same_operation", "source": model["id"]}}
    if kind == "data_property" and p["interpretation"] == "feasible":
        if (p["feature"] != "value.string" or p["operator"] != "matches_class"
                or expected != {"literal": "json.array_of_strings"}
                or bindings[subject]["selector"].get("kind") != "argument"
                or bindings[subject]["selector"].get("of") != p["at"]):
            return None
        return {"kind": kind, "feature": p["feature"], "operator": p["operator"],
                "interpretation": "feasible", "operand": "literal",
                "binding": {"symbol": {"form": go_form}, "subject": "argument", "at": "same_operation"}}
    if p["feature"] == "bluemonday.policy.allowed_elements":
        if (kind != "configuration" or component["name"] != "github.com/microcosm-cc/bluemonday"
                or symbol["package"] != component["name"] or name not in _POLICY_READERS
                or p["operator"] != "contains_all" or "literal" not in expected
                or bindings[subject]["selector"] != {"kind": "receiver", "of": p["at"]}):
            return None
        return {"kind": kind, "feature": p["feature"], "operator": p["operator"], "operand": "literal",
                "binding": {"symbol": {"form": go_form, "names": [name]}, "subject": "receiver",
                            "at": "same_operation", "source": "bluemonday.UGCPolicy/v1.0.15"}}
    if not rooted(subject, subject_root):
        return None
    if "binding" in expected and not (rooted(expected["binding"], subject_root) or rooted(expected["binding"], "argument")):
        return None
    legacy = (kind == "data_property" and form == "function" and bindings[subject]["selector"]["kind"] == "argument"
              and p["feature"] == "value.string" and p["operator"] == "eq" and isinstance(expected.get("literal"), str))
    descriptor = {"kind": kind, "feature": p["feature"], "operator": p["operator"],
                  "operand": "string_literal" if legacy else "feature" if "binding" in expected else "literal",
                  "binding": {"symbol": {"form": go_form}, "subject": "argument" if legacy else "projected_" + subject_root,
                              "at": "same_operation"}}
    if kind == "data_property":
        descriptor["interpretation"] = p["interpretation"]
    return descriptor
