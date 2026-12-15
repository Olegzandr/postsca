"""Read-only projection of legacy selectors with a documented wire 2.0 meaning."""
from copy import deepcopy

from .profile_bindings import go_symbol_form
from .profile_resources import load_resources
from .parser_class_protocol import registered_parser_class
from .wire_protocol import PROFILE_PAIR
from .value_bindings import control_descriptor


def project_legacy_profile(profile):
    """Keep IDs, formula and ordinals. Return a wire view and per-condition gaps.

    The selected document, admission decision and profile revision still identify
    the original bytes. The view is never written to the store or re-admitted.
    """
    view = deepcopy(profile)
    view["schema_version"], view["catalog_version"] = PROFILE_PAIR
    view["$schema"] = "urn:vkr:cve-profile:schema:" + PROFILE_PAIR[0]
    components = {c["id"]: c for c in view["components"]}
    _, catalog = load_resources(*PROFILE_PAIR)
    gaps = {}
    for scenario in view["scenarios"]:
        bindings = {b["id"]: b["selector"] for b in scenario["bindings"]}
        for selector in bindings.values():
            if selector["kind"] == "symbol":
                selector.setdefault("package", components[selector["component"]]["name"])
        for cond in scenario["conditions"]:
            p = cond["parameters"]
            kind = cond["kind"]
            operation = bindings.get(p.get("subject") if kind == "operation" else p.get("at"), {})
            if kind == "data_control":
                if control_descriptor({"condition": cond, "bindings": scenario["bindings"], "components": view["components"]}) is not None:
                    continue
                reason = "No supported source model for this legacy control condition"
            elif registered_parser_class(cond) is not None:
                # A separately registered parser model preserves this exact
                # feature/class/quantifier. The original profile is unchanged;
                # execution still depends on the negotiated Go capability.
                continue
            elif (kind == "data_property" and p["operator"] == "matches_class"
                  and (p["feature"] not in catalog["features"]
                       or p.get("expected", {}).get("literal") not in catalog["classes"])):
                # Preserve the original statement. A structural JSON predicate
                # is not a meaning-preserving replacement for a parser-specific
                # input class in a historical profile.
                gaps[scenario["id"], cond["id"]] = {
                    "code": "class_semantics_unavailable",
                    "reason": ("No registered, meaning-preserving class definition is available for "
                               f"{p['feature']} / {p.get('expected', {}).get('literal')!r}. "
                               f"The original {p['interpretation']} assertion is retained; "
                               "input control, lack of a length limit, and ordinary successful requests "
                               "do not establish this class or parser behavior."),
                    "parameters": deepcopy(p),
                }
                continue
            elif kind == "data_property" and p["feature"] not in catalog["features"]:
                reason = "The selected catalog feature has no equivalent in the registry catalog: " + p["feature"]
            elif operation.get("kind") != "symbol" or len(operation["names"]) != 1 or not go_symbol_form(operation["names"][0]):
                reason = "The original binding does not identify one concrete Go declaration"
            elif kind == "operation":
                continue
            elif kind == "configuration" and p["feature"] == "bluemonday.policy.allowed_elements":
                continue
            else:
                reason = "No meaning-preserving wire projection is registered for these legacy parameters"
            gaps[scenario["id"], cond["id"]] = reason
    return view, gaps
