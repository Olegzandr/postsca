"""Semantic condition rules shared by full profiles and wire projections.

The caller has checked the JSON shape and indexes the bindings and other
conditions available in the same scenario or request. A wire projection
does not carry the enclosing scenario's effect.
"""

from .profile_bindings import valid_go_package


def validate_condition_parameters(condition, cp, *, catalog, schema_version, bindings,
                                  conditions, error, scenario_effect=None):
    kind, par = condition["kind"], condition["parameters"]
    pp = cp + ["parameters"]

    def literal_type(value, type_name):
        # bool is an int subclass in Python, but distinct in this model.
        return {
            "string": lambda: isinstance(value, str),
            "boolean": lambda: type(value) is bool,
            "integer": lambda: type(value) is int,
            "number": lambda: type(value) in (int, float),
            "set_string": lambda: isinstance(value, list) and all(isinstance(x, str) for x in value) and len(value) == len(set(value)),
        }.get(type_name, lambda: False)()

    def feature(ident, path, expected_kind=None):
        info = catalog["features"].get(ident)
        if info is None:
            error("UNKNOWN_FEATURE", path, f"Unregistered feature {ident!r}")
            return None
        if expected_kind is not None and expected_kind not in info["condition_kinds"]:
            error("FEATURE_KIND", path, f"Feature does not belong to {expected_kind!r} conditions")
        return info

    def comparison(par, pp, kind):
        left = feature(par["feature"], pp + ["feature"], kind)
        if left and par["feature"] in {"go.build.packages", "go.build.os"}:
            binding = bindings.get(par.get("subject"))
            if (binding is None or binding["selector"] != {"kind": "root_context", "name": "build"}
                    or par.get("at") != par.get("subject")):
                error("PACKAGE_SCOPE", pp, "This Go build property must use the same build root for subject and at")
        if left and par["feature"] == "go.build.os" and par["expected"].get("literal") not in left["values"]:
            error("GOOS_LITERAL", pp + ["expected"], "Expected an exact registered GOOS literal")
        operator = par["operator"]
        if operator not in catalog["operators"]:
            error("UNKNOWN_OPERATOR", pp + ["operator"], f"Unregistered operator {operator!r}")
        if left and operator not in left["operators"]:
            error("FEATURE_OPERATOR", pp + ["operator"], "Operator is not supported by this feature's contract")
        expected = par["expected"]
        if "binding" in expected:
            right = feature(expected["feature"], pp + ["expected", "feature"])
            if left and right and left["value_type"] != right["value_type"]:
                suffix = ["expected", "feature"] if catalog["version"] in ("0.3.0", "0.3.1", "0.3.2", "0.3.3", "0.3.4", "0.3.5", "0.3.6", "0.3.7", "0.3.8", "0.3.9", "0.3.10", "0.3.11", "0.3.12", "0.3.13", "0.3.14", "0.3.15", "0.3.16", "0.3.17", "0.3.18", "0.3.19", "0.3.20", "0.3.21") else ["expected"]
                error("OPERAND_TYPE", pp + suffix, "Compared feature value types differ")
            if operator in ("in", "contains_all", "contains_any", "matches_class"):
                error("OPERAND_FORM", pp + ["expected"], "This operator requires a literal set or registered class identifier")
        elif left:
            value = expected["literal"]
            if operator == "matches_class":
                cls = catalog["classes"].get(value) if isinstance(value, str) else None
                if cls is None:
                    error("UNKNOWN_CLASS", pp + ["expected", "literal"], "Expected a registered data class identifier")
                elif cls["feature"] != par["feature"]:
                    error("CLASS_FEATURE", pp + ["expected", "literal"], "Data class belongs to a different feature")
                elif catalog["version"] in ("0.3.0", "0.3.1", "0.3.2", "0.3.3", "0.3.4", "0.3.5", "0.3.6", "0.3.7", "0.3.8", "0.3.9", "0.3.10", "0.3.11", "0.3.12", "0.3.13", "0.3.14", "0.3.15", "0.3.16", "0.3.17", "0.3.18", "0.3.19", "0.3.20", "0.3.21") and not (
                        cls.get("meaning") and cls.get("definition")):
                    error("UNDEFINED_CLASS", pp + ["expected", "literal"],
                          "A structural class needs a published membership rule in the catalog")
            elif operator == "in":
                if not isinstance(value, list) or not value or not all(literal_type(x, left["value_type"]) for x in value):
                    error("LITERAL_TYPE", pp + ["expected", "literal"], "Expected a nonempty set of literals matching the feature type")
            elif operator in ("contains_all", "contains_any"):
                if left["value_type"] != "set_string" or not literal_type(value, "set_string") or not value:
                    error("LITERAL_TYPE", pp + ["expected", "literal"], "Expected a nonempty unique string set")
                elif par["feature"] == "go.build.packages" and not all(valid_go_package(path) for path in value):
                    error("PACKAGE_PATH", pp + ["expected", "literal"], "Every element must be an exact Go import path")
            elif not literal_type(value, left["value_type"]):
                error("LITERAL_TYPE", pp + ["expected", "literal"], f"Expected literal of type {left['value_type']!r}")

    def result_of(identifier, operation, pointer):
        obj = bindings.get(identifier)
        if obj is not None and (obj["selector"]["kind"] != "result" or
                                obj["selector"]["of"] != operation):
            error("CHECK_RESULT", pointer, "Result must be selected from this check operation")

    def decision_source(source, pointer):
        operation = source["operation"]
        result_of(source["result"], operation, pointer + ["result"])
        seen = set()
        for role in ("principal_argument", "resource_argument", "action_argument"):
            if source[role] in seen:
                error("DECISION_ARGUMENT", pointer + [role],
                      "Each of the three decision inputs needs its own argument slot")
            seen.add(source[role])
        # JSON booleans and numbers have distinct identities even though
        # Python considers True == 1. All map entries are schema-checked scalars.
        def identity(value):
            return isinstance(value, bool), value

        allowed = {identity(value) for value in source["allowed"]}
        for index, value in enumerate(source["denied"]):
            if identity(value) in allowed:
                error("DECISION_OVERLAP", pointer + ["denied", index],
                      "The same result cannot mean both allowed and denied")

    def event_stream(parameters, pointer):
        stream = parameters["stream"]
        if stream["context"] != parameters["context"]:
            error("STREAM_CONTEXT", pointer + ["stream", "context"],
                  "The stream and the sequence must select the same context")
        included = set(stream["events"])
        for index, ident in enumerate(parameters["events"]):
            if ident not in included:
                error("STREAM_EVENT", pointer + ["events", index],
                      "The requested event must belong to the stream")
        for index, ident in enumerate(stream["intermediate"].get("events", [])):
            if ident not in included:
                error("STREAM_EVENT", pointer + ["stream", "intermediate", "events", index],
                      "An intermediate event selector must belong to the stream")

    def protection_parameters(par, pp):
        predicate = par["predicate"]
        result_of(predicate["binding"], par["check"], pp + ["predicate", "binding"])
        comparison(predicate, pp + ["predicate"], "data_property")
        if par["protected_operation"] != par["at"]:
            error("PROTECTION_POINT", pp + ["protected_operation"],
                  "The protection must hold at the declared protected operation")
        prop = conditions.get(par["input_property"])
        if prop is None or prop["kind"] != "data_property":
            error("INPUT_PROPERTY", pp + ["input_property"],
                  "Expected a scenario-local data_property condition")
        elif (prop["parameters"]["at"] != par["protected_operation"] or
              prop["parameters"]["subject"] not in par["protects"]):
            error("INPUT_PROPERTY_SCOPE", pp + ["input_property"],
                  "Prevented property must describe a protected binding at the protected operation")

    if kind not in catalog["kinds"]:
        error("UNKNOWN_CONDITION_KIND", cp + ["kind"], f"Unregistered kind {kind!r}")
    if kind in ("data_property", "configuration", "environment"):
        comparison(par, pp, kind)
    elif kind == "domain_property":
        from .domain_predicates import validate_domain_property
        validate_domain_property(par, pp, catalog, bindings, error)
    elif kind == "authorization":
        if par["action"] not in catalog["actions"]:
            error("UNKNOWN_ACTION", pp + ["action"], f"Unregistered action {par['action']!r}")
        if "decision_source" in par:
            decision_source(par["decision_source"], pp + ["decision_source"])
    elif kind == "sequence" and "stream" in par:
        event_stream(par, pp)
    elif kind == "protection":
        mechanism = catalog["mechanisms"].get(par["mechanism"])
        if mechanism is None:
            error("UNKNOWN_MECHANISM", pp + ["mechanism"], f"Unregistered mechanism {par['mechanism']!r}")
        else:
            if par["effect"] not in mechanism.get("effects", [mechanism.get("effect")]):
                error("MECHANISM_EFFECT", pp + ["effect"], "Effect does not match the mechanism contract")
        if par["effect"] not in catalog["effects"]:
            error("UNKNOWN_EFFECT", pp + ["effect"], f"Unregistered effect {par['effect']!r}")
        if scenario_effect is not None and par["effect"] != scenario_effect:
            error("SCENARIO_EFFECT", pp + ["effect"], "Protection must address the effect of this scenario")
        if "predicate" in par:
            protection_parameters(par, pp)
