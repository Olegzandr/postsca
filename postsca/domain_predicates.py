"""Semantics of named, finite property contracts and their observation contexts."""

from .profile_bindings import go_symbol_form, valid_go_package


# A source fragment or a matching name cannot establish a project observation.
# Remove a kind here only when the corresponding planner can dispatch a check.
UNDISPATCHED_KINDS = frozenset({"source_stated", "domain_property", "manual_observation"})

# These enumeration members select behaviors of the object itself. For
# example a DNS record may be parsed, but cannot perform IDNA conversion.
# Keep this narrowing bound to the issued catalog, including its exact
# object and value domains. Other enums use the same domain on all subjects.
_ENUM_BY_OBJECT = {
    "web.processing.action": {
        "web.html.parse": {"parse_html"},
        "web.html.render": {"render_html"},
        "web.html.token": {"tokenize_html"},
        "web.text.input": {"parse_language_tag", "parse_accept_language", "transform_nickname", "normalize_utf8"},
        "web.host.conversion": {"convert_ascii", "convert_unicode"},
        "web.token.parse": {"parse_jws"},
        "web.dns.record": {"parse_dns"},
    },
    "web.http.endpoint_role": {
        "web.http.exchange": {"server", "client", "reverse_proxy"},
        "web.http.connection": {"server", "client"},
    },
}


def has_legacy_go_assertion(profile):
    go = {c["id"] for c in profile["components"] if c["ecosystem"] == "Go"}
    return any(go.intersection(s["component_refs"]) and
               any(c["kind"] == "source_stated" for c in s["conditions"]) for s in profile["scenarios"])


def check_domain_catalog(catalog):
    """Reject dangling definitions or domains that can carry free-form assertions."""
    objects, properties = catalog["domain_objects"], catalog["domain_properties"]
    contexts = {"runtime", "deployment", "operation", "event", *objects}
    for name, definition in objects.items():
        allowed = set(definition["contexts"])
        if "module" in definition and not valid_go_package(definition["module"]):
            raise ValueError(f"Invalid Go module for {name}")
        if not definition["meaning"].strip() or not allowed or not allowed <= contexts:
            raise ValueError(f"Invalid domain object contexts for {name}")
        targets = definition.get("operation_targets")
        if targets is not None:
            if not targets or not allowed <= {"operation", "event"}:
                raise ValueError(f"Operation-specific object {name} needs an operation context")
            for target in targets:
                if (not valid_go_package(target["package"]) or not target["component"] or
                        not target["names"] or not all(go_symbol_form(symbol) for symbol in target["names"])):
                    raise ValueError(f"Invalid Go operation target for {name}")
    for name, definition in properties.items():
        kind = definition["value_type"]
        if (kind not in {"enum", "integer", "boolean", "go_module"} or not definition["meaning"].strip()
                or not definition["object_types"] or not set(definition["object_types"]) <= objects.keys()):
            raise ValueError(f"Invalid property or subject domain for {name}")
        operators = {"eq", "ne"}
        if kind == "integer":
            operators.update({"lt", "le", "gt", "ge"})
        if kind == "go_module":
            operators = {"eq"}
        if not definition["operators"] or not set(definition["operators"]) <= operators:
            raise ValueError(f"Invalid comparison operators for {name}")
        if "minimum" in definition and (kind != "integer" or type(definition["minimum"]) is not int):
            raise ValueError(f"An integer property is required for a minimum on {name}")
        if kind == "enum":
            values = definition["values"]
            if (not isinstance(values, list) or not values or
                    not all(isinstance(v, str) and v and not any(c.isspace() for c in v) for v in values)
                    or len(set(values)) != len(values)):
                raise ValueError(f"A closed set of distinct tokens is required for {name}")
        elif "values" in definition:
            raise ValueError(f"Unexpected enum values on {name}")
    if catalog["version"] in {"0.3.6", "0.3.7", "0.3.8", "0.3.9", "0.3.10", "0.3.11", "0.3.12", "0.3.13", "0.3.14", "0.3.15", "0.3.16", "0.3.17", "0.3.18", "0.3.19", "0.3.20", "0.3.21"}:
        for name, by_object in _ENUM_BY_OBJECT.items():
            definition = properties[name]
            if (set(by_object) != set(definition["object_types"])
                    or set.union(*by_object.values()) != set(definition["values"])):
                raise ValueError(f"Inconsistent object-specific value domains for {name}")


def validate_domain_object(obj, path, catalog, bindings, components, error):
    sel = obj["selector"]
    typ = catalog["domain_objects"].get(sel["type"])
    if obj["kind"] != "object":
        error("SELECTOR_KIND", path + ["kind"], "A domain_object selects one object")
    if typ is None:
        error("DOMAIN_OBJECT_TYPE", path + ["selector", "type"], "Unknown catalogued domain object type")
        return
    module = typ.get("module")
    if module:
        component = components.get(sel.get("component"), {})
        if component.get("ecosystem") != "Go" or component.get("name") != module:
            error("DOMAIN_COMPONENT", path + ["selector", "component"], "Expected the declared Go module " + module)
    elif "component" in sel:
        error("DOMAIN_COMPONENT", path + ["selector", "component"], "This object has no module selector")
    parent = bindings.get(sel["context"])
    if parent is None:
        return  # The schema-directed binding walker reports the missing reference.
    selector = parent["selector"]
    scope = {"root_context": selector.get("name"), "domain_object": selector.get("type"),
             "symbol": "operation", "event": "event"}.get(selector["kind"])
    if selector["kind"] == "role" and catalog["roles"].get(selector["role"], {}).get("kind") == "operation":
        scope = "operation"
    if scope not in typ["contexts"]:
        error("DOMAIN_CONTEXT", path + ["selector", "context"], "Context does not select the declared object's scope")
        return
    if module and scope in {"operation", "event"}:
        operation = bindings.get(selector["of"], {}).get("selector", {}) if scope == "event" else selector
        if operation.get("component") != sel.get("component") or operation.get("package") != module:
            error("DOMAIN_OPERATION", path + ["selector", "context"], "Expected an operation of this Go package")
    targets = typ.get("operation_targets")
    if targets:
        if scope == "event":
            selector = bindings.get(selector["of"], {}).get("selector", {})
        module = components.get(selector.get("component"), {}).get("name")
        matches = any(selector.get("kind") == "symbol" and module == target["component"] and
                      selector["package"] == target["package"] and set(selector["names"]) <= set(target["names"])
                      for target in targets)
        if not matches:
            error("DOMAIN_OPERATION", path + ["selector", "context"], "The bound Go operation is outside the object's catalogued API")


def validate_domain_property(params, path, catalog, bindings, error):
    definition = catalog["domain_properties"].get(params["property"])
    if definition is None:
        error("DOMAIN_PROPERTY", path + ["property"], "Unknown catalogued domain property")
        return
    subject = bindings.get(params["subject"])
    if subject and (subject["selector"]["kind"] != "domain_object" or
                    subject["selector"]["type"] not in definition["object_types"]):
        error("DOMAIN_SUBJECT", path + ["subject"], "Property does not apply to this object's declared type")
    if params["operator"] not in definition["operators"]:
        error("DOMAIN_OPERATOR", path + ["operator"], "Operator is not defined for this property")
    if not domain_value_valid(catalog, params["property"], subject["selector"].get("type") if subject else None,
                              params["expected"]["literal"]):
        error("DOMAIN_LITERAL", path + ["expected", "literal"], "Expected a literal in the property's declared value domain")


def domain_value_valid(catalog, name, object_type, literal):
    """Apply the catalog's value contract to a profile literal or observed fact."""
    definition = catalog["domain_properties"][name]
    kind = definition["value_type"]
    if kind == "boolean":
        return type(literal) is bool
    if kind == "integer":
        return type(literal) is int and ("minimum" not in definition or literal >= definition["minimum"])
    if kind == "go_module":
        return valid_go_package(literal)
    values = definition["values"]
    if catalog["version"] in {"0.3.6", "0.3.7", "0.3.8", "0.3.9", "0.3.10", "0.3.11", "0.3.12", "0.3.13",
                              "0.3.14", "0.3.15", "0.3.16", "0.3.17", "0.3.18", "0.3.19", "0.3.20", "0.3.21"}:
        values = _ENUM_BY_OBJECT.get(name, {}).get(object_type, values)
    return isinstance(literal, str) and literal in values
