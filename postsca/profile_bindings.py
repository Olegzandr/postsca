"""Schema-directed binding references and the Go symbol notation of profiles 0.2.

Only annotated schema locations are references. A literal is opaque even when
it contains a string equal to a binding ID or keys such as ``binding``/``of``.
The annotations on legacy contracts are supplied on an in-memory copy; pinned
schema/catalog bytes and their representation rules remain unchanged.
"""
from __future__ import annotations

import copy
from dataclasses import dataclass
import re
import unicodedata


_GO_KEYWORDS = frozenset("break default func interface select case defer go map struct chan else goto "
                         "package switch const fallthrough if range type continue for import return var".split())


def _go_identifier(name):
    if not isinstance(name, str) or not name or name == "_" or name in _GO_KEYWORDS:
        return False
    if name[0] != "_" and not unicodedata.category(name[0]).startswith("L"):
        return False
    return all(c == "_" or unicodedata.category(c).startswith("L") or
               unicodedata.category(c) == "Nd" for c in name[1:])


def go_symbol_form(name):
    """Return function/method for canonical Function/(Type).Method/(*Type).Method."""
    if _go_identifier(name):
        return "function"
    if not isinstance(name, str):
        return None
    match = re.fullmatch(r"\((\*?)([^()*.]+)\)\.([^().*]+)", name)
    if match and _go_identifier(match[2]) and _go_identifier(match[3]):
        return "method"
    return None


def valid_go_package(path):
    """Validate a concrete import path, not package patterns or Go identifiers.

    Mirrors CheckImportPath/checkElem in pinned golang.org/x/mod v0.42.0
    (module/module.go). The loader still establishes actual module ownership.
    """
    if not isinstance(path, str) or not path or path.startswith("-"):
        return False
    if re.fullmatch(r"[A-Za-z0-9._~+/\-]+", path) is None:
        return False
    reserved = {"CON", "PRN", "AUX", "NUL"} | {f"{prefix}{i}" for prefix in ("COM", "LPT") for i in range(1, 10)}
    for part in path.split("/"):
        if not part or part.endswith(".") or set(part) == {"."}:
            return False
        short = part.split(".", 1)[0]
        if short.upper() in reserved or re.search(r"~[0-9]+$", short):
            return False
    return True


@dataclass(frozen=True)
class BindingReference:
    identifier: str
    path: tuple
    kinds: frozenset[str] | None


def annotate_binding_references(schema, *, modern):
    """Attach semantic reference signatures to a caller-owned schema copy."""
    schema["x-binding-reference-contract"] = True
    selectors = {item["properties"]["kind"]["const"]: item
                 for item in schema["$defs"]["selector"]["oneOf"]}
    parents = {"receiver": ["operation"], "argument": ["operation"], "result": ["operation"],
               "member": ["value", "object"] + (["context"] if modern else []),
               "element": ["value", "object"], "context": ["operation", "event", "object"],
               "event": ["operation"]}
    for name, kinds in parents.items():
        selectors[name]["properties"]["of"]["x-binding-ref"] = {"kinds": kinds}
    selectors["related"]["properties"]["of"]["x-binding-ref"] = {"catalog": "relations", "name": "relation", "kind_field": "from_kind"}
    if modern:
        key = schema["$defs"]["element_key"]["oneOf"][1]["properties"]["binding"]
        key["x-binding-ref"] = {"kinds": ["value"]}
    schema["$defs"]["operand"]["oneOf"][1]["properties"]["binding"]["x-binding-ref"] = {
        "catalog": "features", "name": "feature", "kind_field": "subject_kinds"}
    for condition in schema["$defs"]["condition"]["oneOf"]:
        kind = condition["properties"]["kind"]["const"]
        properties = condition["properties"]["parameters"]["properties"]
        if "at" in properties:
            properties["at"]["x-binding-ref"] = {"kinds": ["operation", "event"] +
                (["context"] if modern and kind == "environment" else [])}
        references = {
            "operation": {"subject": ["operation", "event"]},
            "data_flow": {"from": ["value", "object"], "to": ["value", "object"]},
            "data_control": {"subject": ["value", "object"], "actor": ["principal"]},
            "authorization": {"principal": ["principal"], "resource": ["resource"]},
            "sequence": {"context": ["context"]},
        }.get(kind, {})
        for name, kinds in references.items():
            properties[name]["x-binding-ref"] = {"kinds": kinds}
        if kind in {"data_property", "configuration", "environment"}:
            properties["subject"]["x-binding-ref"] = {"catalog": "features", "name": "feature", "kind_field": "subject_kinds"}
        elif kind == "protection":
            properties["subject"]["x-binding-ref"] = {"catalog": "mechanisms", "name": "mechanism", "kind_field": "subject_kinds"}
            properties["protects"]["items"]["x-binding-ref"] = {}
        elif kind == "sequence":
            properties["events"]["items"]["x-binding-ref"] = {"kinds": ["event"]}
    return schema


def binding_reference_schema(schema):
    if schema.get("x-binding-reference-contract"):
        return schema
    return annotate_binding_references(copy.deepcopy(schema), modern=False)


def iter_binding_references(value, schema, catalog, definition, *, require_catalog=False):
    """Yield typed references with relative tuple paths from a valid schema node.

    ``definition`` is ``selector`` or ``condition``. Call after structural
    validation. Local $refs, explicit oneOf records, properties and items are
    traversed; untyped arbitrary literal contents are never inspected.
    """
    schema = binding_reference_schema(schema)

    def resolve(ref):
        if not ref.startswith("#/"):
            raise ValueError("Binding traversal supports local schema references only")
        node = schema
        for part in ref[2:].split("/"):
            node = node[part.replace("~1", "/").replace("~0", "~")]
        return node

    def branch_matches(node, branch):
        # All profile union records have explicit kind discriminators or
        # mutually exclusive required properties (literal vs binding).
        if not isinstance(node, dict):
            return False
        if not all(key in node for key in branch.get("required", [])):
            return False
        return all(key not in node or "const" not in spec or node[key] == spec["const"]
                   for key, spec in branch.get("properties", {}).items())

    def walk(node, shape, path, owner):
        if "$ref" in shape:
            yield from walk(node, resolve(shape["$ref"]), path, owner)
            return
        if "oneOf" in shape:
            choices = [option for option in shape["oneOf"] if branch_matches(node, option)]
            if len(choices) != 1:
                raise ValueError("Binding traversal requires a structurally valid union record")
            yield from walk(node, choices[0], path, owner)
            return
        if "x-binding-ref" in shape:
            signature = shape["x-binding-ref"]
            kinds = signature.get("kinds")
            if "catalog" in signature:
                name = owner.get(signature["name"])
                item = catalog[signature["catalog"]].get(name, {})
                if require_catalog and not item:
                    raise ValueError(f"Unknown {signature['catalog']} entry {name!r} at {path}")
                kinds = item.get(signature["kind_field"])
                if isinstance(kinds, str):
                    kinds = [kinds]
            yield BindingReference(node, path, frozenset(kinds) if kinds is not None else None)
        if isinstance(node, dict):
            for key, sub in shape.get("properties", {}).items():
                if key in node:
                    yield from walk(node[key], sub, path + (key,), node)
        elif isinstance(node, list) and "items" in shape:
            for i, child in enumerate(node):
                yield from walk(child, shape["items"], path + (i,), owner)

    yield from walk(value, schema["$defs"][definition], (), value)
