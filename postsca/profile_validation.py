"""Validate profile representation, catalog contracts and branch-local bindings.

Adapted from CVE_consistency_check.zip:
CVE_consistency_check/validation/legacy_profile_validator.py, itself reused from
cve_profile_model_v0_1/validation/validate.py. Schema 0.1.1 and catalog 0.1.1
are copied from that archive; schema 0.1.2 makes component PURL optional as in
chapter 2. Added coverage references and branch-local negation validation.
Schema/catalog 0.2.0 add explicit packages, Go receiver notation, external
contexts and typed element keys; one schema-directed walker covers references.
Validation does not establish source truth, project facts or exploitability.
"""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import unquote

# jsonschema silently accepts unknown formats. Make its URI checker dependency
# mandatory so a missing optional installation cannot weaken profile validation.
import rfc3986_validator
from jsonschema import Draft202012Validator, FormatChecker

from .condition_parameters import validate_condition_parameters
from .coverage_scope import LIMITED_SCHEMA
from .decision_json import decision_validation_view
from . import profile_resources
from .profile_bindings import (binding_reference_schema, go_symbol_form,
                               iter_binding_references, valid_go_package)
from .versions import affected_version, compare_versions, parse_version
from .rejected_profile import is_rejected_profile


def validate_profile(document: Any) -> list[dict]:
    """Return representation diagnostics without mutating the profile.

    Schema and catalog are selected as an exact pair. Archived profiles keep
    their original contract. Structural errors stop the semantic pass.
    """
    if not isinstance(document, dict):
        return [{"code": "SCHEMA", "pointer": "", "message": "Profile must be a JSON object"}]
    for field in ("schema_version", "catalog_version"):
        if field not in document:
            return [{"code": "SCHEMA", "pointer": "/" + field,
                     "message": f"Required profile field is missing: {field}"}]
    schema_version, catalog_version = document["schema_version"], document["catalog_version"]
    try:
        schema, catalog = profile_resources.load_resources(schema_version, catalog_version)
    except profile_resources.UnsupportedResourcePair as exc:
        known_schema = (isinstance(schema_version, str) and any(
            pair[0] == schema_version for pair in profile_resources.RESOURCE_PAIRS))
        field = "catalog_version" if known_schema else "schema_version"
        return [{"code": "CATALOG_VERSION" if known_schema else "SCHEMA_VERSION",
                 "pointer": "/" + field, "message": str(exc)}]
    if not {"uri", "date"}.issubset(FormatChecker.checkers):
        raise ImportError("Profile validation requires jsonschema URI and date format checkers")
    try:
        try:
            document = decision_validation_view(document)
        except ValueError as exc:
            return [{"code": "SCHEMA", "pointer": "", "message": str(exc)}]
        return _validate(document, schema, catalog)
    except RecursionError:
        return [{"code": "VALIDATION_LIMIT", "pointer": "",
                 "message": "Profile nesting exceeds the validator recursion limit"}]


def profile_keys(document: dict) -> list[tuple[str, str, str]]:
    """Return exact advisory/ecosystem/component keys after successful validation.

    This does not compare affected versions or normalize package identities.
    """
    return [(document["vulnerability"]["id"], component["ecosystem"], component["name"])
            for component in document["components"]]


def json_path(parts):
    return "".join("/" + str(p).replace("~", "~0").replace("/", "~1") for p in parts)


def package_in_module(package, module):
    # stdlib and toolchain are Go DB pseudo-modules. Their import paths have
    # no module prefix. The build inspector checks actual package ownership.
    first = package.partition("/")[0]
    if module == "stdlib":
        return "." not in first and first != "cmd"
    if module == "toolchain":
        return first == "cmd"
    return package == module or package.startswith(module + "/")


def _purl_identity(value):
    """Read a PURL identity independently of SCA name-recovery heuristics.

    Split encoded delimiters before UTF-8 decoding. Namespace/name retain their
    case and full path; version, qualifiers and subpath do not replace them.
    This validates generic syntax and the namespace shapes used by the profile
    examples, not every registered ecosystem's package-name grammar.
    https://github.com/package-url/purl-spec/blob/main/docs/specification/how-to-parse.md
    """
    if not re.fullmatch(r"[A-Za-z0-9._~:/@?=&#%\-]+", value):
        raise ValueError("PURL contains unencoded or invalid characters")
    if re.search(r"%(?![0-9a-fA-F]{2})", value):
        raise ValueError("PURL contains invalid percent encoding")
    match = re.fullmatch(
        r"pkg:/*(?P<kind>[A-Za-z][A-Za-z0-9.-]*)/(?P<path>[^@?#]+)"
        r"(?:@(?P<version>[^@?#]+))?(?:\?(?P<qualifiers>[^?#]*))?(?:#(?P<subpath>[^#]*))?",
        value,
    )
    if match is None:
        raise ValueError("PURL requires a package type and name")
    kind = match["kind"].lower()
    parts = [unquote(part, errors="strict") for part in match["path"].strip("/").split("/") if part]
    if not parts or any("/" in part for part in parts[:-1]):
        raise ValueError("PURL has an empty name or an encoded namespace separator")
    if kind in {"golang", "composer", "npm", "maven"} and any("/" in part for part in parts):
        raise ValueError("PURL name must not contain an encoded namespace separator")
    if kind == "golang" and len(parts) < 2:
        raise ValueError("Go PURL requires the full namespace and package name")
    if kind in {"composer", "maven"} and len(parts) != 2:
        raise ValueError("This PURL type requires one namespace and one package name")
    if kind == "npm" and (len(parts) > 2 or (len(parts) == 2 and not parts[0].startswith("@"))):
        raise ValueError("An npm namespace must be a package scope")
    if match["version"] is not None:
        unquote(match["version"], errors="strict")
    keys = set()
    for qualifier in (match["qualifiers"] or "").split("&"):
        if not qualifier:
            continue
        key, separator, raw = qualifier.partition("=")
        key = key.lower()
        if not separator or not re.fullmatch(r"[a-z][a-z0-9._-]*", key) or key in keys:
            raise ValueError("PURL qualifiers require unique keys and key=value pairs")
        keys.add(key)
        unquote(raw, errors="strict")
    for segment in (match["subpath"] or "").strip("/").split("/"):
        if not segment:
            continue
        decoded = unquote(segment, errors="strict")
        if "/" in decoded or decoded in {".", ".."}:
            raise ValueError("PURL subpath contains an invalid segment")
    # Maven's native exact identifier is groupId:artifactId. Other represented
    # ecosystems use the complete namespace/name, including npm's @scope.
    name = ":".join(parts) if kind == "maven" else "/".join(parts)
    return kind, name


def _selected_shape_errors(issue):
    """Show the failing field inside a discriminated condition/selector union."""
    if issue.validator == "oneOf" and isinstance(issue.instance, dict):
        for index, alternative in enumerate(issue.validator_value):
            kind = alternative.get("properties", {}).get("kind", {}).get("const")
            if kind is not None and kind == issue.instance.get("kind"):
                children = [child for child in issue.context if child.schema_path[0] == index]
                if children:
                    for child in children:
                        yield from _selected_shape_errors(child)
                    return
    yield issue


def _validate(profile: Any, schema: dict, catalog: dict) -> list[dict]:
    """Return explicit structural/semantic errors. Adapter availability is not input."""
    errors: list[dict] = []

    def error(code, path, message):
        errors.append({"code": code, "pointer": json_path(path), "message": message})

    structural = Draft202012Validator(schema, format_checker=FormatChecker())
    for e in sorted(structural.iter_errors(profile), key=lambda e: str(list(e.absolute_path))):
        for issue in (_selected_shape_errors(e) if profile["catalog_version"] in {"0.3.0", "0.3.1", "0.3.2", "0.3.3", "0.3.4", "0.3.5", "0.3.6", "0.3.7", "0.3.8", "0.3.9", "0.3.10", "0.3.11", "0.3.12", "0.3.13", "0.3.14", "0.3.15", "0.3.16", "0.3.17", "0.3.18", "0.3.19", "0.3.20", "0.3.21"} else [e]):
            error("SCHEMA", list(issue.absolute_path), issue.message)
    if errors or is_rejected_profile(profile):
        # Semantic pass assumes the shapes required above. No recovery guesses.
        return errors

    reference_schema = binding_reference_schema(schema)
    modern = profile["catalog_version"] in {"0.2.0", "0.3.0", "0.3.1", "0.3.2", "0.3.3", "0.3.4", "0.3.5", "0.3.6", "0.3.7", "0.3.8", "0.3.9", "0.3.10", "0.3.11", "0.3.12", "0.3.13", "0.3.14", "0.3.15", "0.3.16", "0.3.17", "0.3.18", "0.3.19", "0.3.20", "0.3.21"}

    if profile["catalog_version"] != catalog.get("version"):
        error("CATALOG_VERSION", ["catalog_version"], "Profile and catalog versions differ")

    def indexed(items, path):
        result = {}
        for i, item in enumerate(items):
            ident = item["id"]
            if ident in result:
                error("DUPLICATE_ID", path + [i, "id"], f"Duplicate identifier {ident!r} in this namespace")
            else:
                result[ident] = item
        return result

    sources = indexed(profile["sources"], ["sources"])
    components = indexed(profile["components"], ["components"])
    indexed(profile["scenarios"], ["scenarios"])
    identities = set()
    for i, component in enumerate(profile["components"]):
        identity = (component["ecosystem"], component["name"])
        if identity in identities:
            error("DUPLICATE_COMPONENT_IDENTITY", ["components", i],
                  "The same exact ecosystem/name must use one component and a union of affected ranges")
        identities.add(identity)
        if "purl" in component:
            pointer = ["components", i, "purl"]
            try:
                kind, name = _purl_identity(component["purl"])
            except ValueError as exc:
                error("INVALID_PURL", pointer, str(exc))
            else:
                ecosystem = component["ecosystem"].lower()
                expected_kind = {"go": "golang", "rubygems": "gem", "crates.io": "cargo"}.get(ecosystem, ecosystem)
                if kind != expected_kind:
                    error("PURL_ECOSYSTEM", pointer,
                          "PURL type does not match the component ecosystem")
                if name != component["name"]:
                    error("PURL_NAME", pointer,
                          "PURL namespace/name does not match the exact component name")

    def source_refs(support, path):
        # Visit schema-defined support blocks only. Arbitrary operand literals
        # may themselves have a property named "support" with a different shape.
        for i, evidence in enumerate(support["evidence"]):
            if evidence["source"] not in sources:
                error("UNKNOWN_SOURCE", path + ["evidence", i, "source"],
                      f"Unknown source {evidence['source']!r}")

    source_refs(profile["coverage"]["support"], ["coverage", "support"])
    for i, component in enumerate(profile["components"]):
        source_refs(component["affected"]["support"], ["components", i, "affected", "support"])
    for i, ref in enumerate(profile["coverage"]["component_refs"]):
        if ref not in components:
            error("UNKNOWN_COMPONENT", ["coverage", "component_refs", i],
                  f"Unknown component {ref!r}")
    areas = profile["coverage"].get("open_areas", [])
    indexed(areas, ["coverage", "open_areas"])
    for i, area in enumerate(areas):
        path = ["coverage", "open_areas", i]
        source_refs(area["support"], path + ["support"])
        if area["support"]["basis"] == "hypothesis":
            error("COVERAGE_HYPOTHESIS", path + ["support"], "The boundary of an open area must be supported")
        component = components.get(area["component"])
        if (component is None or component["ecosystem"] != "Go"
                or area["component"] not in profile["coverage"]["component_refs"]):
            error("UNKNOWN_COMPONENT", path + ["component"], "The open area must refer to a covered Go component")
        if area["kind"] == "version":
            lower, upper = (area["versions"].get(side) for side in ("lower", "upper"))
            try:
                for bound in (lower, upper):
                    if bound:
                        parse_version(bound["value"])
                if not lower and not upper:
                    raise ValueError("An open version interval requires at least one bound")
                if lower and upper:
                    order = compare_versions(lower["value"], upper["value"])
                    if order > 0 or (order == 0 and not (lower["inclusive"] and upper["inclusive"])):
                        raise ValueError("Open version interval is empty")
            except ValueError as exc:
                error("OPEN_VERSION_INTERVAL", path + ["versions"], str(exc))
    if profile["coverage"]["mode"] == "complete_for_component_scope":
        if profile["coverage"]["known_gaps"]:
            error("COVERAGE_GAPS", ["coverage", "known_gaps"], "Complete coverage cannot declare unresolved coverage gaps")
        if profile["coverage"]["support"]["basis"] == "hypothesis":
            error("COVERAGE_HYPOTHESIS", ["coverage", "support", "basis"], "Complete coverage cannot be supported solely as a hypothesis")
        if profile["schema_version"] != LIMITED_SCHEMA:
            covered_components = set(profile["coverage"]["component_refs"])
            for i, scenario in enumerate(profile["scenarios"]):
                if scenario["known_gaps"] and covered_components.intersection(scenario["component_refs"]):
                    error("COVERAGE_GAPS", ["scenarios", i, "known_gaps"],
                          "A scenario involving a component declared completely covered cannot have unresolved gaps")

    for si, scenario in enumerate(profile["scenarios"]):
        base = ["scenarios", si]
        source_refs(scenario["support"], base + ["support"])
        if "effect_detail" in scenario:
            source_refs(scenario["effect_detail"]["support"], base + ["effect_detail", "support"])
        bindings = indexed(scenario["bindings"], base + ["bindings"])
        conditions = indexed(scenario["conditions"], base + ["conditions"])
        if scenario["effect"] not in catalog["effects"]:
            error("UNKNOWN_EFFECT", base + ["effect"], f"Unregistered effect {scenario['effect']!r}")
        for i, component in enumerate(scenario["component_refs"]):
            if component not in components:
                error("UNKNOWN_COMPONENT", base + ["component_refs", i], f"Unknown component {component!r}")

        def binding(ident, path, kinds=None):
            obj = bindings.get(ident)
            if obj is None:
                error("UNKNOWN_BINDING", path, f"Unknown binding {ident!r} in this scenario")
            elif kinds is not None and obj["kind"] not in kinds:
                error("BINDING_KIND", path, f"Binding {ident!r} has kind {obj['kind']!r}; expected one of {sorted(kinds)}")
            return obj

        for ci, constraint in enumerate(scenario.get("constraints", [])):
            for ri, identifier in enumerate(constraint["bindings"]):
                binding(identifier, base + ["constraints", ci, "bindings", ri], {"object"})

        # Selector signatures are deliberately small; unrelated language semantics
        # (actual API argument types, overloads, field existence) belong to adapters.
        signatures = {
            "receiver": ({"operation"}, {"object"}),
            "argument": ({"operation"}, {"value", "object"}),
            "result": ({"operation"}, {"value", "object"}),
            "member": ({"value", "object"}, {"value", "object"}),
            "element": ({"value", "object"}, {"value", "object"}),
            "context": ({"operation", "event", "object"}, {"context"}),
            "event": ({"operation"}, {"event"}),
        }
        if modern:
            signatures["member"] = ({"value", "object", "context"}, {"value", "object", "context"})
        binding_dependencies = {}
        for bi, obj in enumerate(scenario["bindings"]):
            bp = base + ["bindings", bi]
            sel = obj["selector"]
            kind = sel["kind"]
            refs = list(iter_binding_references(sel, reference_schema, catalog, "selector"))
            binding_dependencies[obj["id"]] = {ref.identifier for ref in refs}
            for ref in refs:
                binding(ref.identifier, bp + ["selector"] + list(ref.path), ref.kinds)
                parent = bindings.get(ref.identifier)
                if kind != "domain_object" and parent and parent["selector"]["kind"] == "domain_object":
                    error("DOMAIN_BINDING_USE", bp + ["selector"] + list(ref.path),
                          "A domain object can scope another registered domain object")
            if kind == "symbol":
                if obj["kind"] != "operation":
                    error("SELECTOR_KIND", bp + ["kind"], "Symbol selector denotes an operation")
                if sel["component"] not in components:
                    error("UNKNOWN_COMPONENT", bp + ["selector", "component"], "Selector component is not declared")
                elif sel["component"] not in scenario["component_refs"]:
                    error("COMPONENT_SCOPE", bp + ["selector", "component"], "Selector component is outside this scenario's component_refs")
                component = components.get(sel["component"])
                if modern and component is not None and component["ecosystem"] == "Go":
                    if not valid_go_package(sel["package"]):
                        error("GO_PACKAGE", bp + ["selector", "package"], "Expected a concrete Go import path, not a pattern, URL or relative path")
                    elif not (profile["schema_version"] in {"0.4.7", "0.4.8", "0.4.9", "0.4.10", "0.4.11", "0.4.12", "0.4.13", "0.4.14", "0.4.15", "0.4.16", "0.4.17", "0.4.20", "0.4.21", "0.4.22", "0.4.23", "0.4.24", "0.4.25"} and package_in_module(sel["package"], component["name"]) or
                            sel["package"] == component["name"] or
                            sel["package"].startswith(component["name"] + "/")):
                        error("PACKAGE_COMPONENT", bp + ["selector", "package"], "Go package must be the component module or one of its subpackages; actual ownership is checked by the analyzer")
                    for ni, name in enumerate(sel["names"]):
                        if go_symbol_form(name) is None:
                            error("GO_SYMBOL", bp + ["selector", "names", ni],
                                  "Expected Function, (ReceiverType).Method or (*ReceiverType).Method using Go identifiers")
            elif kind == "domain_object":
                if "component" in sel and sel["component"] not in scenario["component_refs"]:
                    error("COMPONENT_SCOPE", bp + ["selector", "component"], "Domain object component is outside this scenario")
                from .domain_predicates import validate_domain_object
                validate_domain_object(obj, bp, catalog, bindings, components, error)
            elif kind == "root_context":
                root = catalog.get("root_contexts", {}).get(sel["name"])
                if root is None:
                    error("UNKNOWN_ROOT_CONTEXT", bp + ["selector", "name"], "External context root is not registered")
                if obj["kind"] != "context":
                    error("SELECTOR_KIND", bp + ["kind"], "Root context selector requires context output")
            elif kind == "role":
                role = catalog["roles"].get(sel["role"])
                if role is None:
                    error("UNKNOWN_ROLE", bp + ["selector", "role"], f"Unregistered role {sel['role']!r}")
                elif obj["kind"] != role["kind"]:
                    error("SELECTOR_KIND", bp + ["kind"], f"Role requires binding kind {role['kind']!r}")
            elif kind == "related":
                rel = catalog["relations"].get(sel["relation"])
                if rel is None:
                    error("UNKNOWN_RELATION", bp + ["selector", "relation"], f"Unregistered relation {sel['relation']!r}")
                else:
                    if obj["kind"] != rel["to_kind"]:
                        error("SELECTOR_KIND", bp + ["kind"], f"Relation requires output kind {rel['to_kind']!r}")
            elif kind in signatures:
                parents, outputs = signatures[kind]
                if obj["kind"] not in outputs:
                    error("SELECTOR_KIND", bp + ["kind"], f"{kind} selector requires output kind in {sorted(outputs)}")
                if modern and kind == "member" and obj["kind"] == "context":
                    parent = bindings.get(sel["of"])
                    if parent is not None and parent["kind"] != "context":
                        error("SELECTOR_KIND", bp + ["kind"], "Only a context member can produce another context")

        # Derivation graph is a DAG. Forward references are allowed; list order
        # never defines a semantic binding or evaluation order.
        visiting, visited = set(), set()

        def visit(ident, trail):
            if ident in visiting:
                error("BINDING_CYCLE", base + ["bindings"], "Cyclic derivation: " + " -> ".join(trail + [ident]))
                return
            if ident in visited or ident not in bindings:
                return
            visiting.add(ident)
            for parent in sorted(binding_dependencies.get(ident, ())):
                visit(parent, trail + [ident])
            visiting.remove(ident)
            visited.add(ident)

        for ident in bindings:
            visit(ident, [])

        condition_references = {}
        for ci, condition in enumerate(scenario["conditions"]):
            cp = base + ["conditions", ci]
            source_refs(condition["support"], cp + ["support"])
            refs = list(iter_binding_references(condition, reference_schema, catalog, "condition"))
            condition_references[condition["id"]] = {ref.identifier for ref in refs}
            for ref in refs:
                binding(ref.identifier, cp + list(ref.path), ref.kinds)
                parent = bindings.get(ref.identifier)
                if (condition["kind"] not in {"domain_property", "manual_observation"}
                        and parent and parent["selector"]["kind"] == "domain_object"):
                    error("DOMAIN_BINDING_USE", cp + list(ref.path),
                          "A domain object can be tested using its registered properties")
            validate_condition_parameters(condition, cp, catalog=catalog,
                                          schema_version=profile["schema_version"], bindings=bindings,
                                          conditions=conditions, error=error, scenario_effect=scenario["effect"])
            parameters = condition["parameters"]
            if condition["kind"] == "manual_observation":
                support = condition["support"]
                if support["basis"] == "hypothesis" or not support["evidence"] or any(
                        not ref.get("locator", "").startswith("fragment:") or not ref["locator"][9:].strip()
                        for ref in support["evidence"]):
                    error("MANUAL_OBSERVATION_SUPPORT", cp + ["support"],
                          "Manual observation requires an established premise and exact source fragment citations")
            if condition["kind"] == "domain_property":
                definition = catalog["domain_properties"].get(parameters["property"], {})
                if definition.get("value_type") == "go_module":
                    modules = {components[ref]["name"] for ref in scenario["component_refs"]
                               if ref in components and components[ref]["ecosystem"] == "Go"}
                    literal = parameters["expected"]["literal"]
                    if not isinstance(literal, str) or literal not in modules:
                        error("DOMAIN_MODULE_SCOPE", cp + ["parameters", "expected", "literal"],
                              "Expected an exact Go module declared for this scenario")
            if condition["kind"] == "environment" and parameters.get("feature") == "go.build.packages":
                component_refs = scenario["component_refs"]
                owner = components.get(component_refs[0]) if len(component_refs) == 1 else None
                if owner is None or owner["ecosystem"] != "Go":
                    error("PACKAGE_COMPONENT", base + ["component_refs"],
                          "Build package membership requires exactly one Go component in scope")
                    continue
                paths = parameters["expected"].get("literal")
                if isinstance(paths, list):
                    for pi, package in enumerate(paths):
                        if isinstance(package, str) and not package_in_module(package, owner["name"]):
                            error("PACKAGE_COMPONENT", cp + ["parameters", "expected", "literal", pi],
                                  "Package import path lies outside the declared Go component")

        # An input-property descriptor is consumed by the guard and need not
        # also be asserted as a Boolean requirement in the scenario formula.
        property_descriptors = {}
        for ident, condition in conditions.items():
            target = condition["parameters"].get("input_property")
            if (condition["kind"] == "protection" and target in conditions
                    and conditions[target]["kind"] == "data_property"):
                property_descriptors[ident] = target
                condition_references[ident].update(condition_references[target])
        used = set()

        def expression(expr, path, *, under_not=False):
            if "exclusion_coverage" in expr:
                coverage = expr["exclusion_coverage"]
                cp = path + ["exclusion_coverage"]
                source_refs(coverage["support"], cp + ["support"])
                if under_not:
                    error("COVERAGE_POLARITY", cp, "An entry-point inventory requires a positive disjunction")
                component = components.get(coverage["component"])
                if (not component or component["ecosystem"] != "Go"
                        or coverage["component"] not in scenario["component_refs"]
                        or affected_version(coverage["version"], component["affected"])["value"] != "TRUE"):
                    error("COVERAGE_RELEASE", cp, "The audited version must be an affected release of this Go component")
                # Each branch must identify one reviewed operation or a direct package filter.
                package_entries = {c["id"] for c in scenario["conditions"] if c["kind"] == "environment"
                                   and c["parameters"].get("feature") == "go.build.packages"
                                   and c["parameters"].get("operator") == "contains_any"
                                   and c["support"]["basis"] != "hypothesis" and c["id"] not in bindings}
                branches = [({b["condition"]} if set(b) == {"condition"} and b["condition"] in package_entries
                             else _required_calls(b, conditions)) for b in expr["any"]]
                entries = coverage["entry_points"]
                if (len(entries) != len(branches) or any(len(branch) != 1 for branch in branches)
                        or set(entries) != set().union(*branches)):
                    error("COVERAGE_BRANCHES", cp + ["entry_points"],
                          "Each alternative must require one distinct listed operation or package condition")
                for index, entry in enumerate(entries):
                    if entry in package_entries:
                        continue
                    selector = bindings.get(entry, {}).get("selector", {})
                    if (selector.get("kind") != "symbol" or selector.get("component") != coverage["component"]
                            or len(selector.get("names", [])) != 1 or not selector.get("package")):
                        error("COVERAGE_ENTRY", cp + ["entry_points", index],
                              "Expected one exact Go symbol from the audited component")
            if "condition" in expr:
                ident = expr["condition"]
                if ident not in conditions:
                    error("UNKNOWN_CONDITION", path + ["condition"], f"Unknown condition {ident!r} in this scenario")
                else:
                    used.add(ident)
            elif "not" in expr:
                expression(expr["not"], path + ["not"], under_not=True)
            else:
                op = "all" if "all" in expr else "any"
                for i, child in enumerate(expr[op]):
                    expression(child, path + [op, i], under_not=under_not)

        expression(scenario["logic"], base + ["logic"])
        used.update(target for ident, target in property_descriptors.items() if ident in used)
        for ident in sorted(conditions.keys() - used):
            error("UNUSED_CONDITION", base + ["conditions"], f"Condition {ident!r} is not referenced by the scenario formula")
        _validate_negation(scenario["logic"], bindings, conditions, base + ["logic"], error,
                           binding_dependencies, condition_references)
        if not _logic_satisfiable(scenario["logic"]):
            error("CONTRADICTORY_LOGIC", base + ["logic"],
                  "No alternative is consistent: the formula requires contradictory truth values for conditions")
    return errors


def _required_calls(expr, conditions):
    """Operation bindings whose calls are prerequisites on every path through this branch."""
    if "condition" in expr:
        condition = conditions.get(expr["condition"], {})
        params = condition.get("parameters", {})
        if condition.get("kind") == "operation" and params.get("state") in {"present", "reachable", "executed"}:
            return {params["subject"]}
        return set()
    if "not" in expr:
        return set()
    if "all" in expr:
        return set().union(*(_required_calls(child, conditions) for child in expr["all"]))
    return set.intersection(*(_required_calls(child, conditions) for child in expr["any"]))


def _validate_negation(logic, bindings, conditions, path, error, binding_dependencies, condition_references):
    """Require negative assertions to use entities grounded outside negation.

    Positive all children contribute their union. An any expression guarantees
    only bindings established by every alternative. Each alternative is checked
    with its own positive conditions and the enclosing common context. This
    avoids enumerating the exponentially many combinations of nested any nodes.
    It checks representation, not satisfiability of project execution paths.
    """
    def closure(refs):
        result, pending = set(), list(refs)
        while pending:
            ident = pending.pop()
            if ident in result or ident not in bindings:
                continue  # Unknown references and cycles have separate errors.
            result.add(ident)
            pending.extend(binding_dependencies.get(ident, ()))
        return result

    refs = {ident: closure(condition_references.get(ident, ())) for ident in conditions}
    guaranteed = {}
    needed = {}

    def summarize(expr):
        if "condition" in expr:
            all_refs = refs.get(expr["condition"], set())
            positive = all_refs
        elif "not" in expr:
            _, all_refs = summarize(expr["not"])
            positive = set()
        else:
            op = "all" if "all" in expr else "any"
            children = [summarize(child) for child in expr[op]]
            all_refs = set().union(*(child[1] for child in children))
            if op == "all":
                positive = set().union(*(child[0] for child in children))
            else:
                positive = set.intersection(*(child[0] for child in children))
        guaranteed[id(expr)] = positive
        needed[id(expr)] = all_refs
        return positive, all_refs

    def visit(expr, pointer, available):
        if "condition" in expr:
            return
        if "not" in expr:
            missing = needed[id(expr)] - available
            if missing:
                error("UNBOUND_NEGATION", pointer + ["not"],
                      "Bindings must be established outside this negation in every applicable branch: "
                      + ", ".join(sorted(missing)))
            # No descendant of a negation can introduce a new binding, even
            # under a nested double negation. The outer check covers them all.
            return
        op = "all" if "all" in expr else "any"
        children = expr[op]
        for i, child in enumerate(children):
            context = set(available)
            if op == "all":
                for j, sibling in enumerate(children):
                    if j != i:
                        context.update(guaranteed[id(sibling)])
            visit(child, pointer + [op, i], context)

    summarize(logic)
    visit(logic, path, set())


def _logic_satisfiable(logic):
    """Check Boolean consistency of condition IDs, not domain/project facts.

    Negation is pushed to leaves. Required conjunctions and literals are handled
    before alternatives; choices backtrack with their own truth assignments.
    A and not A in different alternatives therefore do not conflict globally.
    """
    def normalize(expr, negate=False):
        if "condition" in expr:
            return ("condition", expr["condition"], not negate)
        if "not" in expr:
            return normalize(expr["not"], not negate)
        original = "all" if "all" in expr else "any"
        operator = ({"all": "any", "any": "all"}[original] if negate else original)
        return (operator, tuple(normalize(child, negate) for child in expr[original]))

    def solve(pending, values):
        choices = []
        while pending:
            expr = pending.pop()
            if expr[0] == "condition":
                _, ident, value = expr
                if ident in values and values[ident] != value:
                    return False
                values[ident] = value
            elif expr[0] == "all":
                pending.extend(expr[1])
            else:
                choices.append(expr)
        if not choices:
            return True
        choices.sort(key=lambda expr: len(expr[1]))
        alternative = choices.pop(0)
        return any(solve(choices + [child], values.copy()) for child in alternative[1])

    return solve([normalize(logic)], {})

