"""Compare catalogued properties in a single validated object frame."""
from collections import Counter
import json
from operator import eq, ge, gt, le, lt, ne

from .domain_predicates import domain_value_valid
from .profile_resources import load_resources


FRAME_PREFIX = "domain_observation"
HANDLER = "domain.property"
OPERATORS = {"eq": eq, "ne": ne, "lt": lt, "le": le, "gt": gt, "ge": ge}


def _name(value):
    return isinstance(value, str) and bool(value.strip())


def _bound_object(subject, bindings, instances, components, root, trail=()):
    """Resolve declared parents in this same frame, including symbol ownership."""
    if subject in trail:
        return None
    selector = bindings[subject]
    instance = instances.get(subject)
    if not isinstance(instance, dict) or not _name(instance.get("id")):
        return None
    kind = selector["kind"]
    if kind == "root_context":
        return instance if instance.get("root") == selector["name"] == root else None
    if kind == "symbol":
        component = components.get(selector["component"], {})
        return instance if (root == "runtime" and instance.get("module") == component.get("name")
                            and instance.get("package") == selector["package"]
                            and instance.get("symbol") in selector["names"]) else None
    if kind == "role":
        return instance if root == "runtime" and instance.get("role") == selector["role"] else None
    if kind != "domain_object" or instance.get("type") != selector["type"]:
        return None
    if selector.get("component") and instance.get("module") != components[selector["component"]]["name"]:
        return None
    parent = _bound_object(selector["context"], bindings, instances, components, root, (*trail, subject))
    return instance if parent and instance.get("parent") == parent["id"] else None


def recorded_frames(profile, scenario, session):
    """Read only context records whose build, configuration and provenance were accepted."""
    context = getattr(session, "context_info", None)
    if not context:
        return
    prefix = [FRAME_PREFIX, profile["profile_id"], str(int(profile["revision"])), scenario["id"]]
    records = [row for row in context["values"] if row["eligible"] and len(row["path"]) == 6
               and row["path"][:4] == prefix and all(map(_name, row["path"][4:]))]
    counts = Counter((row["root"], *row["path"][4:]) for row in records)
    for row in records:
        run, frame = row["path"][4:]
        if counts[row["root"], run, frame] != 1:
            continue
        try:
            document = json.loads(row["value_json"])
        except (ValueError, RecursionError):
            continue
        instances = document.get("bindings") if isinstance(document, dict) else None
        if not isinstance(instances, dict):
            continue
        bindings = {b["id"]: b["selector"] for b in scenario["bindings"]}
        components = {c["id"]: c for c in profile["components"]}
        # Distinct objects may not share an ID within a record. The same
        # binding is reused when several predicates describe one object.
        identities = [v["id"] for v in instances.values() if isinstance(v, dict) and _name(v.get("id"))]
        if len(set(identities)) != len(identities):
            continue
        objects = {name: instance for name, selector in bindings.items()
                   if selector["kind"] == "domain_object"
                   if (instance := _bound_object(name, bindings, instances, components, row["root"]))}
        if objects:
            yield (f"record:{row['id']}", objects,
                   {"kind": "target_context", "sha256": context["sha256"], "pointer": row["pointer"],
                    "run_id": run, "frame_id": frame, "provenance": row["provenance"]})


def _object_fact(catalog, condition, instance, frame, proof):
    params = condition["parameters"]
    name = params["property"]
    properties = instance.get("properties")
    if not isinstance(properties, dict) or name not in properties:
        return None
    actual = properties[name]
    if not domain_value_valid(catalog, name, instance["type"], actual):
        return {"frame": frame, "binding": params["subject"], "object_id": instance["id"],
                "value": "UNKNOWN", "proof": proof, "reason": "Observed value is outside the catalogued domain"}
    truth = OPERATORS[params["operator"]](actual, params["expected"]["literal"])
    return {"frame": frame, "binding": params["subject"], "object_id": instance["id"],
            "object_type": instance["type"], "actual": actual, "value": "TRUE" if truth else "FALSE", "proof": proof}


def observe_domain_properties(profile, scenario, rows, session, static_frames=()):
    """Report definite values for individual objects without claiming build-wide coverage."""
    conditions = [(c, row) for c, row in zip(scenario["conditions"], rows, strict=True)
                  if c["kind"] == "domain_property" and row["value"] == "UNKNOWN"
                  and row["completion"] in {"not_dispatched", "completed"}]
    if not conditions:
        return
    _, catalog = load_resources(profile["schema_version"], profile["catalog_version"])
    frames = [*recorded_frames(profile, scenario, session), *static_frames]
    for condition, row in conditions:
        subject = condition["parameters"]["subject"]
        facts = [fact for key, objects, proof in frames if subject in objects
                 if (fact := _object_fact(catalog, condition, objects[subject], key, proof)) is not None]
        if not facts and row["completion"] == "completed":
            continue  # Preserve the diagnostic of an existing specialized check.
        values = {f["value"] for f in facts}
        value = next(iter(values)) if len(values) == 1 else "UNKNOWN"
        prediction = any(f["proof"]["kind"] in {"typed_path", "static_call_input"} for f in facts)
        reason = ("Catalogued comparison on individually bound objects"
                  if facts else "No eligible typed path or target observation establishes this property for the bound object")
        if not facts and row.get("static_input_sources"):
            reason = "The linked argument has typed source evidence, but its label properties have no proof on the same input path."
            if any(src.get("input_filters") for src in row["static_input_sources"]):
                reason = ("Caller-side input restrictions were established for this conversion. "
                          "Their scope does not establish an admissible label with these properties through all input stages.")
            elif any(src.get("local_input_path", {}).get("request_host_callers") for src in row["static_input_sources"]):
                reason = ("A linked caller supplies a host field from an HTTP request to this conversion. "
                          "The domain names admitted for that request are unknown.")
            elif any(src.get("local_input_path", {}).get("operation") == "net.SplitHostPort"
                     for src in row["static_input_sources"]):
                reason = ("The hostname at a conversion site was traced to the caller's host/port parameter. "
                          "The domain names admitted for that parameter are unknown.")
        row.update(status=value, value=value, completion="completed", selected_handler=HANDLER,
                   basis={"code": "domain_property_scoped" if facts else "domain_observation_missing",
                          "reason": reason, "predicate": condition["parameters"], "evidence": [],
                          "object_observations": facts, "contains_static_paths": prediction})
