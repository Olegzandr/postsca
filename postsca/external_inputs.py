"""Validate supplied target observations and explicitly ordered trace records."""
from functools import lru_cache
from graphlib import CycleError, TopologicalSorter
import json
from pathlib import Path

from jsonschema import Draft202012Validator

from .profile_validation import json_path


SCHEMAS = Path(__file__).resolve().parent / "schemas/analysis/2.0.0"
IDENTITY = ("target_id", "build_id", "configuration_id", "snapshot_id")


class ObservationFileError(ValueError):
    """A rejected external input or sidecar; its failure is scoped to this file."""

    def __init__(self, path, reason):
        self.path = Path(path)
        super().__init__(str(reason))


def observation_diagnostic(kind, document, path, reason):
    return {"code": "external_observation_invalid", "input": kind,
            "document_path": Path(document).as_posix(), "path": Path(path).as_posix(),
            "message": f"{kind}: {Path(path).as_posix()}: {reason}"}


@lru_cache(maxsize=2)
def _schema(kind):
    schema = json.loads((SCHEMAS / f"{kind}.schema.json").read_bytes())
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def _structural_errors(kind, document):
    return [{"code": "SCHEMA", "pointer": json_path(e.absolute_path), "message": e.message}
            for e in _schema(kind).iter_errors(document)]


def _index(document, field, errors):
    result = {}
    for i, row in enumerate(document[field]):
        identifier = row["id"]
        if identifier in result:
            errors.append({"code": "DUPLICATE_ID", "pointer": f"/{field}/{i}/id",
                           "message": f"Repeated {field} identifier {identifier!r}"})
        result[identifier] = row
    return result


def validate_context(document):
    """Return structural and provenance diagnostics for one target snapshot."""
    errors = _structural_errors("context", document)
    if errors:
        return errors
    _index(document, "values", errors)
    for i, observation in enumerate(document["values"]):
        link = observation["provenance"].get("target_link")
        if link is None:
            continue
        for field in IDENTITY:
            if link[field] != document[field]:
                errors.append({"code": "TARGET_MISMATCH", "pointer": f"/values/{i}/provenance/target_link/{field}",
                               "message": f"The observation link must match the document's {field}"})
    return errors


def target_observations(document, *, target_id, build_id, configuration_id, snapshot_id):
    """Select eligible supplied observations. Identity and provenance travel with the value."""
    errors = validate_context(document)
    if errors:
        raise ValueError(errors)
    if tuple(document[field] for field in IDENTITY) != (target_id, build_id, configuration_id, snapshot_id):
        return []
    return [row for row in document["values"]
            if row["provenance"]["origin"] == "target" or "target_link" in row["provenance"]]


def _precedes(successors, first, last):
    pending = [first]
    visited = set()
    while pending:
        event = pending.pop()
        if event == last:
            return True
        if event not in visited:
            visited.add(event)
            pending.extend(successors[event])
    return False


def validate_trace(document):
    """Check declared instances, order and covered windows. Partial observation is valid."""
    errors = _structural_errors("trace", document)
    if errors:
        return errors
    objects = _index(document, "objects", errors)
    events = _index(document, "events", errors)
    streams = set(document["streams"])

    def check_ref(value, scope, pointer):
        if value in scope:
            return True
        errors.append({"code": "UNKNOWN_REFERENCE", "pointer": pointer,
                       "message": f"Unknown reference {value!r} in this run"})
        return False

    for i, event in enumerate(document["events"]):
        check_ref(event["stream"], streams, f"/events/{i}/stream")
        for j, identifier in enumerate(event["objects"]):
            check_ref(identifier, objects, f"/events/{i}/objects/{j}")

    successors = {identifier: set() for identifier in events}
    ordering = TopologicalSorter()
    for i, edge in enumerate(document["order"]):
        first, last = edge["before"], edge["after"]
        left = check_ref(first, events, f"/order/{i}/before")
        right = check_ref(last, events, f"/order/{i}/after")
        if left and right:
            successors[first].add(last)
            ordering.add(last, first)
    try:
        ordering.prepare()
    except CycleError:
        errors.append({"code": "ORDER_CYCLE", "pointer": "/order",
                       "message": "Known event order must be acyclic"})

    for i, scope in enumerate(document["coverage"]):
        pointer = f"/coverage/{i}"
        check_ref(scope["stream"], streams, pointer + "/stream")
        window = scope["window"]
        if window["kind"] == "inclusive_events":
            for bound in ("first", "last"):
                identifier = window[bound]
                if check_ref(identifier, events, pointer + "/window/" + bound):
                    if events[identifier]["stream"] != scope["stream"]:
                        errors.append({"code": "WINDOW_STREAM", "pointer": pointer + "/window/" + bound,
                                       "message": "Window endpoints must belong to the covered stream"})
            first, last = window["first"], window["last"]
            if first in events and last in events and not _precedes(successors, first, last):
                errors.append({"code": "WINDOW_ORDER", "pointer": pointer + "/window",
                               "message": "Declared order must connect the inclusive endpoints"})
    return errors
