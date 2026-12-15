"""Correlate a supplied single-run Go coverage observation with a rebuilt binary."""
import hashlib
from pathlib import Path
import re
import tempfile

from .external_inputs import ObservationFileError, validate_trace
from .decision_json import load_exact_document
from .target_context import build_target_binary


EVENT_SOURCE = "postsca.go.events/v1"
EVENT_FIELDS = ("target_id", "build_id", "run_id", "streams", "objects", "events", "order", "coverage")


def _native_events(path, document, digest):
    if document["provenance"]["locator"] != "sha256:" + digest or not re.fullmatch("[0-9a-f]{64}", digest):
        raise ObservationFileError(path, "Expected a SHA-256 locator for the native event recording")
    recording = path.with_name(digest + ".json")
    try:
        raw = recording.read_bytes()
        if hashlib.sha256(raw).hexdigest() != digest:
            raise ValueError("Native event recording SHA-256 differs from trace provenance")
        text = raw.decode("utf-8")
        capture = load_exact_document(text)
        if not isinstance(capture, dict):
            raise ValueError("Expected one native event recording object")
        for field in EVENT_FIELDS:
            if capture.get(field) != document[field]:
                raise ValueError(f"Trace /{field} differs from the native event recording")
    except (OSError, ValueError) as exc:
        raise ObservationFileError(recording, exc) from exc
    return recording.as_posix(), text


def covered_binary(runner, output):
    """Use one fixed instrumentation recipe; neither package selectors nor flags come from the trace."""
    packages = sorted({module["Path"] + "/..." for module in runner.modules if module.get("Path")})
    cmd = [runner.go, "build", "-trimpath", "-buildvcs=false", "-covermode=set",
           "-cover", "-coverpkg=" + ",".join(packages)]
    if runner.tags:
        cmd += ["-tags", ",".join(runner.tags)]
    runner.run([*cmd, "-o", str(output), runner.package], runner.project, env=runner.target_env)
    return "sha256:" + hashlib.sha256(output.read_bytes()).hexdigest()


def load_trace(path, runner):
    path = Path(path)
    raw = path.read_bytes()
    text = raw.decode("utf-8")
    doc = load_exact_document(text)
    errors = validate_trace(doc)
    if errors:
        raise ValueError(f"Invalid trace: {errors[0]['pointer']} {errors[0]['message']}")
    context = {"json_utf8": text}
    raw_path = None
    digest = doc["provenance"]["locator"].removeprefix("sha256:")
    native = doc["provenance"]["source"] == EVENT_SOURCE
    if native:
        raw_path, context["native_utf8"] = _native_events(path, doc, digest)
    elif re.fullmatch("[0-9a-f]{64}", digest):
        counters = path.with_name(digest + ".cover")
        try:
            counter_bytes = counters.read_bytes()
            if hashlib.sha256(counter_bytes).hexdigest() != digest:
                raise ValueError("Go coverage evidence SHA-256 differs from trace provenance")
            context["coverage_utf8"] = counter_bytes.decode("utf-8")
            raw_path = counters.as_posix()
        except FileNotFoundError:
            pass  # A trace without optional counter proof can only yield UNKNOWN.
        except (OSError, ValueError) as exc:
            raise ObservationFileError(counters, exc) from exc
    with tempfile.TemporaryDirectory(dir=runner.env["GOTMPDIR"]) as tmp:
        builder = build_target_binary if native else covered_binary
        expected = builder(runner, Path(tmp) / "traced.exe")
    runner.trace_context = {**context, "binary_sha256": expected}
    runner.trace_info = {"path": path.as_posix(), "sha256": hashlib.sha256(raw).hexdigest(),
                         "target_id": doc["target_id"], "snapshot_id": doc["snapshot_id"], "build_id": doc["build_id"],
                         "run_id": doc["run_id"], "expected_build_id": expected, "raw_path": raw_path}
    if native:
        runner.trace_info.update(raw_sha256=digest, source=EVENT_SOURCE,
                                 record_counts={k: len(doc[k]) for k in ("objects", "events", "order", "coverage")})
    return dict(runner.trace_info)
