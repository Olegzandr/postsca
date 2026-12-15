"""Repository-owned technical checks for the generation/review pipeline.

Package tools are retained as evidence, never imported or executed. Passing
these checks says nothing about source truth. The independent reviewer decides
eligibility; admit binds that decision to the exact profile bytes and registers it.
"""
from __future__ import annotations

from datetime import datetime
import os
from pathlib import Path
import tempfile

from jsonschema import Draft202012Validator, FormatChecker

from .admission_validation import date_time
from .decision_json import load_decision_document
from .evidence_validation import (
    Verifier, local_path, pointer_value, require, sha, strict_json,
)
from .profile_validation import json_path, validate_profile
from .profile_resources import UnsupportedResourcePair, resolve_resources


SCHEMAS = Path(__file__).resolve().parent / "schemas"


def json_bytes(value):
    """Stable JSON bytes, including rejection of non-finite numbers."""
    import json
    return (json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False) + "\n").encode("utf-8")


def write_json(path, value):
    """Replace one report atomically; never leave a partially written JSON."""
    path = Path(path)
    data = json_bytes(value)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(data)
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def _raw(package, relative):
    return local_path(relative, Path(package).resolve()).read_bytes()


def _read(package, relative):
    data = _raw(package, relative)
    return load_decision_document(data) if relative == "drafts/profile.json" else strict_json(data)


def _schema(package, name, trusted_path=None):
    """Require the frozen assignment's schema to equal our trusted schema."""
    trusted = (trusted_path if trusted_path is not None else SCHEMAS / name).read_bytes()
    require(_raw(package, "context/" + name) == trusted,
            "PIPELINE: package and trusted schema differ: " + name)
    schema = strict_json(trusted)
    Draft202012Validator.check_schema(schema)
    checker = FormatChecker()
    checker.checks("date-time")(date_time)
    return Draft202012Validator(schema, format_checker=checker)


def _validate_schema(package, name, document):
    errors = sorted(_schema(package, name).iter_errors(document),
                    key=lambda error: str(list(error.absolute_path)))
    require(not errors, "PIPELINE: " + name + ": " + "; ".join(
        json_path(error.absolute_path) + ": " + error.message for error in errors[:8]))


def verify_package(package, *, checked_at=None, write=True):
    """Recompute all integrity checks. An explicit replay clock is optional."""
    report = Verifier(Path(package).resolve()).verify(None)
    if checked_at is not None:
        require(date_time(checked_at), "PIPELINE: invalid integrity check timestamp")
        report["checked_at_utc"] = checked_at
    if write:
        write_json(local_path("reports/package-check.json", Path(package).resolve()), report)
    return report


def check_profile(package, *, write=True):
    """Return (structural report, exit code) in the established tool contract."""
    report = {
        "format_version": "1.0.0", "purpose": "profile_representation_only",
        "profile": {"path": "drafts/profile.json", "sha256": None},
        "schema_version": None, "catalog_version": None, "resources": [],
        "representation_status": "unverified", "activation_allowed": False,
        "stages": {
            "schema": {"status": "unverified", "diagnostics": []},
            "semantic": {"status": "unverified", "diagnostics": []},
            "content": {"status": "unverified", "diagnostics": [{
                "code": "CONTENT_NOT_CHECKED", "pointer": "",
                "message": "This tool does not verify claims against sources, completeness, or exploitability.",
            }]},
        },
    }

    def finish(code):
        if write:
            write_json(local_path("reports/structural-check.json", Path(package).resolve()), report)
        return report, code

    def failure(stage, code, message):
        report["stages"][stage] = {"status": "unverified", "diagnostics": [
            {"code": code, "pointer": "", "message": str(message)}]}

    try:
        raw = _raw(package, "drafts/profile.json")
        report["profile"]["sha256"] = sha(raw)
    except (OSError, ValueError, RuntimeError) as exc:
        failure("schema", "PROFILE_READ_ERROR", exc)
        failure("semantic", "NOT_RUN", "Profile unavailable")
        return finish(2)
    try:
        document = load_decision_document(raw)
    except (UnicodeError, ValueError, RecursionError) as exc:
        failure("schema", "JSON_PARSE_ERROR", exc)
        report["stages"]["schema"]["status"] = "failed"
        report["representation_status"] = "failed"
        failure("semantic", "NOT_RUN", "JSON parsing failed")
        return finish(1)
    try:
        versions = {key: document.get(key) if isinstance(document, dict) else None
                    for key in ("schema_version", "catalog_version")}
        report.update(versions)
        paths = resolve_resources(**versions)
        # Package paths are part of the generation-report input contract. Only
        # the trusted files used for byte comparison depend on the exact pair.
        validator = _schema(package, "profile.schema.json", paths.schema_path)
        require(_raw(package, "context/catalog.json") == paths.catalog_path.read_bytes(),
                "PIPELINE: package and trusted catalog differ")
        # These are data resources. The frozen Python snapshots are NOT run.
        for relative in ("context/profile.schema.json", "context/catalog.json"):
            report["resources"].append({"path": relative, "sha256": sha(_raw(package, relative))})
        errors = [{"code": "SCHEMA", "pointer": json_path(error.absolute_path), "message": error.message}
                  for error in sorted(validator.iter_errors(document),
                                      key=lambda error: str(list(error.absolute_path)))]
    except UnsupportedResourcePair as exc:
        failure("schema", "UNSUPPORTED_RESOURCE_PAIR", exc)
        report["stages"]["schema"]["status"] = "failed"
        report["representation_status"] = "failed"
        failure("semantic", "NOT_RUN", "Unknown profile schema/catalog pair")
        return finish(1)
    except (OSError, ValueError, RuntimeError, ImportError) as exc:
        failure("schema", "CHECK_UNAVAILABLE", exc)
        failure("semantic", "NOT_RUN", "Schema check unavailable")
        return finish(2)
    report["stages"]["schema"] = {"status": "failed" if errors else "passed", "diagnostics": errors}
    if errors:
        report["representation_status"] = "failed"
        failure("semantic", "NOT_RUN", "Schema check failed")
        return finish(1)
    try:
        errors = validate_profile(document)
    except (ValueError, RuntimeError, ImportError) as exc:
        failure("semantic", "CHECK_UNAVAILABLE", exc)
        return finish(2)
    report["stages"]["semantic"] = {"status": "failed" if errors else "passed", "diagnostics": errors}
    report["representation_status"] = "failed" if errors else "passed"
    return finish(1 if errors else 0)


def _artifact(package, record):
    require(sha(_raw(package, record["path"])) == record["sha256"],
            "PIPELINE: artifact hash mismatch: " + record["path"])


def _run_times(report):
    run = report["run"]
    require(datetime.fromisoformat(run["started_at"].replace("Z", "+00:00")) <=
            datetime.fromisoformat(run["finished_at"].replace("Z", "+00:00")),
            "PIPELINE: run timestamps are reversed")


def validate_generation(package):
    """Validate syntax and traceability of generation, never claim truth."""
    report = _read(package, "drafts/generation-report.json")
    _validate_schema(package, "generation-report.schema.json", report)
    _run_times(report)
    seen = set()
    for artifact in report["inputs"]:
        require(artifact["path"] not in seen, "PIPELINE: duplicate generation input: " + artifact["path"])
        seen.add(artifact["path"])
        _artifact(package, artifact)
    required = {"sources.json", "fragments.json", "facts.json", "module-attribution.json",
                "package-manifest.json", "context/profile.schema.json", "context/catalog.json",
                "context/generation-report.schema.json", "context/supported-go-checks.json",
                "context/section-2.4.txt", "tasks/generate.md"}
    require(required <= seen, "PIPELINE: generation inputs omit required materials: " +
            ", ".join(sorted(required - seen)))
    profile = None
    if report["draft"] is not None:
        require(report["draft"]["path"] == "drafts/profile.json", "PIPELINE: unexpected draft path")
        _artifact(package, report["draft"])
        profile = _read(package, "drafts/profile.json")
    verifier = Verifier(Path(package).resolve())
    integrity = verifier.verify(None)
    require(integrity["integrity_status"] == "passed", "PIPELINE: generation package integrity failed")
    for family in ("claims", "unresolved"):
        identifiers = set()
        for item in report[family]:
            require(item["id"] not in identifiers, "PIPELINE: duplicate " + family + " ID: " + item["id"])
            identifiers.add(item["id"])
            pointer = item["profile_pointer"]
            if pointer is not None:
                require(profile is not None, "PIPELINE: profile pointer without a draft")
                try:
                    pointer_value(profile, pointer)
                except (KeyError, IndexError, ValueError) as exc:
                    raise ValueError("PIPELINE: unresolved profile pointer: " + pointer) from exc
            for evidence in item["evidence"]:
                fragment_id = evidence["locator"].removeprefix("fragment:")
                require(fragment_id in verifier.fragments, "PIPELINE: unknown fragment: " + fragment_id)
                fragment = verifier.fragments[fragment_id]
                require(fragment["source_id"] == evidence["source_id"],
                        "PIPELINE: source/fragment mismatch: " + fragment_id)
                if family == "claims" and item["basis"] in {"stated", "derived"}:
                    require(verifier.sources[evidence["source_id"]]["usable_for_cve_claims"],
                            "PIPELINE: availability-only source cannot support a claim: " + fragment_id)
    hints = set()
    for hint in report["support_hints"]:
        pointer = hint["condition_pointer"]
        if pointer is None:
            require(report["status"] == "blocked", "PIPELINE: ready draft has an unbound analyzer hint")
            continue
        require(pointer not in hints, "PIPELINE: duplicate analyzer hint: " + pointer)
        hints.add(pointer)
        require(profile is not None, "PIPELINE: analyzer hint without a draft")
        try:
            pointer_value(profile, pointer)
        except (KeyError, IndexError, ValueError) as exc:
            raise ValueError("PIPELINE: unresolved condition pointer: " + pointer) from exc
    if profile is not None:
        expected = {f"/scenarios/{i}/conditions/{j}" for i, scenario in enumerate(profile.get("scenarios", []))
                    for j, _ in enumerate(scenario.get("conditions", []))}
        require(hints == expected, "PIPELINE: generation hints must cover each condition exactly once")
    return report


def validate_verification_schema(package):
    """Validate review syntax and subject before registering its final decision."""
    report = _read(package, "reports/verification.json")
    _validate_schema(package, "verification-report.schema.json", report)
    _run_times(report)
    subject = report["subject"]
    require(subject["path"] == "drafts/profile.json", "PIPELINE: unexpected verification subject path")
    _artifact(package, subject)
    profile = _read(package, "drafts/profile.json")
    for name in ("profile_id", "revision", "schema_version", "catalog_version"):
        require(subject[name] == profile[name], "PIPELINE: verification subject mismatch: " + name)
    return report
