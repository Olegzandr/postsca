"""Fresh, independently reviewed profiles; admit records the reviewer's decision."""
from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import zipfile

from .evidence_validation import local_path, pointer_value, require, sha, strict_json
from .llm_runners import ReplayRunner
from .profile_pipeline_validation import (
    check_profile, json_bytes, validate_generation, validate_verification_schema, verify_package, write_json,
)
from .admission_store import register_admission
from .admission_validation import validate_admission
from .coverage_scope import LIMITED_MODE, LIMITED_SCHEMA
from .decision_json import load_decision_document
from .go_profile_review import fragment_refs, required_review, resource_pair_for, verify_checks
from .go_profile_versions import canonicalize_generated_go_profile
from .profile_resources import load_resources
from .profile_store import ProfileStore
from .rejected_profile import (
    CATALOG_VERSION as REJECTED_CATALOG, OFFICIAL_RECORD, SCHEMA_VERSION as REJECTED_SCHEMA,
    official_rejection_source, rejection_evidence, rejection_report,
)
from .scenario_review_policy import (MANUAL_OBSERVATION_SCHEMA, REVIEW_PROTOCOL, SUFFICIENCY_GAP_FORMAT,
                                     reviewed_complete_scope)

ROOT = Path(__file__).resolve().parents[1]
PREFIX = "evidence/CVE-2019-11254/"
GENERATE = ("drafts/profile.json", "drafts/generation-report.json")
VERIFY = ("reports/verification.json",)
GO_PROMPTS = Path(__file__).with_name("go_profile_prompts")


def now():
    return datetime.now(timezone.utc).isoformat()


def frozen_copy(source, target):
    """Copy only manifest-listed inputs; historical output is never an input."""
    source, target = Path(source), Path(target)
    archive = zipfile.ZipFile(source) if source.is_file() else None
    try:
        def read(relative):
            return archive.read(PREFIX + relative) if archive else local_path(relative, source.resolve()).read_bytes()
        raw = read("package-manifest.json")
        manifest = strict_json(raw)
        require(manifest["target"] == {"cve": "CVE-2019-11254", "ecosystem": "Go", "module": "gopkg.in/yaml.v2"},
                "Unexpected evidence target")
        target.mkdir(parents=True)
        seen = set()
        for row in manifest["files"]:
            relative = row["path"]
            require(relative not in seen and relative.split("/")[0] not in {"drafts", "reports", ".venv", "_smoke"},
                    "Manifest includes duplicate or mutable input: " + relative)
            seen.add(relative)
            destination = local_path(relative, target.resolve())
            data = read(relative)
            require(sha(data) == row["sha256"] and len(data) == row["size"], "Input hash/size mismatch: " + relative)
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(data)
        (target / "package-manifest.json").write_bytes(raw)
        return manifest
    finally:
        if archive:
            archive.close()


def _snapshot(directory):
    return {p.relative_to(directory).as_posix(): sha(p.read_bytes())
            for p in directory.rglob("*") if p.is_file() and "__pycache__" not in p.parts}


def _check_profile_binding(package, stage, journal):
    """Reject stale model assertions before replay can refresh any tool hashes."""
    report = GENERATE[1] if stage == "generate" else VERIFY[0]
    pointer = "/draft/sha256" if stage == "generate" else "/subject/sha256"
    document = strict_json((package / report).read_bytes())
    try:
        expected = pointer_value(document, pointer)
    except (KeyError, IndexError, ValueError, TypeError):
        expected = None
    actual = sha((package / "drafts/profile.json").read_bytes())
    if expected != actual:
        diagnostic = {"code": "profile_sha256_mismatch", "report": report,
                      "pointer": pointer, "expected": expected, "actual": actual,
                      "message": "Reported profile SHA-256 does not match the delivered draft bytes"}
        journal.setdefault("diagnostics", []).append(diagnostic)
        raise ValueError(f"{report}{pointer}: expected SHA-256 {expected}, actual {actual}")


def _bindings(package, manifest, stage):
    """Replay refreshes only declared hashes of new technical artifacts."""
    updates = []
    allowed_files = {"reports/package-check.json", "reports/structural-check.json"}
    expected_artifact = GENERATE[1] if stage == "generate" else VERIFY[0]
    documents = {}
    for binding in manifest.get("replay_bindings", []):
        if binding["stage"] != stage:
            continue
        artifact, pointer, relative = binding["artifact"], binding["pointer"], binding["file"]
        require(artifact == expected_artifact and relative in allowed_files and pointer.endswith("/sha256"),
                "Replay may bind only declared technical SHA-256 fields")
        document = documents.setdefault(artifact, strict_json((package / artifact).read_bytes()))
        try:
            parent = pointer_value(document, pointer.rsplit("/", 1)[0])
        except (KeyError, IndexError, ValueError) as exc:
            raise ValueError("Replay binding pointer does not resolve: " + pointer) from exc
        require(isinstance(parent, dict) and parent.get("path") == relative and isinstance(parent.get("sha256"), str),
                "Replay binding must name the exact referenced artifact")
        old = parent["sha256"]
        parent["sha256"] = sha((package / relative).read_bytes())
        updates.append({**binding, "before": old, "after": parent["sha256"]})
    for relative, document in documents.items():
        write_json(package / relative, document)
    return updates


def _prompt(stage, context, artifact_paths, model):
    assignment = (context / "tasks" / (stage + ".md")).read_text(encoding="utf-8")
    return f"""Execute the assignment below for CVE-2019-11254 / gopkg.in/yaml.v2.
This is a new {stage} context. Use only the supplied frozen sources, schemas and
the current input artifacts. No network research, previous conversation, other
profiles, or external store. Read reports/pipeline-input.json for exact hashes.
Requested model: {model or 'archival replay; original model not recorded'}.
Write these outputs as UTF-8 JSON files: {', '.join(artifact_paths)}.
Do not change supplied files, invoke admit/analyze, or activate any profile.
The repository controller performs trusted integrity/structural checks. Frozen
tools are reference material; do not execute them or overwrite technical reports.
Generation: inputs in the report must be supplied frozen materials (plus the
supplied package-check if useful); do not invent a structural-check hash. The
controller checks your final profile after this call. Calculate the exact SHA-256
of the profile bytes you write and use it in generation-report.draft.
Verification: all technical reports and exact subject/input SHA-256 values are
supplied. Independently evaluate every required group and source claim; the
generation report is a list of claims, not evidence of their truth. Mark missing
evidence unverified. Use the supplied verification schema exactly.
Return a short final statement after saving outputs. Do not put credentials in
outputs or read authentication files. Substantive findings must never be adjusted
to make admission pass.

Current registration contract (replaces older controller-policy wording in the
frozen assignment): verification makes the final content decision in
gates.recommendation. Use eligible_partial only if the submitted scenarios and
their prerequisites are supported, eligible_complete only if completeness is
also supported, otherwise draft_only. Admit checks the exact subject binding and
registers that decision; it does not recalculate gates from individual checks.
The frozen schema's decision_owner=program and activation_allowed=false are
legacy fields for who writes the store, not an additional content reviewer.

--- Original assignment ---
{assignment}
"""


def run_pipeline(source: Path, work: Path, profiles: Path, runner):
    """Return a persisted journal, including failures; refuse reused work dirs."""
    source, work, profiles = Path(source).resolve(), Path(work).resolve(), Path(profiles).resolve()
    if work.exists():
        raise ValueError("Use a new work directory: existing results are never reused")
    require(not work.is_relative_to(profiles) and not profiles.is_relative_to(work),
            "Store and isolated model work directory must not overlap")
    require(not work.is_relative_to(source) if source.is_dir() else True, "Work must not be inside input package")
    if source.is_dir():
        require(not profiles.is_relative_to(source) and not source.is_relative_to(profiles),
                "Source package and profile store must not overlap")
    work.mkdir(parents=True)
    package = work / "package"
    replay = isinstance(runner, ReplayRunner)
    journal = {"format_version": "1.0", "started_at": now(), "status": "running",
               "mode": "replay" if replay else "live", "source": str(source),
               "package": "package", "profiles": str(profiles), "stages": [],
               "admission_invoked": False, "replay_bindings": []}
    def save():
        write_json(work / "runs.json", journal)
    try:
        journal["phase"] = "input_integrity"
        frozen_copy(source, package)
        journal["input_manifest_sha256"] = sha((package / "package-manifest.json").read_bytes())
        if source.is_file():
            journal["source_archive_sha256"] = sha(source.read_bytes())
        integrity = verify_package(package)
        require(integrity["integrity_status"] == "passed", "Frozen package integrity failed")
        journal["integrity_summary"] = integrity["summary"]
        manifest = strict_json((runner.recording_dir / "manifest.json").read_bytes()) if replay else None
        for stage, required in (("generate", GENERATE), ("verify", VERIFY)):
            journal["phase"] = stage
            context = work / "contexts" / stage
            frozen_copy(package, context)
            inputs = ["reports/package-check.json"]
            if stage == "verify":
                inputs += [*GENERATE, "reports/structural-check.json"]
                # Auxiliary archival scripts are hashed report inputs, never executed.
                if replay:
                    inputs += [p.relative_to(package).as_posix() for p in (package / "reports/generation-run").rglob("*") if p.is_file()]
            for relative in inputs:
                destination = context / relative
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(package / relative, destination)
            write_json(context / "reports/pipeline-input.json", {
                "stage": stage, "mode": journal["mode"], "created_at": now(),
                "input_sha256": _snapshot(context),
                "model": getattr(runner, "model", None),
                "technical_checks_owner": "repository controller; not the model",
            })
            before = _snapshot(context)
            artifact_paths = tuple(row["path"] for row in manifest["stages"][stage]["artifacts"]) if replay else required
            require(set(required) <= set(artifact_paths), "Missing required model output")
            require(all(p in required or (replay and stage == "generate" and p.startswith("reports/generation-run/"))
                        for p in artifact_paths), "Unexpected model artifact path")
            prompt = _prompt(stage, context, artifact_paths, getattr(runner, "model", None))
            output_dir = work / "stages" / stage
            stage_record = {"stage": stage, "status": "running", "context_inputs": before,
                            "log_directory": f"stages/{stage}"}
            journal["stages"].append(stage_record)
            save()
            try:
                result = runner.run(stage, prompt, None, output_dir, context, artifact_paths=artifact_paths)
            except Exception:
                stage_record["status"] = "failed"
                if (output_dir / "metadata.json").is_file():
                    stage_record["metadata"] = strict_json((output_dir / "metadata.json").read_bytes())
                raise
            stage_record.update(status="completed", metadata=result.metadata)
            after = _snapshot(context)
            require(all(after.get(p) == digest for p, digest in before.items()), "Model changed supplied input bytes")
            require(verify_package(package, write=False)["integrity_status"] == "passed", "Aggregate input changed")
            for relative, data in result.artifacts.items():
                destination = local_path(relative, package)
                require(not destination.exists(), "Model output would overwrite an input")
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(data)
            _check_profile_binding(package, stage, journal)
            if stage == "generate":
                structural, code = check_profile(package)
                journal["profile_sha256"] = structural["profile"]["sha256"]
                require(code == 0, "Generated profile failed structural validation; see package/reports/structural-check.json")
            if replay:
                journal["replay_bindings"] += _bindings(package, manifest, stage)
            if stage == "generate":
                generation = validate_generation(package)
                require(generation["status"] == "draft_ready_for_review", "Generation is blocked")
            else:
                validate_verification_schema(package)
        journal["phase"] = "admit"
        journal["admission_invoked"] = True
        command = [sys.executable, "-m", "postsca", "admit", "--package", str(package),
                   "--profiles", str(profiles), "--out", str(work / "decision.json")]
        environment = {k: v for k, v in os.environ.items() if not k.endswith(("_KEY", "_TOKEN", "_SECRET", "_PASSWORD"))}
        completed = subprocess.run(command, cwd=ROOT, env=environment, capture_output=True, timeout=240)
        (work / "admit.stdout.log").write_bytes(completed.stdout)
        (work / "admit.stderr.log").write_bytes(completed.stderr)
        journal["admit_command"] = {"argv": command, "exit_code": completed.returncode}
        if (work / "decision.json").is_file():
            journal["decision"] = strict_json((work / "decision.json").read_bytes())
        journal["status"] = "admitted" if completed.returncode == 0 else "rejected"
        journal["output_sha256"] = {p: sha((package / p).read_bytes()) for p in (*GENERATE, *VERIFY)}
    except (OSError, ValueError, RuntimeError, KeyError, TypeError, UnicodeError, subprocess.SubprocessError, zipfile.BadZipFile) as exc:
        journal["status"] = "failed"
        journal["error"] = str(exc)
    finally:
        journal["finished_at"] = now()
        save()
    return journal


def _generated_profile_bytes(raw):
    """Locate the profile value in a strictly validated generation response."""
    text = raw.decode("utf-8").strip()
    decoder = json.JSONDecoder()
    offset = 1
    while True:
        key_start = len(text) - len(text[offset:].lstrip())
        key, key_end = decoder.raw_decode(text, key_start)
        colon = text.index(":", key_end)
        value_start = len(text) - len(text[colon + 1:].lstrip())
        _, value_end = decoder.raw_decode(text, value_start)
        if key == "profile":
            return text[value_start:value_end].encode("utf-8")
        offset = text.index(",", value_end) + 1


def _prepare_rejection(work, source_dir, manifest, identifier, component, profile_id, revision):
    source = official_rejection_source(strict_json(manifest), identifier, component)
    original = work / OFFICIAL_RECORD
    original.parent.mkdir()
    original.write_bytes(local_path(source["path"], source_dir).read_bytes())
    profile = {
        "$schema": f"urn:vkr:cve-profile:schema:{REJECTED_SCHEMA}",
        "schema_version": REJECTED_SCHEMA, "catalog_version": REJECTED_CATALOG,
        "profile_id": profile_id, "revision": revision,
        "vulnerability": {"id": identifier, "aliases": [], "status": "REJECTED"},
        "components": [{"id": "component", "ecosystem": "Go", "name": component}], "scenarios": [],
        "rejection": rejection_evidence(source),
    }
    raw = json_bytes(profile)
    write_json(work / GENERATE[0], profile)
    write_json(work / VERIFY[0], rejection_report(profile, raw, manifest))


def _save_go_decision(work, result):
    try:
        write_json(work / "decision.json", result)
    except OSError as exc:
        # Publication already has its authoritative receipt in the store.
        result["diagnostics"] = [{"code": "decision_write_failed", "path": str(work / "decision.json"),
                                  "message": str(exc)}]
    return result


def generate_go_profile(*, cve, component, source_dir, work, profiles, model, draft=None, draft_report=None):
    """Review one missing Go profile in two independent sessions using a frozen source package.

    A generator can return its UTF-8 response bytes to bind review and admission
    to the original profile value, including its numeric literals.
    """
    from .go_profile_sources import load_sources, source_target

    work, source_dir, profiles = (Path(p).resolve() for p in (work, source_dir, profiles))
    for directory in (source_dir, profiles):
        require(not work.is_relative_to(directory) and not directory.is_relative_to(work),
                "Generation work, sources and profile store must be separate")
    work.mkdir(parents=True, exist_ok=False)
    result = {"status": "draft_only", "work": str(work), "component": component,
              "draft_origin": "generated" if draft is None else "submitted", "phase": "sources"}
    try:
        target = source_target(cve, component)
        identifier = target.get("id") or target["cve"]
        result["advisory_id" if "id" in target else "cve"] = identifier
        manifest_path = source_dir / "package-manifest.json"
        manifest = manifest_path.read_bytes()
        sources = load_sources(source_dir, identifier, component)
        rejected = sources.get("cve_rejected") is True
        require(sources["target"] == target and (rejected or sources["component_confirmed"] is True),
                "No source confirms the exact Go component for this advisory")
        require(manifest_path.read_bytes() == manifest, "Source manifest changed during collection")
        (work / "package-manifest.json").write_bytes(manifest)
        manifest_sha = sha(manifest)
        profile_id = f"{identifier.lower()}:go:{component}"
        revision = 1
        if (profiles / "index.json").exists():
            existing = ProfileStore(profiles)
            revision += max((row["revision"] for row in existing.records.values()
                             if row["revision"] and isinstance(row["document"], dict)
                             and row["document"].get("profile_id") == profile_id), default=0)
        if rejected:
            result.update(phase="admit", draft_origin="official_cve")
            _prepare_rejection(work, source_dir, manifest, identifier, component, profile_id, revision)
            validated = validate_admission(work)
            registration = register_admission(profiles, validated, only_if_missing=True)
            require(registration["registration"]["active"], "Existing historical revision is inactive")
            result.update(status="admitted", reason="Official CVE record is REJECTED",
                          profile_sha256=validated["profile_sha256"], registration=registration)
            return _save_go_decision(work, result)
        require(draft_report is None or draft is not None, "A generation report requires the matching submitted profile")
        submitted_profile = None
        if draft is not None:
            result["phase"] = "submit"
            require(isinstance(draft, bytes), "A submitted draft must contain its original UTF-8 bytes")
            draft_bytes = draft
            draft_path = work / GENERATE[0]
            draft_path.parent.mkdir(parents=True)
            draft_path.write_bytes(draft)
            submitted_profile = strict_json(draft)
        resource_pair = resource_pair_for(target, submitted_profile)
        schema, catalog = load_resources(*resource_pair)
        context = {**sources, "profile_id": profile_id, "revision": revision,
                   "profile_schema": schema, "catalog": catalog, "source_package_sha256": manifest_sha}
        original_generation = None
        if draft is None:
            result["phase"] = "generate"
            generation = model("generate", (GO_PROMPTS / "generate.md").read_text(encoding="utf-8"), context)
            if isinstance(generation, bytes):
                original_generation = generation
                generation = strict_json(original_generation)
            if isinstance(generation, dict) and generation.get("profile") is not None:
                if original_generation is not None:
                    draft_bytes = _generated_profile_bytes(original_generation)
                else:
                    profile = canonicalize_generated_go_profile(generation["profile"], sources)
                    generation = {**generation, "profile": profile}
                    draft_bytes = json_bytes(profile)
                draft_path = work / GENERATE[0]
                draft_path.parent.mkdir(parents=True)
                draft_path.write_bytes(draft_bytes)
        else:
            generation = {"profile": submitted_profile, "unresolved": [], "conflicts": [], "origin": "submitted"}
            if draft_report is not None:
                require(isinstance(draft_report, bytes), "Expected original generation report bytes")
                (work / "submitted-generation-report.json").write_bytes(draft_report)
                original = strict_json(draft_report)
                # Compare JSON including numeric tokens; Python considers True == 1 and rounds floats.
                def number(token):
                    return ("number", token)
                exact_draft = json.loads(draft, parse_int=number, parse_float=number)
                exact_report = json.loads(draft_report, parse_int=number, parse_float=number)
                require(isinstance(exact_report, dict) and exact_report.get("profile") == exact_draft,
                        "The supplied generation report describes a different profile")
                generation.update(unresolved=original.get("unresolved"), conflicts=original.get("conflicts"),
                                  original_report_sha256=sha(draft_report))
        if original_generation is None:
            write_json(work / GENERATE[1], generation)
        else:
            report_path = work / GENERATE[1]
            report_path.parent.mkdir(parents=True, exist_ok=True)
            report_path.write_bytes(original_generation)
        require(isinstance(generation, dict) and "profile" in generation, "Generator omitted profile")
        profile = generation["profile"]
        for field in ("unresolved", "conflicts"):
            require(isinstance(generation.get(field), list) and
                    all(isinstance(item, str) and item.strip() for item in generation[field]),
                    "Generator must supply a list of issues: " + field)
        require(profile is not None, "Generator could not form a draft: " +
                "; ".join(generation["unresolved"] + generation["conflicts"]))
        required, hypotheses = required_review(load_decision_document(draft_bytes), sources, profile_id, revision,
                                                generation, expected_pair=resource_pair)
        draft_sha = sha(draft_bytes)
        result.update(phase="verify", profile_sha256=draft_sha)
        review_context = {**context, "profile": profile, "subject_sha256": draft_sha,
                          "generation": {k: generation[k] for k in ("unresolved", "conflicts")},
                          "required_checks": required}
        review_context["submitted_profile_utf8"] = draft_bytes.decode("utf-8")
        if resource_pair[0] in {MANUAL_OBSERVATION_SCHEMA, LIMITED_SCHEMA}:
            review_context["sufficiency_gap_format"] = SUFFICIENCY_GAP_FORMAT
        review = model("verify", (GO_PROMPTS / "verify.md").read_text(encoding="utf-8"), review_context)
        write_json(work / "reports/review.json", review)
        sufficiency = verify_checks(review, required, fragment_refs(sources), draft_sha, manifest_sha,
                                    gap_profile=profile)
        require(not hypotheses, "Reviewed draft still states a hypothesis at: " + ", ".join(hypotheses))
        require(sources == load_sources(source_dir, identifier, component) and manifest_path.read_bytes() == manifest,
                "Source evidence changed during independent review")
        # Completeness here concerns scenarios supported by the supplied sources.
        # Keep the existing store's scope vocabulary, with every check mandatory in either case.
        complete = reviewed_complete_scope(profile, review["checks"])
        report = {"review_protocol": REVIEW_PROTOCOL,
                  "subject": {"path": GENERATE[0], "sha256": draft_sha, **{k: profile[k] for k in
                   ("profile_id", "revision", "schema_version", "catalog_version")}},
                  "source_package_sha256": manifest_sha, "checks": review["checks"],
                  "gates": {"recommendation": "eligible_complete" if complete else "eligible_partial",
                            "scenarios": [{"scenario_id": s["id"], "gate": {"status": "passed"},
                                           "positive_sufficiency": sufficiency[f"/scenarios/{i}/sufficiency"]}
                                          for i, s in enumerate(profile["scenarios"])],
                            "completeness": {"status": "passed" if complete else "unverified"}}}
        if profile["coverage"]["mode"] == LIMITED_MODE:
            report["generation_report_sha256"] = sha((work / GENERATE[1]).read_bytes())
        write_json(work / VERIFY[0], report)
        result["phase"] = "admit"
        validated = validate_admission(work)
        require(validated["profile_sha256"] == draft_sha and validated["manifest_sha256"] == manifest_sha
                and validated["report_sha256"] == sha(json_bytes(report)), "Reviewed artifact bytes changed")
        registration = register_admission(profiles, validated, only_if_missing=True)
        require(registration["registration"]["active"], "Existing historical revision is inactive")
        result.update(status="admitted", reason="Active revision available", registration=registration)
    except (ValueError, RuntimeError, OSError, KeyError, IndexError, TypeError, ImportError) as exc:
        result["reason"] = f"{result['phase']}: {exc}"
    return _save_go_decision(work, result)
