"""Collect or replay Go advisory sources and run two independent profile stages."""
from datetime import datetime, timezone
from functools import partial
from hashlib import sha256
from http.client import HTTPException, HTTPSConnection
import os
from pathlib import Path
from tempfile import mkdtemp

from . import go_profile_sources, profile_pipeline
from .advisory_ids import CVE, canonical_id
from .evidence_validation import strict_json
from .profile_pipeline_validation import json_bytes, write_json


MANIFEST = "package-manifest.json"
MAX_RESPONSE_BYTES = 8 * 1024 * 1024


def _saved_target(manifest, root):
    if not manifest.resolve().is_relative_to(root):
        raise ValueError(f"Source package escapes its directory: {manifest}")
    with manifest.open("rb") as stream:
        limit = 16 * go_profile_sources.MAX_BYTES
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError(f"Source manifest exceeds the size limit: {manifest}")
    candidate = strict_json(raw)
    target = candidate.get("target") if isinstance(candidate, dict) else None
    if not isinstance(target, dict) or ("cve" in target) == ("id" in target):
        raise ValueError(f"Missing source package identity: {manifest}")
    if not canonical_id(target.get("cve") or target.get("id")):
        raise ValueError(f"Missing source package identity: {manifest}")
    return target


def _saved_sources(root, component, issues, cve=None):
    """Support a single bundle or a collection, including earlier CLI attempts."""
    root = Path(root).resolve(strict=True)
    if not root.is_dir():
        raise ValueError(f"Expected a source package directory: {root}")
    if (root / MANIFEST).is_file():
        manifests = [root / MANIFEST]
    elif (root / "sources" / MANIFEST).is_file():
        manifests = [root / "sources" / MANIFEST]
    else:
        manifests = sorted({*root.glob(f"*/{MANIFEST}"), *root.glob(f"*/sources/{MANIFEST}")})
    for manifest in manifests:
        try:
            target = _saved_target(manifest, root)
        except (OSError, ValueError, RecursionError) as exc:
            issues.append(f"{manifest}: {exc}")
            continue
        if target.get("component") != component:
            continue
        identifier = target.get("cve") or target["id"]
        if cve is not None and identifier != cve:
            continue
        # Use the manifest only to locate candidates. URL, bytes, fragment and
        # target validation also runs on replay, before aliases or text are used.
        try:
            bundle = go_profile_sources.load_sources(manifest.parent, identifier, component)
        except (OSError, ValueError, RecursionError) as exc:
            if cve is not None:
                raise
            issues.append(f"{manifest}: {exc}")
            continue
        yield manifest.parent, bundle


def resolve_cve_aliases(alias, component, source_package=None):
    if source_package is None:
        return [go_profile_sources.resolve_cve_alias(alias, component=component)]
    alias = canonical_id(alias)
    if not alias:
        return []
    issues = []
    matches = set()
    for _, bundle in _saved_sources(source_package, component, issues):
        primary = bundle["target"].get("cve") or bundle["target"]["id"]
        if bundle["component_confirmed"] and alias in {primary, *map(canonical_id, bundle["aliases"])}:
            matches.add(primary)
    if not matches and issues:
        raise ValueError("Cannot verify the alias from the saved packages: " + "; ".join(issues))
    if len(matches) > 1:
        raise ValueError(f"Saved packages disagree about the advisory for {alias} and {component}")
    return sorted(matches)


def call_model(stage, instructions, context, *, model, logs):
    """One stateless, text-only Responses API request. The model has no tools."""
    name = model or os.environ.get("POSTSCA_GENERATION_MODEL")
    key = os.environ.get("OPENAI_API_KEY")
    if not name or not key:
        raise ValueError("Generation requires OPENAI_API_KEY and --generation-model or POSTSCA_GENERATION_MODEL")
    directory = logs / stage
    body = json_bytes({"model": name, "instructions": instructions,
                       "input": json_bytes(context).decode("utf-8"), "store": False,
                       "tools": [], "text": {"format": {"type": "json_object"}}})
    directory.mkdir(parents=True, exist_ok=False)
    (directory / "request.json").write_bytes(body)
    metadata = {"stage": stage, "model": name, "request_sha256": sha256(body).hexdigest(),
                "started_at": datetime.now(timezone.utc).isoformat()}
    connection = HTTPSConnection("api.openai.com", timeout=180)
    try:
        connection.request("POST", "/v1/responses", body=body, headers={
            "Content-Type": "application/json", "Authorization": "Bearer " + key})
        response = connection.getresponse()
        metadata["http_status"] = response.status
        if response.status != 200:
            raise ValueError(f"{stage}: model provider returned HTTP {response.status}")
        raw = response.read(MAX_RESPONSE_BYTES + 1)
        if len(raw) > MAX_RESPONSE_BYTES:
            raise ValueError(f"{stage}: model response exceeds the size limit")
        (directory / "response.json").write_bytes(raw)
        metadata["response_sha256"] = sha256(raw).hexdigest()
        result = strict_json(raw)
        if not isinstance(result, dict) or result.get("status") != "completed":
            raise ValueError(f"{stage}: incomplete model response")
        output = result.get("output")
        if not isinstance(output, list) or not all(isinstance(item, dict) for item in output):
            raise ValueError(f"{stage}: invalid model output")
        messages = [item for item in output if item.get("type") == "message"]
        if len(messages) != 1 or messages[0].get("role") != "assistant":
            raise ValueError(f"{stage}: expected one assistant message")
        parts = messages[0].get("content", [])
        if not isinstance(parts, list) or not parts or not all(
                isinstance(part, dict) and part.get("type") == "output_text" and isinstance(part.get("text"), str)
                for part in parts):
            raise ValueError(f"{stage}: expected a JSON text response")
        document = strict_json("".join(part["text"] for part in parts).encode("utf-8"))
        if not isinstance(document, dict):
            raise ValueError(f"{stage}: expected a JSON object")
        return document
    except (HTTPException, OSError) as exc:
        raise ValueError(f"{stage}: model provider connection failed: {exc}") from exc
    finally:
        connection.close()
        write_json(directory / "metadata.json", metadata)


def generate_missing_pair(*, cve, component, aliases, profiles, work, source_package=None, model=None, draft=None,
                          draft_report=None):
    """Keep each attempt separate. Only the pipeline may publish a revision."""
    root, store = Path(work).resolve(), Path(profiles).resolve()
    if root.is_relative_to(store):
        raise ValueError("Generation work must be outside the profile registry")
    root.mkdir(parents=True, exist_ok=True)
    attempt = Path(mkdtemp(prefix="attempt-", dir=root))
    identity = {"cve": cve} if CVE.fullmatch(cve) else {"advisory_id": cve, "cve": None}
    result = {"status": "draft_only", **identity, "component": component, "work": str(attempt)}
    try:
        if draft is not None:
            submitted = attempt / "submitted-profile.json"
            submitted.write_bytes(draft)
            result.update(submitted_profile=str(submitted), submitted_sha256=sha256(draft).hexdigest())
        if source_package is None:
            sources = attempt / "sources"
            result["source_package"] = str(sources)
            bundle = go_profile_sources.collect_sources(cve, component, aliases, sources)
        else:
            issues = []
            matches = list(_saved_sources(source_package, component, issues, cve))
            if issues:
                result["source_package_diagnostics"] = issues
            if len(matches) != 1:
                details = " (" + "; ".join(issues) + ")" if issues else ""
                raise ValueError(f"Expected one saved package for {cve} / {component}, found {len(matches)}{details}")
            sources, bundle = matches[0]
        result["source_package"] = str(sources)
        if not bundle.get("cve_rejected") and (not bundle["component_confirmed"] or not bundle["fragments"]):
            raise ValueError(f"Sources do not establish the exact Go component {component} for {cve}")
        invoke = partial(call_model, model=model, logs=attempt / "model")
        decision = profile_pipeline.generate_go_profile(cve=cve, component=component, source_dir=sources,
            work=attempt / "pipeline", profiles=store, model=invoke, draft=draft, draft_report=draft_report)
        result.update(status=decision["status"], reason=decision["reason"], pipeline=decision)
    except (OSError, ValueError, RuntimeError, KeyError, TypeError, RecursionError) as exc:
        result["reason"] = str(exc)
    try:
        write_json(attempt / "result.json", result)
    except OSError as exc:
        result["journal_error"] = str(exc)
    return result
