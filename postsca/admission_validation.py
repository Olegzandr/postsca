"""Bind a second reviewer's final decision to the exact profile being registered.

The independent reviewer decides source support and completeness. Admission
checks the binding to those reviewed bytes and the Go version representation.
"""
from datetime import datetime
from pathlib import Path
import re

from .decision_json import load_decision_document
from .coverage_scope import LIMITED_MODE, LIMITED_SCHEMA
from .evidence_validation import local_path, require, sha, strict_json
from .profile_store import revision_number
from .scenario_review_policy import REVIEW_PROTOCOL, report_sufficiency, reviewed_complete_scope
from .rejected_profile import (
    DECISION_OWNER, OFFICIAL_RECORD, POLICY_VERSION, is_rejected_profile, rejection_report, verify_rejection,
)
from .versions import parse_version


def require_go_version_contract(profile):
    """Check new Go admissions against the comparator used by analyze."""
    components = profile.get("components") if isinstance(profile, dict) else None
    require(isinstance(components, list), "/components: expected an array of profile components")
    for i, component in enumerate(components):
        require(isinstance(component, dict), f"/components/{i}: expected a component object")
        if component.get("ecosystem") != "Go":
            continue
        path = f"/components/{i}/affected"
        affected = component.get("affected")
        require(isinstance(affected, dict), f"{path}: expected a Go version specification")
        scheme = affected.get("scheme")
        require(scheme == "go", f"{path}/scheme: Go profiles require affected.scheme='go', got {scheme!r}")
        intervals = affected.get("intervals", [])
        releases = affected.get("fixed_releases", [])
        require(isinstance(intervals, list), f"{path}/intervals: expected an array")
        require(isinstance(releases, list), f"{path}/fixed_releases: expected an array")

        for j, interval in enumerate(intervals):
            at = f"{path}/intervals/{j}"
            require(isinstance(interval, dict), f"{at}: expected a Go version interval")
            for side in ("lower", "upper"):
                if side in interval:
                    bound = interval[side]
                    require(isinstance(bound, dict), f"{at}/{side}: expected a version bound")
                    _require_go_version(bound.get("value"), f"{at}/{side}/value")
        for j, release in enumerate(releases):
            _require_go_version(release, f"{path}/fixed_releases/{j}")


def _require_go_version(value, pointer):
    try:
        parse_version(value)
    except ValueError as exc:
        raise ValueError(f"{pointer}: expected a canonical Go version with a v prefix, got {value!r} ({exc})") from exc


def date_time(value):
    """RFC3339 timestamp helper shared with the generation report validator."""
    if not isinstance(value, str) or not re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|[+-][0-9]{2}:[0-9]{2})", value):
        return False
    if value.endswith("-00:00") or (not value.endswith("Z") and (int(value[-5:-3]) > 23 or int(value[-2:]) > 59)):
        return False
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).tzinfo is not None
    except ValueError:
        return False


def nodes(document, at=""):
    """Enumerate JSON nodes for review tooling; not an admission criterion."""
    kind = ("object" if isinstance(document, dict) else "array" if isinstance(document, list)
            else "boolean" if isinstance(document, bool) else "null" if document is None
            else "number" if isinstance(document, (int, float)) else "string")
    result = {at: (kind, document)}
    children = document.items() if isinstance(document, dict) else enumerate(document) if isinstance(document, list) else []
    for key, value in children:
        token = str(key).replace("~", "~0").replace("/", "~1")
        result.update(nodes(value, at + "/" + token))
    return result


def _list(value):
    return value if isinstance(value, list) else []


def _dict(value):
    return value if isinstance(value, dict) else {}


def _review_metadata(report):
    """Copy assessments for provenance, without changing the final decision."""
    gates = report["gates"]
    scenarios = []
    for row in _list(gates.get("scenarios")):
        row = _dict(row)
        gate = _dict(row.get("gate"))
        if isinstance(row.get("scenario_id"), str) and gate.get("status") in {"passed", "failed", "unverified"}:
            scenarios.append({"scenario_id": row["scenario_id"], "status": gate["status"],
                              "blocking_check_ids": _list(gate.get("blocking_check_ids"))})
    completeness = _dict(gates.get("completeness"))
    completeness = {"status": completeness.get("status", "unverified"),
                    "blocking_check_ids": _list(completeness.get("blocking_check_ids"))}
    if completeness["status"] not in {"passed", "failed", "unverified"}:
        completeness["status"] = "unverified"
    checks = _list(report.get("checks"))
    reasons = []
    for check in checks:
        check = _dict(check)
        if check.get("status") not in {"failed", "unverified"}:
            continue
        for impact in _list(check.get("impact")):
            impact = _dict(impact)
            if impact.get("scope") in {"profile", "scenario", "completeness"}:
                reasons.append({"check_id": str(check.get("id", "")), "scope": impact["scope"],
                                "status": check["status"], "pointer": str(check.get("profile_pointer", "")),
                                "reason": str(check.get("reason", ""))})
    return {"scenarios": scenarios, "completeness": completeness, "reasons": reasons,
            "checks_summary": {"groups": len(_dict(report.get("requested_groups"))),
                               "pointers": len(_list(_dict(report.get("pointer_coverage")).get("inventory"))),
                               "checks": len(checks)}}


class AdmissionValidator:
    def __init__(self, package):
        self.root = Path(package).resolve()
        require(self.root.is_dir(), "ADMISSION: package directory missing")
        self.cache = {}

    def raw(self, name):
        if name not in self.cache:
            self.cache[name] = local_path(name, self.root).read_bytes()
        return self.cache[name]

    def read(self, name):
        return strict_json(self.raw(name))

    def validate(self, *, allow_historical_replay=False):
        profile_bytes = self.raw("drafts/profile.json")
        profile = load_decision_document(profile_bytes)
        report = self.read("reports/verification.json")
        require(isinstance(profile, dict), "ADMISSION: profile must be a JSON object")
        require(isinstance(report, dict), "ADMISSION: verification report must be a JSON object")
        subject = report.get("subject")
        require(isinstance(subject, dict), "ADMISSION: missing reviewed subject")
        require(subject.get("path") == "drafts/profile.json" and subject.get("sha256") == sha(profile_bytes),
                "ADMISSION: reviewed draft SHA-256 mismatch")
        for key in ("profile_id", "schema_version", "catalog_version"):
            require(isinstance(profile.get(key), str) and bool(profile[key]) and subject.get(key) == profile[key],
                    "ADMISSION: subject identity/revision mismatch: " + key)
        # These values identify a revision in the file index; this is not a
        # schema/semantic validation of the reviewed profile.
        profile["profile_id"].encode("utf-8")
        revision = revision_number(profile.get("revision"))
        require(revision is not None and revision_number(subject.get("revision")) == revision,
                "ADMISSION: subject identity/revision mismatch: revision")
        gates = report.get("gates")
        require(isinstance(gates, dict), "ADMISSION: missing second verifier decision")
        recommendation = gates.get("recommendation")
        require(recommendation in {"eligible_partial", "eligible_complete"},
                "ADMISSION: second verifier did not approve this revision: " + str(recommendation))
        if is_rejected_profile(profile):
            from .profile_validation import validate_profile

            require(not validate_profile(profile), "ADMISSION: invalid rejected CVE profile")
            manifest = self.raw("package-manifest.json")
            verify_rejection(profile, strict_json(manifest), self.raw(OFFICIAL_RECORD))
            require(report == rejection_report(profile, profile_bytes, manifest),
                    "ADMISSION: rejection report does not match the confirmed CVE record")
            return {"policy_version": POLICY_VERSION, "decision_owner": DECISION_OWNER,
                    "profile_bytes": profile_bytes, "profile_document": profile,
                    "profile_sha256": sha(profile_bytes), "report_sha256": sha(self.raw("reports/verification.json")),
                    "manifest_sha256": sha(manifest), "recommendation": recommendation,
                    "rejection": profile["rejection"], "scenarios": []}
        require_go_version_contract(profile)
        policy = report_sufficiency(report, profile)
        manifest_sha = sha(self.raw("package-manifest.json"))
        if policy is not None and any("coverage_scope" in check for check in report["checks"]):
            require(reviewed_complete_scope(profile, report["checks"]) and recommendation == "eligible_complete",
                    "ADMISSION: recommendation differs from the independent coverage assessment")
        if profile["schema_version"] == LIMITED_SCHEMA:
            limited = profile["coverage"]["mode"] == LIMITED_MODE
            expected_recommendation = "eligible_partial" if limited else "eligible_complete"
            require(recommendation == expected_recommendation,
                    "ADMISSION: recommendation differs from the reviewed coverage mode")
            if limited:
                name = "drafts/generation-report.json"
                require(report.get("generation_report_sha256") == sha(self.raw(name)),
                        "ADMISSION: limited coverage generation report SHA-256 mismatch")
                generation = self.read(name)
                expected = {f"/generation/{field}/{i}" for field in ("unresolved", "conflicts")
                            for i in range(len(generation[field]))}
                reviewed = {check["pointer"] for check in report["checks"]
                            if check["pointer"].startswith("/generation/")}
                require(reviewed == expected, "ADMISSION: limited coverage review omitted generation issues")
        metadata = {"policy_version": 2}
        if policy is not None:
            require(report.get("source_package_sha256") == manifest_sha,
                    "ADMISSION: scenario review source package SHA-256 mismatch")
            if profile["schema_version"] in {"0.4.4", "0.4.5", "0.4.6", "0.4.7", "0.4.8", "0.4.9", "0.4.10", "0.4.11", "0.4.12", "0.4.13", "0.4.14", "0.4.15", "0.4.16", "0.4.17", "0.4.20", "0.4.21", "0.4.22", "0.4.23", "0.4.24", "0.4.25"}:
                from .go_profile_review import check_admission_evidence
                check_admission_evidence(profile, report, self.read("package-manifest.json"))
            metadata = {"policy_version": 3, "review_protocol": REVIEW_PROTOCOL, "positive_sufficiency": policy}
        elif profile["schema_version"] in {"0.4.2", "0.4.3", "0.4.4", "0.4.5", "0.4.6", "0.4.7", "0.4.8", "0.4.9", "0.4.10", "0.4.11", "0.4.12", "0.4.13", "0.4.14", "0.4.15", "0.4.16", "0.4.17", "0.4.20", "0.4.21", "0.4.22", "0.4.23", "0.4.24", "0.4.25"}:
            # An unmarked older report may only replay its exact published decision.
            # The writer checks the immutable receipt while holding the store lock.
            require(allow_historical_replay and profile["schema_version"] == "0.4.2",
                    "ADMISSION: missing scenario sufficiency review protocol")
            metadata["existing_receipt_only"] = True
        return {**metadata, "decision_owner": "verifier",
                "profile_bytes": profile_bytes, "profile_document": profile,
                "profile_sha256": sha(profile_bytes), "report_sha256": sha(self.raw("reports/verification.json")),
                "manifest_sha256": manifest_sha, "recommendation": recommendation,
                **_review_metadata(report)}


def validate_admission(package, *, allow_historical_replay=False):
    try:
        return AdmissionValidator(package).validate(allow_historical_replay=allow_historical_replay)
    except (KeyError, TypeError, IndexError, OSError, RuntimeError, RecursionError, UnicodeError) as exc:
        raise ValueError(f"ADMISSION: invalid or unreadable review package: {exc}") from exc
