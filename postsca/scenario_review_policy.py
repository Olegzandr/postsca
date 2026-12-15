"""Per-scenario sufficiency decisions for independently reviewed Go profiles."""
import re

from .evidence_validation import pointer_value, require
from .exclusion_coverage import guarded_groups
from .coverage_scope import LIMITED_SCHEMA


REVIEW_PROTOCOL = "postsca-go-scenario-review/2"
MANUAL_OBSERVATION_SCHEMA = "0.4.24"
SUFFICIENCY_GAP_FORMAT = "logic-pointer/v1"
COMPLETE_SCOPE = "complete_for_component_scope"


def reviewed_complete_scope(profile, checks):
    """Recognize an explicit completeness assessment of an older selected profile."""
    mode = profile["coverage"]["mode"]
    complete = mode == COMPLETE_SCOPE
    for row in checks:
        if "coverage_scope" in row:
            require(row["pointer"] == "/coverage" and row["status"] == "passed"
                    and mode == "selected_scenarios" and row["coverage_scope"] == COMPLETE_SCOPE,
                    "coverage_scope is only supported on a passed legacy /coverage check")
            complete = True
    return complete


def validate_sufficiency_gaps(profile, pointer, check):
    if not re.fullmatch(r"/scenarios/\d+/sufficiency", pointer) or check["status"] != "unverified":
        return
    gaps = check.get("missing_premises")
    require(isinstance(gaps, list) and gaps, f"{pointer}: identify missing premises by logic branch")
    root = pointer.removesuffix("/sufficiency") + "/logic"
    for gap in gaps:
        require(isinstance(gap, dict) and set(gap) == {"branch", "fact", "why"}
                and all(_text(value) for value in gap.values()), f"{pointer}: invalid missing premise")
        branch = gap["branch"]
        invalid = f"{pointer}: invalid logic branch {branch}"
        require(re.fullmatch(re.escape(root) + r"(?:/(?:all|any)/(?:0|[1-9][0-9]*)|/not)*", branch), invalid)
        try:
            node = pointer_value(profile, branch)
        except (IndexError, KeyError, ValueError):
            node = None
        require(isinstance(node, dict), invalid)


def _text(value):
    return isinstance(value, str) and bool(value.strip())


def _fragment_evidence(evidence):
    return isinstance(evidence, list) and evidence and all(
        isinstance(ref, dict) and set(ref) == {"source", "locator"} and _text(ref["source"])
        and isinstance(ref["locator"], str) and ref["locator"].startswith("fragment:")
        and _text(ref["locator"][len("fragment:"):]) for ref in evidence)


def validate_review_disposition(pointer, check, sufficiency, profile=None):
    if check.get("disposition") == "represented_as_open_area" or "coverage_refs" in check:
        areas = (profile or {}).get("coverage", {}).get("open_areas", [])
        refs = check.get("coverage_refs")
        allowed = {f"/coverage/open_areas/{i}" for i in range(len(areas))}
        require(re.fullmatch(r"/generation/(unresolved|conflicts)/\d+", pointer)
                and check.get("disposition") == "represented_as_open_area"
                and "sufficiency_refs" not in check and isinstance(refs, list) and refs
                and all(isinstance(ref, str) and ref in allowed for ref in refs)
                and len(refs) == len(set(refs)),
                f"{pointer}: require a reference to each reviewed open area representing this issue")
        return
    if not pointer.startswith("/generation/unresolved/"):
        require("disposition" not in check and "sufficiency_refs" not in check,
                f"{pointer}: dispositions are only supported for unresolved generation questions")
        return
    if check.get("disposition") == "resolved":
        require("sufficiency_refs" not in check, f"{pointer}: a resolved question cannot defer to sufficiency")
        return
    refs = check.get("sufficiency_refs")
    require(check.get("disposition") == "positive_sufficiency_only" and isinstance(refs, list) and refs
            and all(isinstance(ref, str) and ref in sufficiency and sufficiency[ref]["status"] == "unverified"
                    for ref in refs) and len(set(refs)) == len(refs),
            f"{pointer}: require a documented resolution or a link to each unverified positive-sufficiency check")


def _scenario_ids(profile):
    scenarios = profile.get("scenarios")
    require(isinstance(scenarios, list) and scenarios, "Missing profile scenarios for sufficiency review")
    ids = [row.get("id") if isinstance(row, dict) else None for row in scenarios]
    require(all(_text(value) for value in ids) and len(set(ids)) == len(ids),
            "Sufficiency review requires distinct scenario IDs")
    return ids


def exclusion_coverages(expr, pointer):
    for path, group in guarded_groups(expr, pointer):
        yield path + "/exclusion_coverage", group["exclusion_coverage"]


def profile_review_subjects(profile):
    """Mandatory pointers derived from the reviewed draft, in reviewer prompt order."""
    pointers = ["", "/vulnerability", "/components/0", "/components/0/affected", "/coverage", "/scenarios"]
    pointers.extend(f"/coverage/open_areas/{i}"
                    for i in range(len(profile["coverage"].get("open_areas", []))))
    affected = profile["components"][0]["affected"]
    for key in ("intervals", "fixed_releases"):
        pointers.extend(f"/components/0/affected/{key}/{i}" for i in range(len(affected.get(key, []))))
    for i, scenario in enumerate(profile["scenarios"]):
        path = f"/scenarios/{i}"
        pointers.extend((path, path + "/logic", path + "/sufficiency"))
        pointers.extend(p for p, _ in exclusion_coverages(scenario["logic"], path + "/logic"))
        if profile["schema_version"] in {"0.4.4", "0.4.5", "0.4.6", "0.4.7", "0.4.8", "0.4.9", "0.4.10", "0.4.11", "0.4.12", "0.4.13", "0.4.14", "0.4.15", "0.4.16", "0.4.17", "0.4.20", "0.4.21", "0.4.22", "0.4.23", "0.4.24", "0.4.25"}:
            pointers.append(path + "/triage")
        if profile["schema_version"] in {"0.4.2", "0.4.3", "0.4.4", "0.4.5", "0.4.6", "0.4.7", "0.4.8", "0.4.9", "0.4.10", "0.4.11", "0.4.12", "0.4.13", "0.4.14", "0.4.15", "0.4.16", "0.4.17", "0.4.20", "0.4.21", "0.4.22", "0.4.23", "0.4.24", "0.4.25"} or not profile["vulnerability"]["id"].startswith("CVE-"):
            pointers.append(path + "/effect")
        for field in ("effect_detail", "manual_question"):
            if field in scenario:
                pointers.append(f"{path}/{field}")
        for field in ("bindings", "conditions", "constraints"):
            for j, item in enumerate(scenario.get(field, [])):
                pointer = f"{path}/{field}/{j}"
                pointers.append(pointer)
                if field == "conditions" and item["kind"] == "source_stated":
                    pointers.append(pointer + "/parameters/statement")
                if field == "conditions" and item["kind"] in {"domain_property", "manual_observation"}:
                    pointers.append(pointer + "/parameters")
                if field == "conditions" and "manual_question" in item:
                    pointers.append(pointer + "/manual_question")
    return pointers


def validate_sufficiency_map(decision, profile):
    require(decision.get("review_protocol") == REVIEW_PROTOCOL, "Missing or unknown scenario review protocol")
    policy = decision.get("positive_sufficiency")
    require(isinstance(policy, dict) and set(policy) == set(_scenario_ids(profile)),
            "Positive sufficiency must cover every profile scenario exactly once")
    for scenario, item in policy.items():
        require(isinstance(item, dict) and set(item) == {"status", "reason", "evidence"}
                and item["status"] in ("passed", "unverified") and _text(item["reason"]),
                f"Invalid positive sufficiency decision for {scenario}")
        require(_fragment_evidence(item["evidence"]), f"Missing fragment evidence for positive sufficiency of {scenario}")
    return policy


def report_sufficiency(report, profile):
    """Extract the scoped decisions and bind each to its independent review check."""
    gates = report["gates"].get("scenarios")
    checks = report.get("checks")
    rows = gates if isinstance(gates, list) else []
    sufficiency_checks = [item for item in (checks if isinstance(checks, list) else [])
                          if isinstance(item, dict) and isinstance(item.get("pointer"), str)
                          and item["pointer"].endswith("/sufficiency")]
    if ("review_protocol" not in report and not sufficiency_checks
            and not any(isinstance(row, dict) and "positive_sufficiency" in row for row in rows)):
        return None
    require(report.get("review_protocol") == REVIEW_PROTOCOL, "Missing or unknown scenario review protocol")
    policy = {}
    for row in rows:
        scenario = row.get("scenario_id") if isinstance(row, dict) else None
        require(_text(scenario) and scenario not in policy, "Missing or duplicate scenario in sufficiency review")
        gate = row.get("gate")
        require(isinstance(gate, dict) and gate.get("status") == "passed",
                f"Necessary conditions did not pass review for {scenario}")
        policy[scenario] = row.get("positive_sufficiency")
    validate_sufficiency_map({"review_protocol": REVIEW_PROTOCOL, "positive_sufficiency": policy}, profile)
    expected = {f"/scenarios/{i}/sufficiency": policy[key] for i, key in enumerate(_scenario_ids(profile))}
    require(isinstance(checks, list), "Missing independent review checks")
    required = set(profile_review_subjects(profile))
    seen = set()
    for check in checks:
        pointer = check.get("pointer") if isinstance(check, dict) else None
        require(isinstance(pointer, str) and pointer not in seen and
                (pointer in required or re.fullmatch(r"/generation/(unresolved|conflicts)/(0|[1-9][0-9]*)", pointer)),
                f"Unexpected or duplicate review subject: {pointer}")
        seen.add(pointer)
        validate_review_disposition(pointer, check, expected, profile)
        if pointer in expected:
            if profile["schema_version"] in {MANUAL_OBSERVATION_SCHEMA, LIMITED_SCHEMA}:
                validate_sufficiency_gaps(profile, pointer, check)
            assessment = {name: check.get(name) for name in ("status", "reason", "evidence")}
            require(assessment == expected[pointer], f"Sufficiency decision differs from review at {pointer}")
        else:
            require(check.get("status") == "passed", f"Mandatory review check did not pass: {pointer}")
            require(_text(check.get("reason")) and _fragment_evidence(check.get("evidence")),
                    f"Missing reason or fragment evidence for mandatory review check: {pointer}")
    missing = required - seen
    require(not missing, "Missing mandatory checks: " + ", ".join(sorted(missing)))
    return policy
