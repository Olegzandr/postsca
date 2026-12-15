"""Formal checks shared by generation and independent review of a Go profile."""
from .admission_validation import require_go_version_contract
from .coverage_scope import LIMITED_SCHEMA
from .domain_predicates import has_legacy_go_assertion
from .evidence_validation import require
from .profile_validation import profile_keys, validate_profile
from .scenario_review_policy import (MANUAL_OBSERVATION_SCHEMA, exclusion_coverages, profile_review_subjects,
                                     reviewed_complete_scope, validate_review_disposition, validate_sufficiency_gaps)


CURRENT_GO_PAIR = (LIMITED_SCHEMA, "0.3.21")


def resource_pair_for(target, submitted_profile=None):
    """Only a supplied draft can reuse a previously issued schema and catalog."""
    if isinstance(submitted_profile, dict):
        pair = submitted_profile.get("schema_version"), submitted_profile.get("catalog_version")
        if pair in {("0.4.16", "0.3.15"), ("0.4.17", "0.3.16"), ("0.4.20", "0.3.17"),
                    ("0.4.21", "0.3.18"), ("0.4.22", "0.3.19"), ("0.4.23", "0.3.20"), ("0.4.24", "0.3.21")}:
            return pair
        previous = ("0.4.0", "0.3.0") if "cve" in target else ("0.4.1", "0.3.1")
        if pair in (previous, ("0.4.2", "0.3.2"), ("0.4.3", "0.3.3"), ("0.4.4", "0.3.4"), ("0.4.5", "0.3.4"), ("0.4.6", "0.3.5"), ("0.4.7", "0.3.6"), ("0.4.8", "0.3.7"), ("0.4.9", "0.3.8"), ("0.4.10", "0.3.9"), ("0.4.11", "0.3.10"), ("0.4.12", "0.3.11"), ("0.4.13", "0.3.12"), ("0.4.14", "0.3.13"), ("0.4.15", "0.3.14")):
            return pair
    return CURRENT_GO_PAIR


def _evidence(refs, fragments, pointer, *, needed=True):
    require(isinstance(refs, list) and (refs or not needed), f"{pointer}: missing fragment evidence")
    for ref in refs:
        require(isinstance(ref, dict) and isinstance(ref.get("source"), str)
                and isinstance(ref.get("locator"), str)
                and (ref["source"], ref["locator"]) in fragments,
                f"{pointer}: evidence must name a fragment belonging to the cited source")


def fragment_refs(sources):
    return {(f["source_id"], "fragment:" + f["id"]) for f in sources["fragments"]}


def _reviewed_claims(profile):
    yield "/coverage", profile["coverage"]["support"]
    for index, area in enumerate(profile["coverage"].get("open_areas", [])):
        yield f"/coverage/open_areas/{index}", area["support"]
    yield "/components/0/affected", profile["components"][0]["affected"]["support"]
    for i, scenario in enumerate(profile["scenarios"]):
        yield f"/scenarios/{i}", scenario["support"]
        if "effect_detail" in scenario:
            yield f"/scenarios/{i}/effect_detail", scenario["effect_detail"]["support"]
        for pointer, coverage in exclusion_coverages(scenario["logic"], f"/scenarios/{i}/logic"):
            yield pointer, coverage["support"]
        for j, condition in enumerate(scenario["conditions"]):
            yield f"/scenarios/{i}/conditions/{j}", condition["support"]


def check_admission_evidence(profile, report, manifest):
    """Bind the conditions and the reviewer's citations to the frozen triage evidence."""
    errors = validate_profile(profile)
    require(not errors, "ADMISSION: invalid profile: " + "; ".join(
        e["pointer"] + " " + e["message"] for e in errors[:8]))
    refs = fragment_refs(manifest)
    _check_release_evidence(profile, manifest)
    for pointer, claim in _reviewed_claims(profile):
        require(claim["basis"] != "hypothesis", f"ADMISSION: unsubstantiated hypothesis at {pointer}")
        _evidence(claim["evidence"], refs, pointer)
    for check in report["checks"]:
        _evidence(check["evidence"], refs, check["pointer"])


def _check_release_evidence(profile, manifest):
    """Bind each negative coverage claim to the exact verified release in the source bundle."""
    for i, scenario in enumerate(profile["scenarios"]):
        for pointer, coverage in exclusion_coverages(scenario["logic"], f"/scenarios/{i}/logic"):
            module = next(c["name"] for c in profile["components"] if c["id"] == coverage["component"])
            release = next((s for s in manifest["sources"] if s["id"] == "go_release"), {})
            require(manifest["target"]["component"] == module and release.get("revision") == coverage["version"],
                    f"{pointer}: audited Go release differs from the source package")
            citations = {(r["source"], r["locator"]) for r in coverage["support"]["evidence"]}
            cited = {f.get("locator"): f["text"] for f in manifest["fragments"]
                     if f["source_id"] == "go_release" and ("go_release", "fragment:" + f["id"]) in citations}
            require(cited.get("/go_sum") == coverage["go_sum"] and "/identifier_index" in cited,
                    f"{pointer}: cite the verified release checksum and production source inventory")
            package_sets = [c["parameters"]["expected"]["literal"] for c in scenario["conditions"]
                            if c["id"] in coverage["entry_points"] and c["kind"] == "environment"]
            if package_sets:
                from json import loads
                inventory = loads(cited.get("/package_inventory", "[]"))
                require(all(set(paths).issubset(inventory) for paths in package_sets),
                        f"{pointer}: cite the verified package inventory covering the named paths")


def required_review(profile, source_package, profile_id, revision, generation, *, expected_pair=CURRENT_GO_PAIR):
    """Resolve each draft citation and construct independent, mandatory review subjects."""
    require_go_version_contract(profile)
    errors = validate_profile(profile)
    require(not errors, "Invalid profile: " + "; ".join(
        e["pointer"] + " " + e["message"] for e in errors[:8]))
    require(not has_legacy_go_assertion(profile), "New Go profile revisions cannot use source_stated")
    target = source_package["target"]
    identifier = target.get("id") or target["cve"]
    require(profile_keys(profile) == [(identifier, "Go", target["component"])],
            "Draft targets a different advisory or Go component")
    require((profile["schema_version"], profile["catalog_version"]) == expected_pair,
            "Draft uses a different schema/catalog pair")
    require(profile["profile_id"] == profile_id and profile["revision"] == revision,
            "Draft identity or revision differs from the request")
    aliases = set(profile["vulnerability"]["aliases"])
    verified_aliases = set(source_package["aliases"])
    require(aliases <= verified_aliases, "Draft has an alias absent from the source package")
    if "id" in target:
        missing_aliases = verified_aliases - aliases
        require(not missing_aliases, "Draft omitted verified advisory aliases: " + ", ".join(sorted(missing_aliases)))
    declared = {s["id"]: s for s in source_package["sources"]}
    for source in profile["sources"]:
        original = declared.get(source["id"])
        require(original is not None and source["url"] == original["url"]
                and source["kind"] == original["kind"]
                and source["retrieved_on"] == original["retrieved_at"][:10]
                and source.get("revision") == original.get("revision"),
                "Draft source metadata differs from the source package: " + source["id"])
    refs = fragment_refs(source_package)
    _check_release_evidence(profile, source_package)
    hypotheses = []
    for pointer, claim in _reviewed_claims(profile):
        _evidence(claim["evidence"], refs, pointer)
        if claim["basis"] == "hypothesis":
            hypotheses.append(pointer)
    required = profile_review_subjects(profile)
    for field in ("unresolved", "conflicts"):
        required.extend(f"/generation/{field}/{i}" for i in range(len(generation[field])))
    return required, hypotheses


def verify_checks(review, required, fragments, subject_sha, package_sha, *, gap_profile=None):
    require(isinstance(review, dict) and review.get("subject_sha256") == subject_sha
            and review.get("source_package_sha256") == package_sha,
            "Reviewer response refers to a different draft or source package")
    checks = review.get("checks")
    require(isinstance(checks, list), "Reviewer did not return a list of checks")
    by_pointer = {}
    sufficiency_pointers = {p for p in required if p.startswith("/scenarios/") and p.endswith("/sufficiency")}
    problems = []
    for check in checks:
        require(isinstance(check, dict), "Invalid review check")
        pointer = check.get("pointer")
        require(isinstance(pointer, str) and pointer in required and pointer not in by_pointer,
                f"Unexpected or duplicate review subject: {pointer}")
        by_pointer[pointer] = check
        status, reason = check.get("status"), check.get("reason")
        require(status in ("passed", "unverified", "failed") and isinstance(reason, str) and reason.strip(),
                f"{pointer}: invalid review status or missing reason")
        positive_unknown = pointer in sufficiency_pointers and status == "unverified"
        _evidence(check.get("evidence"), fragments, pointer, needed=status == "passed" or positive_unknown)
        if positive_unknown and gap_profile is not None and gap_profile["schema_version"] in {
                MANUAL_OBSERVATION_SCHEMA, LIMITED_SCHEMA}:
            validate_sufficiency_gaps(gap_profile, pointer, check)
        if status != "passed" and not positive_unknown:
            problems.append(f"{pointer}: {status}: {reason}")
    missing = [p for p in required if p not in by_pointer]
    if missing:
        problems.append("Missing mandatory checks: " + ", ".join(missing))
    require(not problems, "; ".join(problems))
    if any("coverage_scope" in check for check in checks):
        require(gap_profile is not None, "A coverage_scope assessment requires the exact profile")
        reviewed_complete_scope(gap_profile, checks)
    sufficiency = {p: {k: by_pointer[p][k] for k in ("status", "reason", "evidence")} for p in sufficiency_pointers}
    for pointer, check in by_pointer.items():
        validate_review_disposition(pointer, check, sufficiency, gap_profile)
    return sufficiency
