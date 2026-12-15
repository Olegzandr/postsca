"""Coverage is assessed by the second reviewer, not recomputed by admission."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from postsca.admission_validation import nodes, validate_admission
from postsca.profile_validation import validate_profile
from tests.test_admission import ROOT, extract_package, read_json, write_json, recompute_groups


def format_only_complete_package(package):
    """Forge a mechanically consistent review claiming completeness from format alone.

    This alters only drafts/reports in a disposable package. Frozen source bytes
    and their manifest are retained. It is deliberately not a real content review.
    """
    path = package / "drafts/profile.json"
    profile = read_json(path)
    profile["coverage"]["mode"] = "complete_for_component_scope"
    profile["coverage"]["known_gaps"] = []
    for scenario in profile["scenarios"]:
        scenario["known_gaps"] = []
    write_json(path, profile)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    report = read_json(package / "reports/verification.json")
    report["subject"]["sha256"] = digest
    present = nodes(profile)
    report["checks"] = [c for c in report["checks"] if c["profile_pointer"] in present]
    for check in report["checks"]:
        check["related_profile_pointers"] = [p for p in check["related_profile_pointers"] if p in present]
        if check["profile_pointer"] == "/coverage":
            check.update(status="passed", basis="stated", required_correction=None,
                         claim="The complete_for_component_scope value has a valid JSON representation.",
                         reason="Only the coverage format was checked; no exhaustive content review was performed.")
    ids = {c["id"] for c in report["checks"]}
    for family in ("stages", "requested_groups"):
        for group in report[family].values():
            group["check_ids"] = [cid for cid in group["check_ids"] if cid in ids]
    report["pointer_coverage"]["inventory"] = [row for row in report["pointer_coverage"]["inventory"] if row["pointer"] in present]
    for row in report["pointer_coverage"]["inventory"]:
        row["check_ids"] = [cid for cid in row["check_ids"] if cid in ids]
    recompute_groups(report)
    report["gates"]["recommendation"] = "eligible_complete"
    report["gates"]["completeness"].update(status="passed", blocking_check_ids=[], reason="The coverage format is valid.")
    structural = package / "reports/structural-check.json"
    result = read_json(structural)
    result["profile"]["sha256"] = digest
    write_json(structural, result)
    structural_sha = hashlib.sha256(structural.read_bytes()).hexdigest()
    def refresh_artifacts(value):
        if isinstance(value, dict):
            if value.get("path") == "reports/structural-check.json" and "sha256" in value:
                value["sha256"] = structural_sha
            for child in value.values():
                refresh_artifacts(child)
        elif isinstance(value, list):
            for child in value:
                refresh_artifacts(child)
    refresh_artifacts(report)
    write_json(package / "reports/verification.json", report)
    return profile, report


class AdmissionCoverageTests(unittest.TestCase):
    def test_complete_final_decision_is_honored_without_recomputing_content(self):
        with tempfile.TemporaryDirectory(prefix=".admission-coverage-", dir=ROOT) as name:
            work = Path(name)
            package = extract_package(work)
            profile, report = format_only_complete_package(package)
            self.assertEqual(validate_profile(profile), [])
            self.assertEqual(report["gates"]["recommendation"], "eligible_complete")
            # Even an incomplete explanation is the reviewer's responsibility.
            # admit must not run its former competing completeness policy.
            validated = validate_admission(package)
            self.assertEqual(validated["recommendation"], "eligible_complete")
            out = work / "decision.json"
            store = work / "profiles"
            result = subprocess.run([sys.executable, "-m", "postsca", "admit", "--package", str(package),
                                     "--profiles", str(store), "--out", str(out)], cwd=ROOT,
                                    capture_output=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
            decision = read_json(out)
            self.assertEqual(decision["recommendation"], "eligible_complete")
            self.assertEqual(decision["registration"]["status"], "registered")
            self.assertEqual((store / decision["profile_path"]).read_bytes(),
                             (package / "drafts/profile.json").read_bytes())

    def test_full_coverage_with_negative_decision_is_rejected(self):
        with tempfile.TemporaryDirectory(prefix=".admission-coverage-", dir=ROOT) as name:
            package = extract_package(Path(name))
            _, report = format_only_complete_package(package)
            report["gates"]["recommendation"] = "draft_only"
            write_json(package / "reports/verification.json", report)
            with self.assertRaisesRegex(ValueError, "second verifier did not approve"):
                validate_admission(package)
