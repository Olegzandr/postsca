"""The reader trusts verifier decisions and checks their immutable byte binding."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from postsca.admission_store import register_admission
from postsca.admission_validation import validate_admission
from postsca.profile_store import ProfileStore
from postsca.profile_validation import validate_profile
from tests.test_admission import GO, ROOT, extract_package, read_json, write_json


FINDING = {"cve": "CVE-2019-11254", "ecosystem": "Go", "component_name": "gopkg.in/yaml.v2"}


def make_legacy_complete(profile_path, decision_path):
    """Emulate a formerly admitted complete revision with an intact bound receipt."""
    document = read_json(profile_path)
    document["coverage"]["mode"] = "complete_for_component_scope"
    document["coverage"]["known_gaps"] = []
    for scenario in document["scenarios"]:
        scenario["known_gaps"] = []
    write_json(profile_path, document)
    decision = read_json(decision_path)
    decision["profile_sha256"] = hashlib.sha256(profile_path.read_bytes()).hexdigest()
    decision["recommendation"] = "eligible_complete"
    decision["policy_version"] = 1
    decision.pop("decision_owner", None)
    decision["completeness"] = {"status": "passed", "blocking_check_ids": []}
    decision["reasons"] = []
    write_json(decision_path, decision)
    return document, decision


class ProfileAdmissionPolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix=".admission-policy-", dir=ROOT)
        cls.addClassCleanup(cls.temp.cleanup)
        cls.work = Path(cls.temp.name)
        cls.package = extract_package(cls.work)
        cls.original = cls.work / "original"
        cls.registration = register_admission(cls.original, validate_admission(cls.package))

    def setUp(self):
        self.case = Path(tempfile.mkdtemp(prefix="case-", dir=self.work))
        self.store = self.case / "profiles"
        shutil.copytree(self.original, self.store)
        self.profile = self.store / self.registration["profile_path"]
        self.decision = self.store / self.registration["decision_path"]

    def invoke(self, command):
        out = self.case / (command + ".json")
        argv = [sys.executable, "-X", "utf8", "-m", "postsca", command,
                "--sca-format", "cyclonedx-json", "--sca", str(ROOT / "tests/fixtures/sca-evidence/trivy-yaml-http.cdx.json"),
                "--profiles", str(self.store), "--out", str(out)]
        if command == "analyze":
            argv.extend(["--project", str(ROOT / "tests/fixtures/yaml/http"), "--go", str(GO)])
        result = subprocess.run(argv, cwd=ROOT, capture_output=True, timeout=240)
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8", errors="replace"))
        report = read_json(out)
        finding = next(f for f in report["findings"] if f["cve"] == FINDING["cve"])
        return report, finding

    def test_complete_receipt_with_matching_hash_and_bindings_is_selected_by_prepare(self):
        document, receipt = make_legacy_complete(self.profile, self.decision)
        self.assertEqual(validate_profile(document), [])
        self.assertEqual(receipt["profile_sha256"], hashlib.sha256(self.profile.read_bytes()).hexdigest())
        self.assertEqual(receipt["profile_id"], document["profile_id"])
        self.assertEqual(receipt["revision"], document["revision"])
        self.assertEqual(receipt["profile_path"], self.profile.relative_to(self.store).as_posix())
        self.assertEqual(receipt["decision_path"], self.decision.relative_to(self.store).as_posix())
        _, finding = self.invoke("prepare")
        self.assertEqual(finding["profile"]["status"], "selected")
        self.assertEqual(finding["profile"]["sha256"], receipt["profile_sha256"])

    @unittest.skipUnless(GO, "Go is required for the analyze CLI regression")
    def test_analyze_executes_reviewed_scenario_for_legacy_complete_admission(self):
        make_legacy_complete(self.profile, self.decision)
        report, finding = self.invoke("analyze")
        self.assertEqual(finding["profile"]["status"], "selected")
        pointer = "/findings/" + str(report["findings"].index(finding))
        row = next(r for r in report["analysis"]["findings"] if r["finding_ref"] == pointer)
        self.assertEqual(row["cve_result"]["verdict"], "EXPLOITATION_POSSIBLE")
        self.assertEqual(len(row["scenarios"]), 1)

    def test_reader_does_not_recalculate_decision_from_coverage_mode(self):
        for mode, recommendation in (("selected_scenarios", "eligible_complete"),
                                     ("complete_for_component_scope", "eligible_partial")):
            with self.subTest(mode=mode, recommendation=recommendation):
                shutil.copyfile(self.original / self.registration["profile_path"], self.profile)
                shutil.copyfile(self.original / self.registration["decision_path"], self.decision)
                if mode != "selected_scenarios":
                    make_legacy_complete(self.profile, self.decision)
                receipt = read_json(self.decision)
                receipt["recommendation"] = recommendation
                write_json(self.decision, receipt)
                selected = ProfileStore(self.store).match(FINDING)
                self.assertEqual(selected["status"], "selected")

    def test_admitted_profile_is_not_fully_validated_again(self):
        with patch("postsca.profile_store.validate_profile", side_effect=AssertionError("repeated validation")):
            store = ProfileStore(self.store)
            self.assertEqual(store.match(FINDING)["status"], "selected")

    def test_old_partial_receipt_remains_readable_without_new_owner_field(self):
        receipt = read_json(self.decision)
        receipt["policy_version"] = 1
        receipt.pop("decision_owner", None)
        write_json(self.decision, receipt)
        self.assertEqual(ProfileStore(self.store).match(FINDING)["status"], "selected")

    def test_individual_receipt_assessments_do_not_override_final_recommendation(self):
        receipt = read_json(self.decision)
        receipt["scenarios"] = [{"scenario_id": "scanner_cpu", "status": "unverified", "blocking_check_ids": ["example"]}]
        receipt["checks_summary"] = {"groups": 0, "pointers": 0, "checks": 0}
        write_json(self.decision, receipt)
        self.assertEqual(ProfileStore(self.store).match(FINDING)["status"], "selected")

    def test_negative_recommendation_is_not_an_admission(self):
        receipt = read_json(self.decision)
        receipt["recommendation"] = "draft_only"
        write_json(self.decision, receipt)
        self.assertEqual(ProfileStore(self.store).match(FINDING)["status"], "invalid_revision")

    def test_previously_admitted_partial_profile_remains_selected(self):
        store = ProfileStore(self.store)
        selected = store.match(FINDING)
        self.assertEqual(selected["status"], "selected")
        self.assertEqual(selected["sha256"], self.registration["profile_sha256"])
        self.assertEqual(selected["profile_id"], "cve-2019-11254:evidence-draft")
        self.assertEqual(selected["revision"], 1)
        self.assertFalse(store.diagnostics)

    def test_manual_complete_profile_without_receipt_remains_supported(self):
        document, _ = make_legacy_complete(self.profile, self.decision)
        manual = self.case / "manual"
        (manual / "manual-profiles").mkdir(parents=True)
        shutil.copyfile(self.profile, manual / "manual-profiles/profile.json")
        index = read_json(self.store / "index.json")
        index["active"][0]["path"] = "manual-profiles/profile.json"
        write_json(manual / "index.json", index)
        self.assertEqual(validate_profile(document), [])
        self.assertEqual(ProfileStore(manual).match(FINDING)["status"], "selected")

    def test_manual_profiles_still_need_validation_without_review_receipt(self):
        with patch("postsca.profile_store.validate_profile", wraps=validate_profile) as validator:
            self.assertEqual(ProfileStore(ROOT / "tests/fixtures/registry").match(FINDING)["status"], "selected")
        self.assertGreater(validator.call_count, 0)
