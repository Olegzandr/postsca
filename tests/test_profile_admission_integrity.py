"""The shared reader must reject post-admission edits before either CLI uses them."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from postsca.admission_store import register_admission
from postsca.admission_validation import validate_admission
from postsca.profile_store import ProfileStore
from tests.test_admission import GO, ROOT, extract_package, read_json, write_json


FINDING = {"cve": "CVE-2019-11254", "ecosystem": "Go", "component_name": "gopkg.in/yaml.v2"}


class ProfileAdmissionIntegrityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix=".admission-integrity-", dir=ROOT)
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

    def selection(self):
        return ProfileStore(self.store).match(FINDING)

    def assert_invalid(self, code, pointer=None):
        result = self.selection()
        self.assertEqual(result["status"], "invalid_revision", result)
        self.assertIn(code, {row["code"] for row in result["diagnostics"]})
        if pointer is not None:
            self.assertIn(pointer, {row["pointer"] for row in result["diagnostics"]})

    def change_extent(self):
        document = read_json(self.profile)
        condition = next(c for c in document["scenarios"][0]["conditions"] if c["kind"] == "data_control")
        self.assertEqual(condition["parameters"]["extent"], "choose")
        condition["parameters"]["extent"] = "influence"
        write_json(self.profile, document)

    def invoke(self, command, name):
        output = self.case / (name + ".json")
        argv = [sys.executable, "-m", "postsca", command, "--sca-format", "cyclonedx-json", "--sca",
                str(ROOT / "tests/fixtures/sca-evidence/trivy-yaml-http.cdx.json"), "--profiles", str(self.store), "--out", str(output)]
        if command == "analyze":
            argv.extend(["--project", str(ROOT / "tests/fixtures/yaml/http"), "--go", str(GO)])
        completed = subprocess.run(argv, cwd=ROOT, capture_output=True, timeout=240)
        self.assertEqual(completed.returncode, 0, completed.stderr.decode(errors="replace"))
        report = read_json(output)
        finding = next(f for f in report["findings"] if f["cve"] == FINDING["cve"])
        return report, finding

    def test_extent_edit_after_admission_is_invalid_in_shared_reader_and_prepare(self):
        self.change_extent()
        self.assert_invalid("admission_hash_mismatch", "/profile_sha256")
        _, finding = self.invoke("prepare", "edited-prepare")
        self.assertEqual(finding["profile"]["status"], "invalid_revision")

    def test_missing_decision_cannot_turn_admitted_revision_into_manual_profile(self):
        self.decision.unlink()
        self.assert_invalid("missing_admission_decision")
        _, finding = self.invoke("prepare", "missing-prepare")
        self.assertEqual(finding["profile"]["status"], "invalid_revision")

    @unittest.skipUnless(GO, "Go is required for the analyze CLI integrity regression")
    def test_analyze_rejects_edited_or_unaccompanied_profile(self):
        original_profile = self.profile.read_bytes()
        for mutation in ("extent", "missing-decision"):
            with self.subTest(mutation=mutation):
                if mutation == "extent":
                    self.change_extent()
                else:
                    self.profile.write_bytes(original_profile)
                    self.decision.unlink()
                report, finding = self.invoke("analyze", mutation + "-analyze")
                self.assertEqual(finding["profile"]["status"], "invalid_revision")
                row = next(r for r in report["analysis"]["findings"]
                           if r["finding_ref"] == "/findings/" + str(report["findings"].index(finding)))
                self.assertEqual(row["cve_result"]["verdict"], "UNKNOWN")
                self.assertEqual(row["scenarios"], [])

    def test_decision_identity_revision_and_exact_paths_are_bound(self):
        original = self.decision.read_bytes()
        changes = {"profile_id": "different-profile", "revision": 2,
                   "profile_path": "another/1.json", "decision_path": "another/1.decision"}
        for key, value in changes.items():
            with self.subTest(field=key):
                receipt = json.loads(original)
                receipt[key] = value
                write_json(self.decision, receipt)
                self.assert_invalid("admission_binding_mismatch", "/" + key)

    def test_corrupted_decision_is_invalid_without_traceback(self):
        original = self.decision.read_bytes()
        for data in (b"{", b"[]", b"{}", original.replace(b'"revision": 1', b'"revision": true'),
                     original.replace(b'"revision": 1', b'"revision": NaN'),
                     original.replace(b'"revision": 1', b'"revision": 1e999')):
            with self.subTest(data=data[:30]):
                self.decision.write_bytes(data)
                self.assert_invalid("invalid_admission_decision")

    def test_decision_integer_revision_semantics_accept_equivalent_float(self):
        receipt = read_json(self.decision)
        receipt["revision"] = 1.0
        write_json(self.decision, receipt)
        self.assertEqual(self.selection()["status"], "selected")

    def test_reader_uses_validated_snapshot_instead_of_rereading_profile(self):
        store = ProfileStore(self.store)
        selected = store.match(FINDING)
        self.change_extent()
        condition = next(c for c in store.selected_document(selected)["scenarios"][0]["conditions"]
                         if c["kind"] == "data_control")
        self.assertEqual(condition["parameters"]["extent"], "choose")
        self.assert_invalid("admission_hash_mismatch")

    def test_manual_profiles_remain_supported_without_decisions(self):
        selection = ProfileStore(ROOT / "tests/fixtures/registry").match(FINDING)
        self.assertEqual(selection["status"], "selected")
        self.assertEqual(selection["revision"], 2)

    def test_manual_location_does_not_ignore_present_invalid_decision(self):
        manual = self.case / "manual"
        shutil.copytree(ROOT / "tests/fixtures/registry", manual)
        (manual / "CVE-2019-11254/2.decision").write_bytes(b"{}")
        selected = ProfileStore(manual).match(FINDING)
        self.assertEqual(selected["status"], "invalid_revision")
        self.assertIn("invalid_admission_decision", {e["code"] for e in selected["diagnostics"]})
