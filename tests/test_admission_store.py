"""Store transactions after admission validation; no model/content assumptions."""
import copy
import hashlib
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest import mock

from postsca.admission_store import AdmissionStoreError, register_admission
from postsca.profile_store import ProfileStore


ROOT = Path(__file__).resolve().parents[1]


class AdmissionStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix=".admission-store-test-", dir=ROOT)
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name) / "store"
        self.document = json.loads((ROOT / "tests/fixtures/registry/CVE-2019-11254/2.json").read_bytes())
        self.document.update(profile_id="cve-2019-11254:store-test", revision=1)

    def validated(self, *, revision=1, title=None):
        document = copy.deepcopy(self.document)
        document["revision"] = revision
        if title:
            document["scenarios"][0]["title"] = title
        raw = (json.dumps(document, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        return {"policy_version": 1, "profile_bytes": raw, "profile_document": document,
                "profile_sha256": hashlib.sha256(raw).hexdigest(), "report_sha256": "a" * 64,
                "manifest_sha256": "b" * 64, "recommendation": "eligible_partial",
                "scenarios": [{"scenario_id": "scanner_cpu", "status": "passed", "blocking_check_ids": []}],
                "completeness": {"status": "unverified", "blocking_check_ids": ["partial"]},
                "reasons": [{"check_id": "partial", "scope": "completeness", "status": "unverified",
                             "pointer": "/coverage", "reason": "Partial scope"}],
                "checks_summary": {"groups": 12, "checks": 1, "pointers": 1}}

    def files(self):
        return {p.relative_to(self.directory).as_posix(): p.read_bytes()
                for p in self.directory.rglob("*") if p.is_file()}

    def selected(self):
        return ProfileStore(self.directory).match({"cve": "CVE-2019-11254", "ecosystem": "Go",
                                                  "component_name": "gopkg.in/yaml.v2"})

    def test_exact_bytes_and_idempotence(self):
        validated = self.validated()
        first = register_admission(self.directory, validated)
        self.assertEqual(first["registration"]["status"], "registered")
        self.assertTrue(first["registration"]["active"])
        self.assertEqual((self.directory / first["profile_path"]).read_bytes(), validated["profile_bytes"])
        self.assertEqual(json.loads((self.directory / first["decision_path"]).read_bytes())["report_sha256"], "a" * 64)
        self.assertEqual(self.selected()["status"], "selected")
        self.assertFalse(ProfileStore(self.directory).diagnostics)
        before = self.files()
        again = register_admission(self.directory, validated)
        self.assertEqual(again["registration"]["status"], "existing")
        self.assertEqual(again["profile_path"], first["profile_path"])
        self.assertEqual(before, self.files())

    def test_register_uses_verifier_decision_without_full_profile_validation(self):
        validated = self.validated()
        validated.update(policy_version=2, decision_owner="verifier")
        with mock.patch("postsca.profile_validation.validate_profile", side_effect=AssertionError("full validation called")), \
             mock.patch("postsca.admission_store.validate_profile", create=True,
                        side_effect=AssertionError("store full validation called")):
            first = register_admission(self.directory, validated)
        self.assertEqual(first["registration"]["status"], "registered")

    def test_bytes_changed_after_binding_are_rejected_without_store_changes(self):
        register_admission(self.directory, self.validated())
        before = self.files()
        other = self.validated(revision=2)
        other["profile_bytes"] += b"\n"
        with self.assertRaisesRegex(AdmissionStoreError, "SHA-256"):
            register_admission(self.directory, other)
        self.assertEqual(before, self.files())

    def test_negative_verifier_decision_is_not_registered(self):
        validated = self.validated()
        validated["recommendation"] = "draft_only"
        with self.assertRaisesRegex(AdmissionStoreError, "Решение не разрешает"):
            register_admission(self.directory, validated)
        self.assertFalse(self.directory.exists())

    def test_repeat_legacy_receipt_returns_existing_without_rewriting_it(self):
        legacy = self.validated()
        first = register_admission(self.directory, legacy)
        self.assertEqual(first["policy_version"], 1)
        before = self.files()
        current = self.validated()
        current.update(policy_version=2, decision_owner="verifier", reasons=[],
                       checks_summary={"groups": 0, "pointers": 0, "checks": 0})
        repeated = register_admission(self.directory, current)
        self.assertEqual(repeated["registration"]["status"], "existing")
        self.assertEqual(repeated["policy_version"], 1)
        self.assertNotIn("decision_owner", repeated)
        self.assertEqual(before, self.files())

    def test_changed_revision_bytes_do_not_replace_active(self):
        register_admission(self.directory, self.validated())
        before = self.files()
        with self.assertRaisesRegex(AdmissionStoreError, "другие байты"):
            register_admission(self.directory, self.validated(title="Different title"))
        self.assertEqual(before, self.files())
        self.assertEqual(self.selected()["revision"], 1)

    def test_changed_report_does_not_replace_receipt(self):
        register_admission(self.directory, self.validated())
        before = self.files()
        other = self.validated()
        other["report_sha256"] = "c" * 64
        with self.assertRaisesRegex(AdmissionStoreError, "другой отчёт"):
            register_admission(self.directory, other)
        self.assertEqual(before, self.files())

    def test_canonical_revision_number_prevents_float_duplicate(self):
        register_admission(self.directory, self.validated(revision=2))
        before = self.files()
        with self.assertRaisesRegex(AdmissionStoreError, "другие байты"):
            register_admission(self.directory, self.validated(revision=2.0))
        self.assertEqual(before, self.files())
        self.assertEqual(self.selected()["revision"], 2)

    def test_failed_index_replace_preserves_active_and_removes_new_files(self):
        register_admission(self.directory, self.validated())
        before = self.files()
        with mock.patch("postsca.admission_store.os.replace", side_effect=OSError("simulated index failure")):
            with self.assertRaisesRegex(OSError, "simulated index failure"):
                register_admission(self.directory, self.validated(revision=2))
        self.assertEqual(before, self.files())
        self.assertEqual(self.selected()["revision"], 1)
        self.assertEqual(register_admission(self.directory, self.validated(revision=2))["registration"]["status"], "registered")

    def test_failure_writing_decision_removes_only_new_profile(self):
        register_admission(self.directory, self.validated())
        before = self.files()
        from postsca import admission_store
        publish = admission_store._publish_new

        def failing(path, data):
            if path.suffix == ".decision":
                raise OSError("simulated receipt failure")
            return publish(path, data)

        with mock.patch("postsca.admission_store._publish_new", side_effect=failing):
            with self.assertRaisesRegex(OSError, "simulated receipt failure"):
                register_admission(self.directory, self.validated(revision=2))
        self.assertEqual(before, self.files())
        self.assertEqual(self.selected()["revision"], 1)

    def test_repeat_historical_revision_does_not_reactivate_it(self):
        register_admission(self.directory, self.validated())
        register_admission(self.directory, self.validated(revision=2))
        before = self.files()
        historical = register_admission(self.directory, self.validated())
        self.assertEqual(historical["registration"]["status"], "existing")
        self.assertFalse(historical["registration"]["active"])
        self.assertEqual(before, self.files())
        self.assertEqual(self.selected()["revision"], 2)

    def test_unrelated_active_entries_survive(self):
        shutil.copytree(ROOT / "tests/fixtures/registry", self.directory)
        before = json.loads((self.directory / "index.json").read_bytes())["active"]
        blue = next(row for row in before if row["cve"] == "CVE-2021-42576")
        register_admission(self.directory, self.validated())
        active = json.loads((self.directory / "index.json").read_bytes())["active"]
        self.assertIn(blue, active)
        self.assertEqual(self.selected()["profile_id"], self.document["profile_id"])

    def test_existing_lock_refuses_without_modifications(self):
        register_admission(self.directory, self.validated())
        (self.directory / ".admission.lock").write_text("another writer", encoding="utf-8")
        before = self.files()
        with self.assertRaisesRegex(AdmissionStoreError, "занято"):
            register_admission(self.directory, self.validated(revision=2))
        self.assertEqual(before, self.files())
        self.assertEqual(self.selected()["revision"], 1)

    def test_nonempty_directory_without_index_is_not_adopted(self):
        self.directory.mkdir()
        (self.directory / "unrelated.txt").write_bytes(b"unchanged")
        before = self.files()
        with self.assertRaisesRegex(AdmissionStoreError, "без index.json"):
            register_admission(self.directory, self.validated())
        self.assertEqual(before, self.files())

    def test_symlink_target_is_rejected_before_writing(self):
        outside = Path(self.temp.name) / "outside"
        outside.mkdir()
        try:
            self.directory.symlink_to(outside, target_is_directory=True)
        except OSError as exc:
            self.skipTest(f"Creating symlinks is unavailable: {exc}")
        with self.assertRaisesRegex(AdmissionStoreError, "Символьные ссылки"):
            register_admission(self.directory, self.validated())
        self.assertFalse(list(outside.iterdir()))
