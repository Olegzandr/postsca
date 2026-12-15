"""Fresh technical reports use trusted code and bind model output to bytes."""
from pathlib import Path
import shutil
import tempfile
import unittest

from postsca.profile_pipeline_validation import (
    check_profile, validate_generation, validate_verification_schema,
    verify_package, write_json,
)
from tests.test_admission import ROOT, extract_package, read_json


class PipelineValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory(prefix=".pipeline-validation-", dir=ROOT)
        cls.addClassCleanup(cls.directory.cleanup)
        cls.work = Path(cls.directory.name)
        cls.original = extract_package(cls.work)

    def setUp(self):
        self.case = Path(tempfile.mkdtemp(prefix="case-", dir=self.work))
        self.package = self.case / "package"
        shutil.copytree(self.original, self.package)

    def generation(self):
        return read_json(self.package / "drafts/generation-report.json")

    def save_generation(self, report):
        write_json(self.package / "drafts/generation-report.json", report)

    def test_saved_responses_validate_and_reports_are_recomputed(self):
        self.assertEqual(validate_generation(self.package)["status"], "draft_ready_for_review")
        self.assertEqual(validate_verification_schema(self.package)["gates"]["recommendation"], "eligible_partial")
        write_json(self.package / "reports/package-check.json", {"forged": True})
        write_json(self.package / "reports/structural-check.json", {"forged": True})
        report = verify_package(self.package, checked_at="2026-11-09T00:00:00Z")
        self.assertEqual(report["integrity_status"], "passed")
        self.assertEqual(report["summary"]["fragments"], 67)
        self.assertEqual(report["checked_at_utc"], "2026-11-09T00:00:00Z")
        saved = (self.package / "reports/package-check.json").read_bytes()
        verify_package(self.package, checked_at="2026-11-09T00:00:00Z")
        self.assertEqual(saved, (self.package / "reports/package-check.json").read_bytes())
        structural, code = check_profile(self.package)
        self.assertEqual(code, 0)
        self.assertEqual(structural["representation_status"], "passed")
        self.assertFalse(structural["activation_allowed"])
        self.assertEqual(structural["stages"]["content"]["status"], "unverified")

    def test_modified_draft_is_rejected_by_both_output_bindings(self):
        path = self.package / "drafts/profile.json"
        path.write_bytes(path.read_bytes() + b" ")
        for validator in (validate_generation, validate_verification_schema):
            with self.subTest(validator=validator.__name__):
                with self.assertRaisesRegex(ValueError, "artifact hash mismatch"):
                    validator(self.package)

    def test_generation_claim_pointer_and_fragment_must_resolve(self):
        original = self.generation()
        report = self.generation()
        report["claims"][0]["profile_pointer"] = "/not_present"
        self.save_generation(report)
        with self.assertRaisesRegex(ValueError, "unresolved profile pointer"):
            validate_generation(self.package)
        report = original
        claim = next(item for item in report["claims"] if item["evidence"])
        claim["evidence"][0]["locator"] = "fragment:does-not-exist"
        self.save_generation(report)
        with self.assertRaisesRegex(ValueError, "unknown fragment"):
            validate_generation(self.package)

    def test_generation_requires_each_condition_hint(self):
        report = self.generation()
        report["support_hints"].pop()
        self.save_generation(report)
        with self.assertRaisesRegex(ValueError, "cover each condition"):
            validate_generation(self.package)

    def test_untrusted_schema_cannot_weaken_generation_validation(self):
        write_json(self.package / "context/generation-report.schema.json", {})
        with self.assertRaisesRegex(ValueError, "trusted schema differ"):
            validate_generation(self.package)

    def test_package_python_is_never_executed(self):
        for relative in ("tools/check_profile.py", "tools/verify_package.py",
                         "context/implementation/profile_validation.py"):
            (self.package / relative).write_text("raise RuntimeError('UNTRUSTED_CODE_EXECUTED')\n", encoding="utf-8")
        structural, code = check_profile(self.package)
        self.assertEqual(code, 0)
        self.assertEqual(structural["representation_status"], "passed")
        integrity = verify_package(self.package)
        self.assertEqual(integrity["integrity_status"], "failed")
        self.assertGreater(integrity["summary"]["failed"], 0)

    def test_malformed_json_fails_fresh_structure_check(self):
        (self.package / "drafts/profile.json").write_bytes(b'{"broken":')
        report, code = check_profile(self.package)
        self.assertEqual(code, 1)
        self.assertEqual(report["representation_status"], "failed")
        self.assertEqual(report["stages"]["schema"]["diagnostics"][0]["code"], "JSON_PARSE_ERROR")


if __name__ == "__main__":
    unittest.main()
