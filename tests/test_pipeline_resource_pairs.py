"""An evidence package must supply the exact trusted resources for its draft."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from postsca.profile_pipeline_validation import check_profile
from postsca.profile_resources import resolve_resources

ROOT = Path(__file__).resolve().parents[1]


class PipelinePairTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.package = Path(directory.name)
        (self.package / "drafts").mkdir()
        (self.package / "context").mkdir()

    def package_profile(self, filename):
        raw = (ROOT / filename).read_bytes()
        (self.package / "drafts/profile.json").write_bytes(raw)
        doc = json.loads(raw)
        pair = doc["schema_version"], doc["catalog_version"]
        selected = resolve_resources(*pair)
        for name, path in (("profile.schema.json", selected.schema_path), ("catalog.json", selected.catalog_path)):
            (self.package / "context" / name).write_bytes(path.read_bytes())
        return pair, raw

    def test_recorded_versions_and_hashes_for_each_trusted_pair(self):
        for filename in ("tests/fixtures/registry/CVE-2019-11254/1.json", "tests/fixtures/registry/CVE-2019-11254/2.json",
                         "tests/fixtures/bindings-operation/profile.json",
                         "tests/fixtures/conditions-v030/complex-profile.json"):
            with self.subTest(filename=filename):
                pair, raw = self.package_profile(filename)
                report, code = check_profile(self.package, write=False)
                self.assertEqual(code, 0, report)
                self.assertEqual(pair, (report["schema_version"], report["catalog_version"]))
                self.assertEqual(hashlib.sha256(raw).hexdigest(), report["profile"]["sha256"])
                self.assertEqual(len(report["resources"]), 2)
                for item in report["resources"]:
                    self.assertEqual(hashlib.sha256((self.package / item["path"]).read_bytes()).hexdigest(),
                                     item["sha256"])

    def test_draft_validation_preserves_decision_numbers(self):
        from tests.test_decision_numbers import PROFILE, case_input

        self.package_profile(PROFILE)
        for case, expected_exit in (("large-integer", 1), ("distinct-fractions", 0)):
            with self.subTest(case=case):
                raw = case_input(PROFILE, case)
                (self.package / "drafts/profile.json").write_bytes(raw)
                report, code = check_profile(self.package, write=False)
                self.assertEqual(code, expected_exit, report["stages"])
                self.assertEqual(report["profile"]["sha256"], hashlib.sha256(raw).hexdigest())
                diagnostics = report["stages"]["semantic"]["diagnostics"]
                if expected_exit:
                    self.assertTrue(any(d["code"] == "DECISION_OVERLAP" and
                                        d["pointer"].endswith("/decision_source/denied/0")
                                        for d in diagnostics), diagnostics)
                else:
                    self.assertEqual(diagnostics, [])

    def test_wrong_package_resource_bytes_and_unknown_pair_fail(self):
        for name in ("profile.schema.json", "catalog.json"):
            self.package_profile("tests/fixtures/conditions-v030/complex-profile.json")
            file = self.package / "context" / name
            file.write_bytes(file.read_bytes() + b" ")
            report, code = check_profile(self.package, write=False)
            self.assertEqual(code, 2, report)
            self.assertIn("differ", report["stages"]["schema"]["diagnostics"][0]["message"])
        _, raw = self.package_profile("tests/fixtures/bindings-operation/profile.json")
        document = json.loads(raw)
        document["catalog_version"] = "0.3.0"
        (self.package / "drafts/profile.json").write_text(json.dumps(document))
        report, code = check_profile(self.package, write=False)
        self.assertEqual(code, 1)
        self.assertEqual(report["stages"]["schema"]["diagnostics"][0]["code"], "UNSUPPORTED_RESOURCE_PAIR")
