"""Resolve the public alias to the exact typed call in both CLI controls."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from tests.test_operation_contract import GO, ROOT


FIXTURE = ROOT / "tests/fixtures/cross-package-alias"
REPORTS = None


class CrossPackageAliasTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if REPORTS is not None:
            cls.reports = REPORTS
            return
        if not GO:
            raise unittest.SkipTest("Go is required for the cross-package alias controls")
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.reports = Path(temp.name)
        run = subprocess.run([sys.executable, str(FIXTURE / "reproduce.py"), "--repo", str(ROOT),
                              "--out", str(cls.reports), "--go", str(GO)], cwd=ROOT,
                             capture_output=True, text=True, errors="replace", timeout=240)
        if run.returncode:
            raise AssertionError(f"reproduce.py exited with {run.returncode}\n{run.stdout}\n{run.stderr}")

    def observations(self, case):
        report = json.loads((self.reports / f"{case}.json").read_bytes())["analysis"]
        self.assertEqual(report["technical_result"]["status"], "COMPLETE")
        finding, = report["findings"]
        scenario, = finding["scenarios"]
        self.assertTrue(scenario["candidates"])
        rows = scenario["condition_results"]
        self.assertCountEqual((r["condition_id"] for r in rows), ["alias_present", "canonical_present"])
        self.assertEqual(len({r["request_id"] for r in rows}), 2)
        for row in rows:
            self.assertEqual(row["snapshot_id"], report["snapshot_id"])
            self.assertEqual((row["selected_handler"], row["completion"]), ("operation.present", "completed"))
        return {r["condition_id"]: r for r in rows}, scenario, finding["cve_result"]

    def assert_handle_call(self, row):
        self.assertEqual((row["status"], row["value"], row["basis"]["code"]),
                         ("TRUE", "TRUE", "typed_call_present"))
        site, = row["basis"]["evidence"]
        source = FIXTURE / "app/main.go"
        self.assertEqual((Path(site["file"]), site["line"], site["column"], site["sha256"]),
                         (source, 10, 12, hashlib.sha256(source.read_bytes()).hexdigest()))

    def test_public_alias_and_implementation_identify_the_same_call(self):
        rows, scenario, cve = self.observations("alias")
        self.assertEqual((scenario["verdict"], cve["verdict"]), ("UNKNOWN", "UNKNOWN"))
        self.assert_handle_call(rows["alias_present"])
        self.assert_handle_call(rows["canonical_present"])
        self.assertIn("(example.org/method-control/impl.Handle).Close",
                      rows["alias_present"]["basis"]["evidence"][0]["detail"])
        for candidate in scenario["candidates"]:
            self.assertNotEqual(candidate["verdict"], "EXCLUDED")
            self.assertNotEqual(candidate["reason_code"], "logic_false")

    def test_distinct_public_type_keeps_its_own_method(self):
        rows, scenario, cve = self.observations("distinct")
        self.assert_handle_call(rows["canonical_present"])
        other = rows["alias_present"]
        self.assertEqual((other["status"], other["value"], other["basis"]["code"]),
                         ("FALSE", "FALSE", "typed_call_absent"))
        scope = other["inspected_scope"]
        self.assertTrue(scope["covers_typed_build"])
        self.assertEqual(scope["project_ref"]["package"], "./...")
        self.assertEqual(scope["snapshot_id"], other["snapshot_id"])
        self.assertEqual(other["basis"]["call_coverage"]["receiver_sites"], [])
        self.assertEqual(scenario["invariant_evaluation"]["decisive_conditions"], ["alias_present"])
        self.assertEqual((scenario["verdict"], scenario["reason_code"]), ("EXCLUDED", "invariant_logic_false"))
        self.assertEqual((cve["verdict"], cve["reason_code"]), ("EXCLUDED", "active_profile_exclusion"))
        candidate, = scenario["candidates"]
        self.assertEqual((candidate["verdict"], candidate["reason_code"]), ("EXCLUDED", "logic_false"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--reports", type=Path, help="check reports already produced by reproduce.py")
    options, remaining = parser.parse_known_args()
    REPORTS = options.reports
    unittest.main(argv=[__file__, *remaining])
