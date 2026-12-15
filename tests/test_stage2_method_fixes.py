"""Verify the before/after review's three Go programs through the production CLI."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from tests.test_operation_contract import GO, ROOT


CASES = ROOT / "tests/fixtures/methods-review-cases"
REPORTS = None


class MethodFixTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if REPORTS is not None:
            cls.reports = REPORTS
            return
        if not GO:
            raise unittest.SkipTest("Go is required to reproduce the method review controls")
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.reports = Path(tmp.name)
        proc = subprocess.run([sys.executable, str(CASES / "reproduce.py"), "--repo", str(ROOT),
                               "--out", str(cls.reports), "--go", str(GO)],
                              cwd=ROOT, capture_output=True, text=True, errors="replace", timeout=240)
        if proc.returncode:
            raise AssertionError(f"The original reproducer exited with {proc.returncode}\n{proc.stdout}\n{proc.stderr}")

    def read_case(self, case):
        analysis = json.loads((self.reports / (case + ".json")).read_bytes())["analysis"]
        finding, = analysis["findings"]
        scenario, = finding["scenarios"]
        self.assertEqual(analysis["technical_result"]["status"], "COMPLETE")
        self.assertEqual(finding["cve_result"]["verdict"], "UNKNOWN")
        rows = {r["condition_id"]: r for r in scenario["condition_results"]}
        self.assertEqual(len(rows), 2)
        self.assertTrue(scenario["candidates"])
        self.assertEqual(len({row["request_id"] for row in rows.values()}), 2)
        for row in rows.values():
            self.assertEqual(row["snapshot_id"], analysis["snapshot_id"])
            self.assertEqual(row["selected_handler"], "operation.present")
            self.assertEqual(row["completion"], "completed")
        return rows, scenario["candidates"]

    def check_site(self, case, row, value, code, line, column):
        self.assertEqual((row["status"], row["value"], row["basis"]["code"]), (value, value, code))
        evidence, = row["basis"]["evidence"]
        source = CASES / case / "app/main.go"
        self.assertEqual(Path(evidence["file"]), source)
        self.assertEqual((evidence["line"], evidence["column"]), (line, column))
        self.assertEqual(evidence["sha256"], hashlib.sha256(source.read_bytes()).hexdigest())

    def test_alias_and_declared_type_identify_one_physical_call(self):
        rows, candidates = self.read_case("alias")
        for key in ("alias_present", "canonical_present"):
            self.check_site("alias", rows[key], "TRUE", "typed_call_present", 9, 12)
        for candidate in candidates:
            self.assertEqual(candidate["verdict"], "UNKNOWN")
            self.assertNotEqual(candidate["reason_code"], "logic_false")

    def test_range_uses_the_iterator(self):
        rows, candidates = self.read_case("range")
        self.check_site("range", rows["mark_present"], "TRUE", "typed_call_present", 8, 9)
        self.check_site("range", rows["iterate_present"], "TRUE", "typed_call_present", 9, 9)
        for candidate in candidates:
            self.assertEqual(candidate["verdict"], "UNKNOWN")
            self.assertNotEqual(candidate["reason_code"], "logic_false")

    def test_reading_the_method_value_leaves_a_proven_absence(self):
        rows, candidates = self.read_case("read-only-method")
        self.check_site("read-only-method", rows["mark_present"], "TRUE", "typed_call_present", 7, 9)
        absent = rows["iterate_present"]
        self.check_site("read-only-method", absent, "FALSE", "typed_call_absent", 1, 1)
        scope = absent["inspected_scope"]
        self.assertTrue(scope["covers_typed_build"])
        self.assertEqual(scope["snapshot_id"], absent["snapshot_id"])
        candidate, = candidates
        self.assertEqual((candidate["verdict"], candidate["reason_code"]), ("EXCLUDED", "logic_false"))
        self.assertEqual(candidate["facts"]["iterate_present"]["request_id"], absent["request_id"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--reports", type=Path, help="check existing reports from the original reproducer")
    options, rest = parser.parse_known_args()
    REPORTS = options.reports
    unittest.main(argv=[__file__, *rest])
