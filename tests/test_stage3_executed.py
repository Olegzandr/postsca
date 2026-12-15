"""Observe two selected Go methods in real processes and check the normal analyze report."""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from tests.test_operation_contract import GO, ROOT


BASE = ROOT / "tests/fixtures/joint-receiver"
TRACE = ROOT / "tests/fixtures/executed-trace"
RECORD = None


@unittest.skipUnless(GO, "Go is required for the run-specific execution checks")
class ExecutedCLITests(unittest.TestCase):
    def test_same_source_observed_in_two_runs_partial_and_other_build(self):
        with tempfile.TemporaryDirectory() as temp:
            out = RECORD or Path(temp)
            self.check_runs(out)

    def command(self, argv, label, out):
        run = subprocess.run(argv, cwd=ROOT, capture_output=True, timeout=240)
        if RECORD:
            (out / (label + "-command.json")).write_text(json.dumps({"argv": argv, "exit_code": run.returncode},
                                                                      indent=2) + "\n", encoding="utf-8")
        self.assertEqual(run.returncode, 0, run.stderr.decode(errors="replace"))

    def check_runs(self, out):
        cases = {}
        for tag in ("field", "branches"):
            trace = out / (tag + "-trace.json")
            self.command([sys.executable, "scripts/record-operation-trace.py", "--project", str(BASE / "app"),
                          "--go", str(GO), "--tags", tag, "--out", str(trace), "--evidence", str(out / (tag + "-raw"))],
                         tag + "-record", out)
            cases[tag] = json.loads(trace.read_bytes())
            self.assertTrue(cases[tag]["events"])
            raw = (out / (tag + "-raw/presence.cover")).read_bytes()
            self.assertEqual(cases[tag]["provenance"]["locator"], "sha256:" + hashlib.sha256(raw).hexdigest())
        self.assertNotEqual(cases["field"]["build_id"], cases["branches"]["build_id"])
        self.assertNotEqual(cases["field"]["run_id"], cases["branches"]["run_id"])
        partial = copy.deepcopy(cases["field"])
        partial["coverage"][0]["completeness"] = "partial"
        (out / "partial-trace.json").write_text(json.dumps(partial), encoding="utf-8")
        # A missing observed hit in purportedly complete data conflicts with the raw compiler counter.
        conflict = copy.deepcopy(cases["field"])
        conflict["events"] = []
        (out / "conflict-trace.json").write_text(json.dumps(conflict), encoding="utf-8")
        missing = out / "missing-proof"
        missing.mkdir(exist_ok=True)
        shutil.copyfile(out / "field-trace.json", missing / "field-trace.json")
        expected = {
            "field": ("field", "field-trace.json", ["TRUE", "FALSE"], ["trace_event_observed", "trace_run_absent"]),
            "branches": ("branches", "branches-trace.json", ["FALSE", "TRUE"], ["trace_run_absent", "trace_event_observed"]),
            "partial": ("field", "partial-trace.json", ["TRUE", "UNKNOWN"], ["trace_event_observed", "trace_coverage_incomplete"]),
            "other-build": ("field", "branches-trace.json", ["UNKNOWN"] * 2, ["trace_build_mismatch"] * 2),
            "conflict": ("field", "conflict-trace.json", ["UNKNOWN", "FALSE"], ["trace_counter_conflict", "trace_run_absent"]),
            "missing-proof": ("field", "missing-proof/field-trace.json", ["UNKNOWN"] * 2, ["trace_counter_unavailable"] * 2),
        }
        summary = {}
        for label, (tag, trace_name, statuses, codes) in expected.items():
            with self.subTest(case=label):
                report = out / (label + ".json")
                trace = out / trace_name
                self.command([sys.executable, "-m", "postsca", "analyze", "--sca-format", "cyclonedx-json",
                              "--sca", str(BASE / "input.cdx.json"), "--profiles", str(TRACE / "profiles"),
                              "--project", str(BASE / "app"), "--package", ".", "--go", str(GO), "--tags", tag,
                              "--trace", str(trace), "--out", str(report)], label, out)
                analysis = json.loads(report.read_bytes())["analysis"]
                self.assertEqual(analysis["technical_result"]["status"], "COMPLETE")
                finding, = analysis["findings"]
                self.assertEqual(finding["cve_result"]["verdict"], "UNKNOWN")
                scenario, = finding["scenarios"]
                rows = scenario["condition_results"]
                self.assertEqual([r["status"] for r in rows], statuses)
                self.assertEqual([r["basis"]["code"] for r in rows], codes)
                self.assertEqual(len({r["request_id"] for r in rows}), 2)
                for row, symbol in zip(rows, ["Begin", "Finish"], strict=True):
                    self.assertEqual(row["selected_handler"], "operation.executed")
                    request = row["request"]
                    self.assertEqual((row["request_id"], row["snapshot_id"]), (request["request_id"], analysis["snapshot_id"]))
                    self.assertEqual(request["snapshot_id"], analysis["snapshot_id"])
                    self.assertEqual(request["external_refs"], [{"kind": "trace", "snapshot_id": analysis["snapshot_id"],
                                                                  "sha256": hashlib.sha256(trace.read_bytes()).hexdigest()}])
                    self.assertEqual(row["trace_scope"]["run_id"], analysis["trace"]["run_id"])
                    for location in row["basis"]["evidence"]:
                        data = Path(location["file"]).read_bytes()
                        self.assertEqual(hashlib.sha256(data).hexdigest(), location["sha256"])
                        line = data.splitlines()[location["line"] - 1]
                        self.assertIn(symbol.encode(), line)
                        self.assertEqual(line[location["column"] - 1:location["column"]], b"{")
                summary[label] = {"operations": statuses, "codes": codes, "cve": "UNKNOWN", "run_id": analysis["trace"]["run_id"]}
        if RECORD:
            (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--record", type=Path)
    options, extra = parser.parse_known_args()
    if options.record:
        RECORD = options.record.resolve()
        RECORD.mkdir(exist_ok=True, parents=True)
    unittest.main(argv=[__file__, *extra])
