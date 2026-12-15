"""Check evidence boundaries through the registry CLI on ordinary Go applications."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from tests.stage4_cli import write_json
from tests.test_operation_contract import GO, ROOT
from tests.test_prepare import resolve_pointer


FIXTURE = Path("tests/fixtures/yaml-registry-boundaries")
RECORD = None


@unittest.skipUnless(GO, "Requires the Go toolchain")
class YAMLBoundaryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.output = RECORD or Path(tmp.name)
        self.output.mkdir(parents=True, exist_ok=True)

    def run_case(self, label, store, package, tags=None):
        dest = self.output / label
        dest.mkdir()
        output = dest / "analysis.json"
        argv = [sys.executable, "-m", "postsca", "analyze", "--analysis-mode", "registry",
                "--sca-format", "cyclonedx-json", "--sca", str(FIXTURE / "input.cdx.json"),
                "--profiles", str(store), "--project", str(FIXTURE / "app"), "--package", package,
                "--go", str(GO), "--out", str(output)]
        if cache := os.environ.get("POSTSCA_TEST_LOCAL_CACHE"):
            argv.extend(["--cache", cache])
        if tags:
            argv.extend(["--tags", tags])
        done = subprocess.run(argv, cwd=ROOT, capture_output=True, timeout=240)
        (dest / "stdout.log").write_bytes(done.stdout)
        (dest / "stderr.log").write_bytes(done.stderr)
        write_json(dest / "command.json", {"argv": argv, "cwd": str(ROOT), "exit_code": done.returncode})
        self.assertEqual(done.returncode, 0, done.stderr)
        report = json.loads(output.read_bytes())
        analysis = report["analysis"]
        finding, = analysis["findings"]
        self.assertEqual(finding["profile"]["status"], "selected", finding["profile"])
        self.assertEqual(finding["cve_result"]["verdict"], "UNKNOWN")
        proof_count = 0
        for scenario in finding["scenarios"]:
            ledger = scenario["fact_ledger"]
            self.assertEqual(ledger["snapshot_id"], analysis["snapshot_id"])
            self.assertEqual(ledger["joint_gap"]["value"], "UNKNOWN")
            self.assertEqual(resolve_pointer(report, ledger["joint_gap"]["condition_results_ref"]),
                             scenario["condition_results"])
            for fact in ledger["facts"]:
                row = resolve_pointer(report, fact["result_ref"])
                self.assertEqual(fact["request_id"], row["request_id"])
                self.assertEqual(fact["snapshot_id"], row["snapshot_id"])
                resolve_pointer(report, fact["proof_ref"])
                for point in row["basis"]["evidence"]:
                    raw = Path(point["file"]).read_bytes()
                    self.assertEqual(point["sha256"], hashlib.sha256(raw).hexdigest())
                    line = raw.splitlines()[point["line"] - 1]
                    self.assertIn(point["column"], range(1, len(line) + 2))
                    proof_count += 1
        self.assertGreater(proof_count, 0)
        return {s["scenario_id"]: {c["condition_id"]: c for c in s["condition_results"]}
                for s in finding["scenarios"]}

    def test_http_callback_boundaries(self):
        for tag, want in [(None, "FALSE"), ("registered", "FALSE"), ("registeredhandle", "FALSE"),
                          ("othermux", "UNKNOWN"), ("globalmux", "UNKNOWN"), ("ambiguous", "UNKNOWN")]:
            with self.subTest(tag=tag):
                checks = self.run_case(tag or "callback-value", FIXTURE / "route-profiles", "./cmd/routes", tag)["route"]
                self.assertEqual(checks["present"]["value"], "TRUE")
                self.assertEqual(checks["reachable"]["value"], want, checks["reachable"]["basis"])
                basis = checks["reachable"]["basis"]
                if want == "UNKNOWN":
                    self.assertEqual(basis["code"], "reachability_incomplete")
                    self.assertTrue(basis["reason"].strip())
                else:
                    self.assertEqual(basis["code"], "unreachable_from_main")
                    self.assertTrue(checks["reachable"]["inspected_scope"]["checked_functions"])
                sources = {"registered": ("registration.go", b"board.HandleFunc("),
                           "registeredhandle": ("closed_handle.go", b"board.Handle(")}
                if tag in sources:
                    filename, call = sources[tag]
                    file = ROOT / FIXTURE / "app/cmd/routes" / filename
                    original = file.read_bytes()
                    (line_number, line_bytes), = [(i, src) for i, src in enumerate(original.splitlines(), start=1)
                                                  if call in src]
                    coordinate = line_number, line_bytes.index(call) + len(call)
                    self.assertTrue(any(Path(ev["file"]) == file and ev["sha256"] == hashlib.sha256(original).hexdigest()
                                        and (ev["line"], ev["column"]) == coordinate for ev in basis["evidence"]), basis)

    def test_registration_followed_by_a_direct_call(self):
        checks = self.run_case("later-call", FIXTURE / "route-profiles", "./cmd/routes", "latercall")["route"]
        self.assertEqual(checks["present"]["value"], "TRUE")
        reachable = checks["reachable"]
        self.assertEqual((reachable["value"], reachable["basis"]["code"]), ("UNKNOWN", "reachability_incomplete"))

    def test_actual_byte_values_on_two_apis(self):
        for tag, want in [(None, "TRUE"), ("suffix", "FALSE"), ("limited", "FALSE"), ("opaque", "UNKNOWN")]:
            with self.subTest(tag=tag):
                scenarios = self.run_case(tag or "unchanged", FIXTURE / "value-profiles", "./cmd/labels", tag)
                for name, index in [("label", 0), ("stamp", 1)]:
                    rows = scenarios[name]
                    self.assertEqual(rows["present"]["value"], "TRUE")
                    size = rows["size"]
                    self.assertEqual((size["selected_handler"], size["value"]), ("data_property.local_value", want), size["basis"])
                    argument, = [b for b in size["request"]["bindings"] if b["id"] == "arg"]
                    self.assertEqual(argument["selector"]["index"], index)
                    self.assertTrue(size["basis"]["reason"])
                    if want != "UNKNOWN":
                        self.assertTrue(any("conversion" in e["detail"] for e in size["basis"]["evidence"]))
        other_store = self.output / "adjacent-profile"
        shutil.copytree(ROOT / FIXTURE / "value-profiles", other_store)
        revision = other_store / "labels/1.json"
        profile = json.loads(revision.read_bytes())
        profile["revision"] = 2
        for scenario in profile["scenarios"]:
            arg, = [b for b in scenario["bindings"] if b["id"] == "arg"]
            arg["selector"]["index"] = 1 - arg["selector"]["index"]
        write_json(revision.with_name("2.json"), profile)
        index = json.loads((other_store / "index.json").read_bytes())
        index["active"][0].update(revision=2, path="labels/2.json")
        write_json(other_store / "index.json", index)
        rows = self.run_case("adjacent-argument", other_store, "./cmd/labels")
        self.assertEqual([r["size"]["value"] for r in rows.values()], ["FALSE", "FALSE"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--record", type=Path, help="fresh output directory")
    args, remaining = parser.parse_known_args()
    RECORD = args.record.resolve() if args.record else None
    unittest.main(argv=[__file__, *remaining])
