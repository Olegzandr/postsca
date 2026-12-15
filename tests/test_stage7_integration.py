"""Compare two separate native executions of a harmless label and event API."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from postsca.go_runner import GoRunner
from postsca.target_context import build_target_binary, context_identity
from scripts.record_sequence_demo import record, write_json
from tests.test_operation_contract import GO, ROOT
from tests.test_stage6_protection import CONFIGURATION, FIXTURE as LABELS, record_batch

FIXTURE = ROOT / "tests/fixtures/stage7-mixed"
RECORD = None


@unittest.skipUnless(GO, "requires a native Go toolchain")
class MixedObservationsTests(unittest.TestCase):
    def test_separate_native_runs_of_one_build(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = RECORD or Path(tmp)
            output.mkdir(parents=True, exist_ok=True)
            app = FIXTURE / "app"
            cache = os.environ.get("POSTSCA_TEST_LOCAL_CACHE") or ROOT / ".postsca-cache"
            runner = GoRunner(app, go=GO, cache=cache)
            identity = context_identity(runner, CONFIGURATION)
            binary = Path(tmp) / "board.exe"
            self.assertEqual(build_target_binary(runner, binary), identity["build_id"])
            labels = json.loads((LABELS / "scope.json").read_bytes())
            labels["run_id"] = "board-label-suite"
            values, _, native = record_batch(app, binary, identity["target_id"], labels, output / "labels.jsonl")
            context = output / "labels.context.json"
            write_json(context, {"protocol_version": "2.0.0", **identity, "values": values})
            trace = record((binary, identity, runner), "forward", output)
            self.assertNotEqual(trace["run_id"], labels["run_id"])
            self.assertEqual(trace["build_id"], identity["build_id"])
            broken = output / "damaged.trace.json"
            broken.write_bytes(b'{"events":')
            for name, src, exit_code in (("different-runs", output / "trace.json", 0), ("damaged", broken, 2)):
                with self.subTest(name=name):
                    report = output / (name + ".json")
                    cmd = [sys.executable, "-m", "postsca", "analyze", "--sca-format", "cyclonedx-json",
                           "--sca", str(FIXTURE / "board.cdx.json"), "--profiles", str(FIXTURE / "profiles"),
                           "--project", str(app), "--configuration-id", CONFIGURATION, "--analysis-mode", "registry",
                           "--trace", str(src), "--context", str(context), "--go", str(GO), "--cache", str(cache),
                           "--out", str(report)]
                    done = subprocess.run(cmd, cwd=ROOT, capture_output=True, timeout=300)
                    write_json(output / (name + ".commands.json"), {"record_labels":native,"analyze":cmd,
                               "exit_code":done.returncode, "stderr":done.stderr.decode(errors="replace")})
                    self.assertEqual(done.returncode, exit_code, done.stderr or report.read_bytes()[-1500:])
                    analysis = json.loads(report.read_bytes())["analysis"]
                    finding, = analysis["findings"]
                    scenario, = finding["scenarios"]
                    rows = {r["condition_id"]: r for r in scenario["condition_results"]}
                    self.assertEqual({k:rows[k]["value"] for k in ("present","barrier","before","paper_label")},
                                     {"present":"TRUE", "barrier":"TRUE", "before":"TRUE" if exit_code == 0 else "UNKNOWN",
                                      "paper_label":"TRUE"})
                    facts = scenario["fact_ledger"]["facts"]
                    protection = next(f for f in facts if f["scope"]["kind"] == "finite_suite")
                    self.assertEqual(protection["scope"]["run_id"], labels["run_id"])
                    self.assertTrue(all(f["snapshot_id"] == analysis["snapshot_id"] for f in facts))
                    if exit_code == 0:
                        pair, = [f for f in facts if f["scope"]["kind"] == "event_pair"]
                        self.assertEqual(pair["scope"]["run_id"], trace["run_id"])
                    else:
                        self.assertEqual(analysis["technical_result"]["status"], "ERROR")
                        self.assertEqual(rows["before"]["effective_basis"]["path"], src.as_posix())
                    frames = scenario["observed_candidates"]
                    self.assertTrue(any("barrier" in c["facts"] for c in frames))
                    self.assertTrue(all(not {"before", "barrier"} <= set(c["facts"]) for c in frames))
                    self.assertEqual(finding["cve_result"]["verdict"], "UNKNOWN")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--record", type=Path)
    options, remaining = parser.parse_known_args()
    RECORD = options.record.resolve() if options.record else None
    unittest.main(argv=[__file__, *remaining])
