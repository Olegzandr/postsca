"""Independence of a code fact, a build fact and a scoped deployment observation."""
import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from postsca.go_runner import GoRunner
from postsca.target_context import context_identity
from tests.stage4_cli import write_json
from tests.test_operation_contract import GO, ROOT


FIXTURE = ROOT / "tests/fixtures/stage5-environment/reader"
RECORD = None


@unittest.skipUnless(GO, "requires the Go helper and a native target build")
class ObservationBoundaries(unittest.TestCase):
    def test_external_errors_affect_only_dependent_checks(self):
        app = FIXTURE / "app"
        identity = context_identity(GoRunner(app, go=GO))
        with tempfile.TemporaryDirectory() as tmp:
            output = RECORD or Path(tmp)
            output.mkdir(parents=True, exist_ok=True)
            doc = {"protocol_version": "2.0.0", **identity, "values": []}
            for label in ("foreign-target", "foreign-build", "broken"):
                with self.subTest(label=label):
                    context = output / (label + "-context.json")
                    if label == "broken":
                        context.write_bytes(b"{broken")
                    else:
                        changed = deepcopy(doc)
                        field = "target_id" if label == "foreign-target" else "build_id"
                        changed[field] = "different"
                        write_json(context, changed)
                    path = output / (label + "-report.json")
                    argv = [sys.executable, "-m", "postsca", "analyze", "--sca-format", "cyclonedx-json",
                            "--sca", str(FIXTURE / "input.cdx.json"), "--profiles", str(FIXTURE / "profiles"),
                            "--project", str(app), "--package", ".", "--go", str(GO), "--context", str(context),
                            "--out", str(path)]
                    proc = subprocess.run(argv, cwd=ROOT, capture_output=True, timeout=240)
                    if RECORD:
                        write_json(output / (label + "-command.json"), {"argv": argv, "exit_code": proc.returncode})
                    self.assertEqual(proc.returncode, 2, proc.stderr)
                    analysis = json.loads(path.read_bytes())["analysis"]
                    info, tech = analysis["context"], analysis["technical_result"]
                    self.assertEqual(tech["status"], "ERROR")
                    self.assertEqual(info["status"], "invalid")
                    self.assertEqual(info["sha256"], hashlib.sha256(context.read_bytes()).hexdigest())
                    self.assertIn(info["diagnostic"], tech["diagnostics"])
                    scenario, = analysis["findings"][0]["scenarios"]
                    rows = {r["condition_id"]: r for r in scenario["condition_results"]}
                    self.assertEqual(rows["theme_ok"]["value"], "UNKNOWN")
                    self.assertEqual(rows["theme_ok"]["effective_basis"]["path"], context.as_posix())
                    self.assertEqual(rows["theme_ok"]["effective_basis"]["pointer"], "/analysis/context/diagnostic")
                    self.assertEqual(rows["target_build"]["value"], "TRUE")
                    self.assertEqual(rows["target_build"]["basis"]["build_parameters"], ["CGO_ENABLED"])
                    self.assertEqual(rows["present"]["value"], "TRUE")
                    point, = rows["present"]["basis"]["evidence"]
                    self.assertEqual(point["sha256"], hashlib.sha256(Path(point["file"]).read_bytes()).hexdigest())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--record", type=Path)
    options, other = parser.parse_known_args()
    RECORD = options.record.resolve() if options.record else None
    unittest.main(argv=[__file__, *other])
