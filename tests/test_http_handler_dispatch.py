"""A named function's Handler implementation is not its function value."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from postsca.wire_protocol import validate_response
from tests.test_operation_contract import GO, ROOT


RECORD = None
APP = ROOT / "tests/fixtures/http-handler-dispatch"
INPUT = ROOT / "tests/fixtures/http-argument"


@unittest.skipUnless(GO, "Requires the pinned Go toolchain")
class HTTPHandlerDispatchTests(unittest.TestCase):
    def test_custom_servehttp_is_not_underlying_callback(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = RECORD or Path(temporary)
            output.mkdir(parents=True, exist_ok=True)
            commands = []

            def run(label, command, cwd):
                result = subprocess.run(command, cwd=cwd, capture_output=True, timeout=300)
                (output / (label + ".log")).write_bytes(result.stdout + result.stderr)
                commands.append({"command": command, "cwd": str(cwd), "exit_code": result.returncode})
                (output / "commands.json").write_text(json.dumps(commands, indent=2) + "\n", encoding="utf-8")
                self.assertEqual(result.returncode, 0, result.stderr)

            run("native", [str(GO), "test", "-count=1", "-v"], APP)
            command = [sys.executable, "-m", "postsca", "analyze", "--analysis-mode", "registry",
                       "--sca-format", "cyclonedx-json", "--sca", str(INPUT / "input.cdx.json"),
                       "--profiles", str(INPUT / "profiles-label-0"), "--project", str(APP),
                       "--go", str(GO), "--out", str(output / "analysis.json")]
            if cache := os.environ.get("POSTSCA_TEST_LOCAL_CACHE"):
                command += ["--cache", cache]
            run("analyze", command, ROOT)
            report = json.loads((output / "analysis.json").read_bytes())
            analysis = report["analysis"]
            self.assertEqual(analysis["technical_result"]["status"], "COMPLETE")
            finding, = analysis["findings"]
            scenario, = finding["scenarios"]
            checks = {r["condition_id"]: r for r in scenario["condition_results"]}
            self.assertEqual(set(checks), {"reachable", "controlled"})
            for row in checks.values():
                self.assertEqual(row["value"], "UNKNOWN", row["basis"])
                self.assertIn("ServeHTTP", row["basis"]["reason"])
                self.assertEqual(row["request_id"], row["request"]["request_id"])
                self.assertEqual(row["snapshot_id"], analysis["snapshot_id"])
                response = {key: row[key] for key in ("protocol_version", "request_id", "snapshot_id", "status", "basis")}
                validate_response(response, row["request"])
                self.assertTrue(row["basis"]["evidence"])
                for point in row["basis"]["evidence"]:
                    source = Path(point["file"]).read_bytes()
                    self.assertEqual(hashlib.sha256(source).hexdigest(), point["sha256"])
                    line = source.splitlines()[point["line"] - 1]
                    self.assertIn(point["column"], range(1, len(line) + 2))
            self.assertEqual(finding["cve_result"]["verdict"], "UNKNOWN")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--record", type=Path)
    args, rest = parser.parse_known_args()
    RECORD = args.record.resolve() if args.record else None
    unittest.main(argv=[sys.argv[0], *rest])
