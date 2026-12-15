"""Check real CLI data-flow evidence for named returns and runtime string results."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from postsca.wire_protocol import validate_request
from tests.test_operation_contract import GO, ROOT
from tests.test_stage3_flow import APP, FIXTURE, OUTCOMES, RELATIONS, TARGETS, save


OVERLAYS = ROOT / "tests/fixtures/stage3-flow-fixes"
RECORD = None


@unittest.skipUnless(GO, "Requires the Go session and the real analyze CLI")
class SymbolicFlowTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.out = RECORD or Path(tmp.name)

    def app(self, name, *overlays):
        app = self.out / (name + "-app")
        shutil.copytree(APP, app, dirs_exist_ok=True)
        for overlay in overlays:
            shutil.copytree(OVERLAYS / overlay, app, dirs_exist_ok=True)
        return app

    def check_cli(self, app, label, tag, expected, named=False):
        out = self.out / (label + ".json")
        cmd = [sys.executable, "-m", "postsca", "analyze", "--project", str(app), "--package", ".",
               "--sca-format", "cyclonedx-json", "--sca", str(FIXTURE / "input.cdx.json"),
               "--profiles", str(FIXTURE / "profiles"), "--go", str(GO), "--out", str(out)]
        if tag:
            cmd.extend(["--tags", tag])
        incoming = {p: p.read_bytes() for p in app.rglob("*.go")}
        proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, timeout=240)
        if RECORD:
            save(self.out / (label + "-command.json"), {"argv": cmd, "exit_code": proc.returncode})
        self.assertEqual(proc.returncode, 0, proc.stderr.decode(errors="replace"))
        report = json.loads(out.read_bytes())["analysis"]
        self.assertEqual(report["technical_result"]["status"], "COMPLETE")
        finding, = report["findings"]
        session, = [cmd for cmd in report["commands"] if "--session" in cmd["command"]]
        self.assertEqual(sum(e["event"] == "project_load" for e in session["events"]), 1)
        events = {e["request_id"]: e for e in session["events"] if e["event"] == "check"}
        self.assertEqual(set(TARGETS), {s["scenario_id"] for s in finding["scenarios"]})
        checked = []
        for scenario in finding["scenarios"]:
            api = scenario["scenario_id"]
            for row, relation, (status, code) in zip(scenario["condition_results"], RELATIONS, expected[api], strict=True):
                req = row["request"]
                validate_request(req)
                event = events.pop(req["request_id"])
                self.assertEqual(event["status"], status)
                self.assertEqual(req["request_id"], row["request_id"])
                self.assertEqual((req["snapshot_id"], row["snapshot_id"], event["snapshot_id"]), (report["snapshot_id"],) * 3)
                self.assertEqual(row["completion"], "completed")
                self.assertEqual((row["status"], row["value"], row["basis"]["code"]), (status, status, code))
                self.assertTrue(row["basis"]["reason"].strip())
                self.assertEqual(row["condition_id"], relation)
                bindings = {b["id"]: b["selector"] for b in req["bindings"]}
                params = req["condition"]["parameters"]
                origin = bindings[params["from"]]
                self.assertEqual((origin["kind"], origin["index"], bindings[origin["of"]]["names"]), ("result", 0, ["Read"]))
                self.assertEqual(bindings[params["to"]], {"kind": "argument", "index": 0, "of": params["at"]})
                self.assertEqual(bindings[params["at"]]["names"], [TARGETS[api]])
                evidence = row["basis"]["evidence"]
                physical = []
                for point in evidence:
                    data = incoming[Path(point["file"])]
                    self.assertEqual(point["sha256"], hashlib.sha256(data).hexdigest())
                    lines = data.splitlines()
                    self.assertIn(point["line"], range(1, len(lines) + 1))
                    line = lines[point["line"] - 1]
                    self.assertIn(point["column"], range(1, len(line) + 1))
                    physical.append((line[:point["column"]-1].strip(), line[point["column"]-1:], point["detail"]))
                # The call-site coordinates distinguish this symbolic result from its declaration.
                source, = [(prefix, rest) for prefix, rest, detail in physical if "Select result[0]" in detail]
                self.assertEqual(source, (b"s := input.Read", b"()"))
                self.assertEqual(physical[0][0], (api + "." + TARGETS[api]).encode())
                self.assertTrue(physical[0][1].startswith(b"("))
                if named:
                    self.assertTrue(any(rest == b"out = value" for _, rest, _ in physical))
                    self.assertTrue(any(rest == b"return" and "named result out" in msg for _, rest, msg in physical))
                checked.append({"api": api, "relation": relation, "value": status, "basis": code,
                                "request_id": req["request_id"], "snapshot_id": req["snapshot_id"]})
        self.assertEqual(events, {})
        if RECORD:
            save(self.out / (label + "-checked.json"), checked)

    def test_named_result_of_wrapper_preserves_assigned_string(self):
        app = self.app("named", "named")
        self.check_cli(app, "named-return", None, dict.fromkeys(TARGETS, OUTCOMES["direct"]), named=True)

    def test_runtime_source_is_symbolic_on_four_paths(self):
        app = self.app("runtime", "runtime")
        for mode, outcomes in OUTCOMES.items():
            with self.subTest(mode=mode):
                self.check_cli(app, "runtime-" + mode, None if mode == "direct" else mode, dict.fromkeys(TARGETS, outcomes))

    def test_unsupported_transform_keeps_independent_target_results(self):
        # Alpha is queried first. Its indirect transformation follows the
        # independent call to beta in the source program.
        app = self.app("mixed", "runtime", "mixed")
        self.check_cli(app, "mixed", None, {"alpha": OUTCOMES["opaque"], "beta": OUTCOMES["direct"]})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--record", type=Path)
    options, rest = parser.parse_known_args()
    if options.record:
        RECORD = options.record.resolve()
        RECORD.mkdir(parents=True, exist_ok=True)
    unittest.main(argv=[__file__, *rest])
