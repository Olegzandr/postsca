"""Exercise the regular analyze CLI with an indexed two-condition profile."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from tests.test_operation_contract import GO, PROJECT, ROOT
from tests.test_prepare import resolve_pointer


FIXTURE = Path("tests/fixtures/snapshot-planner")
RECORD = None


@unittest.skipUnless(GO, "Go is required for the snapshot planner control")
class SnapshotPlannerCLITests(unittest.TestCase):
    def test_one_typed_load_serves_both_selected_profile_conditions(self):
        with tempfile.TemporaryDirectory() as temporary:
            destination = RECORD or Path(temporary)
            output = destination / "analyzed.json"
            argv = [sys.executable, "-m", "postsca", "analyze", "--sca-format", "cyclonedx-json",
                    "--sca", str(FIXTURE / "input.cdx.json"), "--profiles", str(FIXTURE / "profiles"),
                    "--project", str(PROJECT.relative_to(ROOT)), "--go", str(GO), "--out", str(output)]
            run = subprocess.run(argv, cwd=ROOT, capture_output=True, timeout=240)
            self.assertEqual(run.returncode, 0, (run.stderr, output.read_text("utf-8") if output.exists() else ""))
            report = json.loads(output.read_bytes())

        analysis = report["analysis"]
        self.assertEqual(analysis["technical_result"]["status"], "COMPLETE")
        finding, = analysis["findings"]
        selected = finding["profile"]
        self.assertEqual((selected["status"], selected["profile_id"], selected["revision"]),
                         ("selected", "synthetic:two-operation-presence", 1))
        profile_bytes = (ROOT / selected["path"]).read_bytes()
        self.assertEqual(selected["sha256"], hashlib.sha256(profile_bytes).hexdigest())
        profile = json.loads(profile_bytes)
        scenario, = finding["scenarios"]
        first, second = scenario["condition_results"]
        for observation, symbol, expected in ((first, "First", "TRUE"), (second, "Second", "FALSE")):
            condition = resolve_pointer(profile, observation["profile_pointer"])
            self.assertEqual(condition["id"], observation["condition_id"])
            binding, = [binding for binding in profile["scenarios"][0]["bindings"]
                        if binding["id"] == condition["parameters"]["subject"]]
            self.assertEqual(binding["selector"]["names"], [symbol])
            self.assertEqual(observation["status"], expected)
            self.assertEqual(observation["selected_handler"], "operation.present")
            self.assertEqual(observation["snapshot_id"], analysis["snapshot_id"])
            self.assertTrue(observation["request_id"])
        self.assertNotEqual(first["request_id"], second["request_id"])

        source = PROJECT / "main.go"
        digest = hashlib.sha256(source.read_bytes()).hexdigest()
        call, = first["basis"]["evidence"]
        self.assertEqual(first["basis"]["code"], "typed_call_present")
        self.assertEqual((Path(call["file"]), call["sha256"]), (source, digest))
        line = source.read_bytes().splitlines()[call["line"] - 1]
        self.assertTrue(line[:call["column"] - 1].endswith(b"First"))
        self.assertEqual(line[call["column"] - 1:call["column"]], b"(")
        self.assertEqual(second["basis"]["code"], "typed_call_absent")
        inspected, = second["basis"]["evidence"]
        self.assertEqual((Path(inspected["file"]), inspected["sha256"]), (source, digest))
        self.assertIn("example.org/postsca-operation-control", inspected["function"])
        scope = second["inspected_scope"]
        self.assertEqual(scope["project_ref"], {"directory": str(PROJECT), "package": ".", "tags": []})
        self.assertEqual(scope["snapshot_id"], analysis["snapshot_id"])
        self.assertTrue(scope["covers_typed_build"])
        self.assertEqual(scope["operation_binding"], "second")
        self.assertEqual(scope["packages"], ["example.org/postsca-operation-control"])
        self.assertFalse(scope["tests"])
        build = resolve_pointer(report, scope["build_ref"])
        self.assertFalse(build["tests"])
        self.assertEqual(finding["applicability"]["value"], "UNKNOWN")
        self.assertIn("no selected release version", finding["applicability"]["reason"])
        self.assertEqual((scenario["verdict"], scenario["reason_code"]), ("EXCLUDED", "invariant_logic_false"))
        invariant = scenario["invariant_evaluation"]
        self.assertEqual(invariant["decisive_conditions"], ["second_present"])
        fact = invariant["facts"]["second_present"]
        self.assertEqual(fact["value"], "FALSE")
        coverage = resolve_pointer(report, fact["proof_ref"])
        self.assertIs(coverage, second["basis"]["call_coverage"])
        self.assertTrue(coverage["calls_complete"] and coverage["states_complete"])
        self.assertEqual(coverage["receiver_sites"], [])
        cve = finding["cve_result"]
        self.assertEqual((cve["verdict"], cve["reason_code"]), ("EXCLUDED", "active_profile_exclusion"))

        session, = [cmd for cmd in analysis["commands"] if "--session" in cmd["command"]]
        events = session["events"]
        if RECORD is not None:
            log = {"argv": argv, "exit_code": run.returncode, "session": session}
            (destination / "session-log.json").write_text(json.dumps(log, ensure_ascii=False, indent=2) + "\n",
                                                          encoding="utf-8")
        self.assertEqual(session["exit_code"], 0)
        self.assertEqual([entry["event"] for entry in events], ["project_load", "check", "check"])
        self.assertTrue(all(entry["project_loads"] == 1 and entry["snapshot_id"] == analysis["snapshot_id"]
                            for entry in events))
        self.assertEqual([(entry["request_id"], entry["status"]) for entry in events[1:]],
                         [(item["request_id"], item["status"]) for item in (first, second)])
        helper = session["command"][0]
        self.assertEqual([cmd for cmd in analysis["commands"] if cmd["command"][0] == helper], [session])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--record", type=Path)
    options, remaining = parser.parse_known_args()
    if options.record:
        RECORD = options.record.resolve()
        RECORD.mkdir(parents=True, exist_ok=True)
    unittest.main(argv=[__file__, *remaining])
