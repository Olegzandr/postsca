"""Real analyze controls for Go methods. The project stays byte-identical."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from postsca.analysis_protocol import ProtocolError, validate_session_capabilities
from tests.test_operation_contract import GO, ROOT


FIXTURE = ROOT / "tests/fixtures/stage2-methods"
RECORD = None


class MethodCapabilityTests(unittest.TestCase):
    def test_name_filter_must_match_the_declared_receiver_form(self):
        selector = {"form": "go_value_method", "names": ["(A).Close"]}
        caps = [{"handler_id": "operation.present", "kind": "operation", "state": "present",
                 "binding": {"symbol": selector}}]
        validate_session_capabilities(caps)
        selector["names"] = ["(*A).Close"]
        with self.assertRaises(ProtocolError):
            validate_session_capabilities(caps)
        selector["form"] = "go_pointer_method"
        validate_session_capabilities(caps)


@unittest.skipUnless(GO, "Go is required for the method controls")
class MethodPlannerCLITests(unittest.TestCase):
    def test_switch_receiver_in_profile_on_same_build(self):
        source = FIXTURE / "app/main.go"
        data = source.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        with tempfile.TemporaryDirectory() as temporary:
            out = RECORD or Path(temporary)
            store = out / "profiles-b"
            shutil.copytree(FIXTURE / "profiles", store, dirs_exist_ok=True)
            changed = store / "presence/1.json"
            profile = json.loads(changed.read_bytes())
            profile["scenarios"][0]["bindings"][0]["selector"]["names"] = ["(B).Close"]
            changed.write_text(json.dumps(profile, indent=2) + "\n", encoding="utf-8", newline="\n")
            for case, profiles in (("a", FIXTURE / "profiles"), ("b", store)):
                with self.subTest(case=case):
                    report = out / f"analyzed-methods-{case}.json"
                    argv = [sys.executable, "-m", "postsca", "analyze", "--sca-format", "cyclonedx-json",
                            "--sca", str(FIXTURE / "input.cdx.json"), "--project", str(FIXTURE / "app"),
                            "--profiles", str(profiles), "--package", ".", "--go", str(GO), "--out", str(report)]
                    proc = subprocess.run(argv, cwd=ROOT, capture_output=True, timeout=240)
                    self.assertEqual(proc.returncode, 0, report.read_text("utf-8") if report.exists() else proc.stderr)
                    analysis = json.loads(report.read_bytes())["analysis"]
                    self.assertEqual(analysis["technical_result"]["status"], "COMPLETE")
                    scenario, = analysis["findings"][0]["scenarios"]
                    expected = {
                        "target_present": ("TRUE", "typed_call_present", "a.Close()") if case == "a" else
                                          ("FALSE", "typed_call_absent", "package main"),
                        "address_present": ("TRUE", "typed_call_present", "a.Refresh()"),
                        "stored_present": ("FALSE", "typed_call_absent", "package main"),
                        "dynamic_present": ("UNKNOWN", "dynamic_call_target", "value.Signal()"),
                        "wrong_receiver_present": ("FALSE", "typed_call_absent", "package main"),
                    }
                    rows = scenario["condition_results"]
                    self.assertCountEqual((row["condition_id"] for row in rows), expected)
                    for row in rows:
                        status, code, text = expected[row["condition_id"]]
                        self.assertEqual((row["status"], row["basis"]["code"]), (status, code), row)
                        self.assertEqual(row["selected_handler"], "operation.present")
                        loc, = row["basis"]["evidence"]
                        self.assertEqual((Path(loc["file"]), loc["sha256"]), (source, digest))
                        line = data.splitlines()[loc["line"] - 1].decode("utf-8")
                        self.assertIn(text, line)
                        if status == "FALSE":
                            self.assertEqual(row["inspected_scope"]["project_ref"]["directory"], str(source.parent))
                            self.assertTrue(row["inspected_scope"]["covers_typed_build"])
                        else:
                            self.assertEqual(line[loc["column"] - 1], "(")
                        if row["condition_id"] == "dynamic_present":
                            self.assertIn("Interface dispatch of Signal", loc["detail"])
                    if RECORD:
                        session, = [r for r in analysis["commands"] if "--session" in r["command"]]
                        log = {"argv": argv, "exit_code": proc.returncode, "source_sha256": digest,
                               "session": session}
                        (out / f"session-{case}.json").write_text(json.dumps(log, indent=2) + "\n", encoding="utf-8")
        self.assertEqual(source.read_bytes(), data)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--record", type=Path)
    options, remaining = parser.parse_known_args()
    if options.record:
        RECORD = options.record.resolve()
        RECORD.mkdir(parents=True, exist_ok=True)
    unittest.main(argv=[__file__, *remaining])
