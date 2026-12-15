"""Check the real analyze command, the session's recorded exchange and the verdict."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from postsca.profile_validation import validate_profile
from postsca.wire_protocol import validate_request, validate_response
from tests.test_operation_contract import GO, ROOT
from tests.test_prepare import resolve_pointer


FIXTURE = ROOT / "tests/fixtures/joint-receiver"
RECORD = None
EXPECTED = {
    "alias": ("TRUE", "joint_path_confirmed"),
    "distinct": ("FALSE", "joint_different_objects"),
    "branches": ("FALSE", "joint_exclusive_branches"),
    "field": ("FALSE", "joint_guard_false"),
    "unknown": ("UNKNOWN", "joint_receiver_unknown"),
}


def save(path, data):
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


class ReceiverConstraintTests(unittest.TestCase):
    def test_explicit_receiver_constraint_requires_existing_object_bindings(self):
        profile = json.loads((FIXTURE / "profiles/receiver/1.json").read_bytes())
        self.assertEqual(validate_profile(profile), [])
        refs = profile["scenarios"][0]["constraints"][0]["bindings"]
        for invalid in ("missing", "begin"):
            with self.subTest(binding=invalid):
                refs[1] = invalid
                errors = validate_profile(profile)
                self.assertIn("/scenarios/0/constraints/0/bindings/1", [e["pointer"] for e in errors])
        refs[1] = "finish_receiver"
        profile["schema_version"] = "0.3.0"
        profile.pop("$schema", None)
        self.assertTrue(validate_profile(profile))


@unittest.skipUnless(GO, "Go is required for the joint receiver controls")
class JointReceiverCLITests(unittest.TestCase):
    def analyze(self, label, output, *, app=None, profiles=None, tags=()):
        out = output / (label + ".json")
        argv = [sys.executable, "-m", "postsca", "analyze", "--sca-format", "cyclonedx-json",
                "--sca", str(FIXTURE / "input.cdx.json"), "--profiles", str(profiles or FIXTURE / "profiles"),
                "--project", str(app or FIXTURE / "app"), "--package", ".", "--go", str(GO), "--out", str(out)]
        if tags:
            argv.extend(["--tags", ",".join(tags)])
        proc = subprocess.run(argv, cwd=ROOT, capture_output=True, timeout=240)
        self.assertEqual(proc.returncode, 0, out.read_text("utf-8") if out.is_file() else proc.stderr)
        analysis = json.loads(out.read_bytes())["analysis"]
        self.assertEqual(analysis["technical_result"]["status"], "COMPLETE")
        finding, = analysis["findings"]
        self.assertEqual(finding["applicability"]["value"], "TRUE")
        scenario, = finding["scenarios"]
        cmd, = [item for item in analysis["commands"] if "--session" in item["command"]]
        events = cmd["events"]
        self.assertEqual(sum(e["event"] == "project_load" for e in events), 1)
        self.assertTrue(all(e["project_loads"] == 1 for e in events))
        exchanges = [e for e in events if e.get("request", {}).get("query") == "joint_feasibility"]
        self.assertGreater(len(exchanges), 0)
        self.assertEqual([(e["request"], e["response"]) for e in exchanges],
                         [(c["request"], c["response"]) for c in scenario["joint_checks"]])
        cases = {}
        for row in scenario["condition_results"]:
            self.assertEqual((row["status"], row["basis"]["code"]), ("TRUE", "typed_call_present"))
            self.assertEqual(row["snapshot_id"], analysis["snapshot_id"])
            for case in row["cases"]:
                site = resolve_pointer(row, case["evidence_pointer"])
                self.assertNotIn(case["case_ref"], cases)
                cases[case["case_ref"]] = row["request_id"], site
        candidates = {c["joint_request_id"]: c for c in scenario["candidates"]}
        for event in exchanges:
            request, response = event["request"], event["response"]
            validate_request(request)
            validate_response(response, request)
            self.assertEqual(request["snapshot_id"], analysis["snapshot_id"])
            candidate = candidates[request["request_id"]]
            self.assertEqual(candidate["case_refs"], request["cases"])
            self.assertEqual(candidate["joint_feasibility"], response["status"])
            self.assertEqual({fact["case_ref"] for fact in candidate["facts"].values()}, set(request["cases"]))
            for fact in candidate["facts"].values():
                self.assertEqual(cases[fact["case_ref"]][0], fact["request_id"])
            self.assertEqual([cases[ref][1] for ref in request["cases"]], response["basis"]["evidence"][:2])
            for point in response["basis"]["evidence"]:
                data = Path(point["file"]).read_bytes()
                self.assertEqual(hashlib.sha256(data).hexdigest(), point["sha256"])
                line = data.splitlines()[point["line"] - 1]
                self.assertTrue(0 < point["column"] <= len(line) + 1)
        if RECORD:
            save(output / (label + "-wire.json"), {"argv": argv, "exit_code": proc.returncode, "events": events})
        return finding, scenario

    def test_five_receiver_controls(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = RECORD or Path(tmp)
            summary = {}
            for label, expected in EXPECTED.items():
                with self.subTest(case=label):
                    finding, scenario = self.analyze(label, output, tags=() if label == "alias" else (label,))
                    check, = scenario["joint_checks"]
                    request, response = check["request"], check["response"]
                    self.assertEqual(request["constraints"], [
                        {"kind": "same_path", "cases": request["cases"]},
                        {"kind": "same_instance", "bindings": ["begin_receiver", "finish_receiver"]}])
                    self.assertEqual((response["status"], response["basis"]["code"]), expected)
                    candidate, = scenario["candidates"]
                    self.assertEqual(candidate["logic"], "TRUE")
                    verdict = {"TRUE": "EXPLOITATION_POSSIBLE", "FALSE": "EXCLUDED", "UNKNOWN": "UNKNOWN"}
                    self.assertEqual(candidate["verdict"], verdict[expected[0]])
                    self.assertEqual(finding["cve_result"]["verdict"],
                                     "EXPLOITATION_POSSIBLE" if expected[0] == "TRUE" else "UNKNOWN")
                    evidence = response["basis"]["evidence"]
                    self.assertEqual({Path(p["file"]).name for p in evidence[:2]}, {label + ".go"})
                    self.assertNotEqual(evidence[0]["line"], evidence[1]["line"])
                    details = [point["detail"] for point in evidence]
                    if label in {"alias", "distinct"}:
                        objects = [next(d.removeprefix(prefix) for d in details if d.startswith(prefix))
                                   for prefix in ("Local p refers to object ", "Local q refers to object ")]
                        self.assertEqual(objects[0] == objects[1], label == "alias")
                    elif label == "field":
                        writes_and_guards = [d.rsplit(" = ", 1)[-1] if d.startswith("Write object ") else d
                                             for d in details if d.startswith(("Write object ", "Guard evaluates"))]
                        self.assertEqual(writes_and_guards, ["true", "Guard evaluates to true at this if",
                                                            "false", "Guard evaluates to false at this if"])
                    elif label == "branches":
                        self.assertIn("opposite arms", response["basis"]["reason"])
                    else:
                        self.assertIn("pointer returned by this call", response["basis"]["reason"])
                    summary[label] = {"operations": [r["status"] for r in scenario["condition_results"]],
                                      "joint": response["status"], "basis": response["basis"]["code"],
                                      "candidate": candidate["verdict"], "scenario": scenario["verdict"],
                                      "cve": finding["cve_result"]["verdict"]}
            if RECORD:
                save(output / "summary.json", summary)

    def test_a_rejected_pair_does_not_hide_another_confirmed_pair(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = RECORD / "inputs/mixed-pairs" if RECORD else Path(tmp)
            app = root / "app"
            shutil.copytree(FIXTURE / "app", app, dirs_exist_ok=True)
            src = app / "alias.go"
            src.write_text(src.read_text("utf-8").replace("p.Begin()", "other := new(device.Device)\n\tother.Begin()\n\tp.Begin()"), encoding="utf-8")
            finding, scenario = self.analyze("mixed-pairs", RECORD or Path(tmp), app=app)
            self.assertCountEqual([c["joint_feasibility"] for c in scenario["candidates"]], ["FALSE", "TRUE"])
            self.assertEqual(finding["cve_result"]["verdict"], "EXPLOITATION_POSSIBLE")

    def test_shared_operation_compares_only_the_same_physical_call(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = RECORD / "inputs/shared-call" if RECORD else Path(tmp)
            app = root / "app"
            shutil.copytree(FIXTURE / "app", app, dirs_exist_ok=True)
            src = app / "alias.go"
            src.write_text(src.read_text("utf-8").replace("q.Finish()", "q.Begin()"), encoding="utf-8")
            store = root / "profiles"
            shutil.copytree(FIXTURE / "profiles", store, dirs_exist_ok=True)
            path = store / "receiver/1.json"
            profile = json.loads(path.read_bytes())
            definition = profile["scenarios"][0]
            del definition["constraints"]
            definition["conditions"][1]["parameters"]["subject"] = "begin"
            save(path, profile)
            _, scenario = self.analyze("shared-call", RECORD or root, app=app, profiles=store)
            self.assertEqual(len(scenario["joint_checks"]), 2)
            for check in scenario["joint_checks"]:
                response = check["response"]
                self.assertEqual(response["status"], "TRUE")
                first, second = response["basis"]["evidence"][:2]
                self.assertEqual(first, second)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--record", type=Path)
    args, remaining = parser.parse_known_args()
    if args.record:
        RECORD = args.record.resolve()
        RECORD.mkdir(parents=True, exist_ok=True)
    unittest.main(argv=[__file__, *remaining])
