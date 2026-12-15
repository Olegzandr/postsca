"""Exercise string flow across the real prepare, planner and Go session boundary."""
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


FIXTURE = ROOT / "tests/fixtures/stage3-values"
APP = FIXTURE / "app"
RECORD = None
RELATIONS = ("derived_from", "content_preserved")
OUTCOMES = {
    "direct": (("TRUE", "local_string_flow"), ("TRUE", "local_string_flow")),
    "suffix": (("TRUE", "local_string_flow"), ("FALSE", "local_string_changed")),
    "neighbor": (("FALSE", "local_string_no_flow"), ("FALSE", "local_string_no_flow")),
    "opaque": (("UNKNOWN", "local_string_flow_unknown"), ("UNKNOWN", "local_string_flow_unknown")),
}
TARGETS = {"alpha": "Accept", "beta": "Store"}


def save(path, data):
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def source_bytes():
    return {p: p.read_bytes() for p in APP.rglob("*") if p.is_file()}


@unittest.skipUnless(GO, "The value-flow controls require a real Go build")
class ValueFlowTests(unittest.TestCase):
    def check_flow_build(self, mode, dest, index=0):
        label = "switched-index" if index else mode
        store = FIXTURE / "profiles"
        if index:
            store = dest / "index-one"
            shutil.copytree(FIXTURE / "profiles", store, dirs_exist_ok=True)
            path = store / "flow/1.json"
            profile = json.loads(path.read_bytes())
            for scenario in profile["scenarios"]:
                binding, = [b for b in scenario["bindings"] if b["id"] == "payload"]
                binding["selector"]["index"] = index
            save(path, profile)
        source = source_bytes()
        out = dest / (label + ".json")
        argv = [sys.executable, "-m", "postsca", "analyze", "--project", str(APP), "--package", ".",
                "--sca-format", "cyclonedx-json", "--sca", str(FIXTURE / "input.cdx.json"),
                "--profiles", str(store), "--go", str(GO), "--out", str(out)]
        if mode != "direct":
            argv.extend(["--tags", mode])
        proc = subprocess.run(argv, cwd=ROOT, capture_output=True, timeout=240)
        if RECORD:
            save(dest / (label + "-command.json"), {"argv": argv, "exit_code": proc.returncode})
        self.assertEqual(proc.returncode, 0, out.read_text("utf-8") if out.exists() else proc.stderr)
        analysis = json.loads(out.read_bytes())["analysis"]
        self.assertEqual(analysis["technical_result"]["status"], "COMPLETE")
        finding, = analysis["findings"]
        self.assertEqual(finding["profile"]["profile_id"], "synthetic:stage3-values")
        session, = [c for c in analysis["commands"] if "--session" in c["command"]]
        self.assertEqual(sum(e["event"] == "project_load" for e in session["events"]), 1)
        checks = {e["request_id"]: e for e in session["events"] if e["event"] == "check"}
        rows = []
        for scenario in finding["scenarios"]:
            pkg = scenario["scenario_id"]
            name = TARGETS[pkg]
            expected = OUTCOMES["direct" if index else mode]
            self.assertEqual([r["condition_id"] for r in scenario["condition_results"]], list(RELATIONS))
            determinate = any(status != "UNKNOWN" for status, _ in expected)
            if determinate:
                candidate, = scenario["candidates"]
                self.assertEqual(candidate["snapshot_id"], analysis["snapshot_id"])
            for row, (status, code) in zip(scenario["condition_results"], expected, strict=True):
                request = row["request"]
                validate_request(request)
                self.assertEqual(request["request_id"], row["request_id"])
                event = checks.pop(row["request_id"])
                self.assertEqual((request["snapshot_id"], row["snapshot_id"], event["snapshot_id"]),
                                 (analysis["snapshot_id"],) * 3)
                self.assertEqual((row["value"], event["status"], row["basis"]["code"]), (status, status, code))
                p = request["condition"]["parameters"]
                self.assertEqual((p["from"], p["to"], p["at"], p["relation"]),
                                 ("source_text", "payload", "target", row["condition_id"]))
                selectors = {b["id"]: b["selector"] for b in request["bindings"]}
                self.assertEqual(selectors["source_call"]["names"], ["Read"])
                self.assertEqual(selectors["source_call"]["package"], "example.org/stage3-values/input")
                self.assertEqual(selectors["source_text"], {"kind": "result", "of": "source_call", "index": 0})
                self.assertEqual(selectors["target"]["names"], [name])
                self.assertEqual(selectors["target"]["package"], "example.org/stage3-values/" + pkg)
                self.assertEqual(selectors["payload"], {"kind": "argument", "of": "target", "index": index})
                self.assertTrue(row["basis"]["reason"])
                lines = []
                for point in row["basis"]["evidence"]:
                    raw = source[Path(point["file"])]
                    self.assertEqual(hashlib.sha256(raw).hexdigest(), point["sha256"])
                    line = raw.splitlines()[point["line"] - 1].decode("utf-8")
                    self.assertIn(point["column"], range(1, len(line) + 2))
                    lines.append(line.strip())
                if status != "UNKNOWN":
                    target = row["basis"]["evidence"][0]
                    fact = candidate["facts"][row["condition_id"]]
                    self.assertEqual((fact["request_id"], fact["value"], fact["evidence_pointer"]),
                                     (row["request_id"], status, "/basis/evidence/0"))
                    for key in ("file", "line", "column", "sha256"):
                        self.assertEqual(candidate["call"][key], target[key])
                    self.assertEqual(Path(target["file"]), APP / ("main_" + mode + ".go"))
                    line = source[Path(target["file"])].splitlines()[target["line"] - 1]
                    self.assertEqual(line[:target["column"] - 1].strip().decode(), pkg + "." + name)
                    self.assertEqual(line[target["column"] - 1:target["column"]], b"(")
                    if status == "TRUE":
                        self.assertIn("s := input.Read()", lines)
                        self.assertIn("alias := s", lines)
                        self.assertIn("return assigned", lines)
                rows.append({"api": pkg + "." + name, "argument_index": index, "relation": p["relation"],
                             "expected": status, "observed": row["value"], "code": code})
            if any(s == "FALSE" for s, _ in expected):
                self.assertFalse(scenario["search_complete"])
                self.assertEqual(finding["cve_result"]["verdict"], "UNKNOWN")
        self.assertEqual(checks, {})
        self.assertEqual(source_bytes(), source)
        if RECORD:
            save(dest / (label + "-summary.json"), rows)

    def test_flow_and_preservation_for_two_apis(self):
        with tempfile.TemporaryDirectory() as tmp:
            for mode in OUTCOMES:
                with self.subTest(mode=mode):
                    self.check_flow_build(mode, RECORD or Path(tmp))

    def test_switch_only_argument_index_on_identical_build(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.check_flow_build("neighbor", RECORD or Path(tmp), index=1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--record", type=Path)
    args, remaining = parser.parse_known_args()
    if args.record:
        RECORD = args.record.resolve()
        RECORD.mkdir(parents=True, exist_ok=True)
    unittest.main(argv=[__file__, *remaining])
