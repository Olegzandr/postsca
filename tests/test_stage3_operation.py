"""Two synthetic APIs observed from the same main and the same build."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from tests.test_operation_contract import GO, ROOT


FIXTURE = ROOT / "tests/fixtures/stage3-operation"
APP = FIXTURE / "app"
RECORD = None
CASES = {
    "dormant": ("FALSE", "unreachable_from_main"),
    "connected": ("TRUE", "reachable_call_chain"),
    "dynamic": ("UNKNOWN", "reachability_incomplete"),
}


def write_json(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


@unittest.skipUnless(GO, "Real build reachability controls require the Go SDK")
class OperationReachableTests(unittest.TestCase):
    def check_location(self, point):
        raw = Path(point["file"]).read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), point["sha256"])
        line = raw.splitlines()[point["line"] - 1]
        self.assertIn(point["column"], range(1, len(line) + 2))
        return line.decode("utf-8").strip()

    def analyze(self, mode, folder, *, store=None, label=None, package="./..."):
        label = label or mode
        out = folder / (label + ".json")
        argv = [sys.executable, "-m", "postsca", "analyze", "--project", str(APP),
                "--package", package, "--sca-format", "cyclonedx-json", "--sca", str(FIXTURE / "input.cdx.json"),
                "--profiles", str(store or FIXTURE / "profiles"), "--go", str(GO), "--out", str(out)]
        if mode != "dormant":
            argv.extend(["--tags", mode])
        result = subprocess.run(argv, cwd=ROOT, capture_output=True, timeout=240)
        if RECORD:
            write_json(folder / (label + "-command.json"), {"argv": argv, "exit_code": result.returncode})
        self.assertEqual(result.returncode, 0, out.read_text("utf-8") if out.exists() else result.stderr)
        analysis = json.loads(out.read_bytes())["analysis"]
        self.assertEqual(analysis["technical_result"]["status"], "COMPLETE")
        session, = [cmd for cmd in analysis["commands"] if "--session" in cmd["command"]]
        events = session["events"]
        self.assertEqual(sum(e["event"] == "project_load" for e in events), 1)
        replies = {e["request_id"]: e for e in events if e["event"] == "check"}
        seen = set()
        scenarios = {}
        for finding in analysis["findings"]:
            self.assertEqual(finding["profile"]["status"], "selected")
            api = finding["profile"]["profile_id"].removeprefix("synthetic:stage3-operation-")
            scenario, = finding["scenarios"]
            rows = {row["condition_id"]: row for row in scenario["condition_results"]}
            self.assertEqual(set(rows), {"present", "reachable"})
            for condition, row in rows.items():
                with self.subTest(mode=label, api=api, condition=condition):
                    self.assertEqual(row["operation_binding"], "target")
                    self.assertEqual(row["selected_handler"], "operation." + condition)
                    self.assertNotIn(row["request_id"], seen)
                    seen.add(row["request_id"])
                    event = replies[row["request_id"]]
                    self.assertEqual((row["snapshot_id"], event["snapshot_id"]), (analysis["snapshot_id"],) * 2)
                    self.assertEqual((row["status"], row["value"]), (event["status"],) * 2)
                    for point in row["basis"]["evidence"]:
                        self.check_location(point)
            if api == "method":
                self.assertEqual(finding["applicability"]["value"], "TRUE")
                if rows["reachable"]["value"] == "FALSE":
                    self.assertEqual(finding["cve_result"]["verdict"], "UNKNOWN")
            scenarios[api] = rows
        self.assertEqual(set(scenarios), {"function", "method"})
        return scenarios

    def test_dormant_connected_and_dynamic_paths_to_both_apis(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = RECORD or Path(tmp)
            for mode, (status, code) in CASES.items():
                with self.subTest(mode=mode):
                    results = self.analyze(mode, folder)
                    for api, rows in results.items():
                        target = "api.Record()" if api == "function" else "d.Begin()"
                        present, reachable = rows["present"], rows["reachable"]
                        self.assertEqual(present["value"], "TRUE")
                        site, = present["basis"]["evidence"]
                        self.assertEqual(self.check_location(site), target)
                        self.assertEqual((reachable["value"], reachable["basis"]["code"]), (status, code))
                        reason = reachable["basis"]["reason"].lower()
                        self.assertTrue(reason)
                        if mode == "connected":
                            sites = reachable["basis"]["evidence"]
                            lines = [self.check_location(point) for point in sites]
                            self.assertIn("func main() { dormant() }", lines)
                            self.assertIn("func dormant() { bridge.Visit() }", lines)
                            self.assertEqual(lines[-1], target)
                            for key in ("file", "line", "column", "sha256"):
                                self.assertEqual(sites[-1][key], site[key])
                        elif mode == "dynamic":
                            self.assertIn("dynamic", reason)
                        else:
                            self.assertIn("main", reason)

    def test_same_connected_build_selects_a_different_function_from_profile(self):
        before = {p: p.read_bytes() for p in APP.rglob("*") if p.is_file()}
        with tempfile.TemporaryDirectory() as tmp:
            folder = RECORD or Path(tmp)
            store = folder / "switch-profiles"
            shutil.copytree(FIXTURE / "profiles", store, dirs_exist_ok=True)
            path = store / "function/1.json"
            profile = json.loads(path.read_bytes())
            binding, = profile["scenarios"][0]["bindings"]
            binding["selector"]["names"] = ["Unused"]
            write_json(path, profile)
            cases = self.analyze("connected", folder, store=store, label="switch-symbol")
            self.assertEqual(cases["function"]["reachable"]["value"], "FALSE")
            self.assertEqual(cases["function"]["present"]["value"], "FALSE")
            self.assertEqual(cases["method"]["reachable"]["value"], "TRUE")
        self.assertEqual({p: p.read_bytes() for p in APP.rglob("*") if p.is_file()}, before)

    def test_calls_in_dependency_with_only_main_selected(self):
        with tempfile.TemporaryDirectory() as tmp:
            cases = self.analyze("connected", RECORD or Path(tmp), package=".", label="main-only")
            for rows in cases.values():
                present, reachable = rows["present"], rows["reachable"]
                self.assertEqual((present["value"], present["basis"]["code"]), ("TRUE", "typed_call_present"))
                site, = present["basis"]["evidence"]
                self.assertEqual(Path(site["file"]).name, "bridge.go")
                self.assertEqual((reachable["value"], reachable["basis"]["code"]), ("TRUE", "reachable_call_chain"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--record", type=Path)
    args, remaining = parser.parse_known_args()
    if args.record:
        RECORD = args.record.resolve()
        RECORD.mkdir(parents=True, exist_ok=True)
    unittest.main(argv=[__file__, *remaining])
