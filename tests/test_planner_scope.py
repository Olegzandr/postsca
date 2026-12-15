"""Check which local operation absences can rule out a scenario candidate."""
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


FIXTURE = Path("tests/fixtures/planner-scope")
APP = FIXTURE / "app"
MODULE = "example.org/planner-scope"
RECORD = None


@unittest.skipUnless(GO, "these controls run the typed Go analyzer")
class CandidateScopeTests(unittest.TestCase):
    def analyze(self, label, package, *args, app=APP):
        with tempfile.TemporaryDirectory() as temp:
            output = (RECORD or Path(temp)) / f"scope-{label}.json"
            argv = [sys.executable, "-m", "postsca", "analyze", "--project", str(app),
                    "--sca-format", "cyclonedx-json", "--sca", str(FIXTURE / "input.cdx.json"),
                    "--profiles", str(FIXTURE / "profiles"), "--go", str(GO),
                    "--out", str(output), "--package", package, *args]
            run = subprocess.run(argv, cwd=ROOT, capture_output=True, timeout=180)
            if RECORD:
                with (RECORD / "scope-commands.jsonl").open("a", encoding="utf-8") as journal:
                    print(json.dumps({"argv": argv, "exit_code": run.returncode}, ensure_ascii=False), file=journal)
            self.assertEqual(run.returncode, 0, run.stderr)
            analysis = json.loads(output.read_bytes())["analysis"]
        self.assertEqual(analysis["technical_result"]["status"], "COMPLETE")
        finding, = analysis["findings"]
        scenario, = finding["scenarios"]
        first, second = scenario["condition_results"]
        self.assertEqual(first["snapshot_id"], second["snapshot_id"])
        return first, second, scenario["candidates"]

    def test_absence_in_root_cannot_exclude_call_in_imported_subpackage(self):
        first, second, candidates = self.analyze("root", ".")
        self.assertEqual((first["status"], second["status"]), ("TRUE", "TRUE"))
        self.assertEqual(second["basis"]["code"], "typed_call_present")
        site, = second["basis"]["evidence"]
        self.assertEqual(Path(site["file"]), ROOT / APP / "sub/step.go")
        self.assertEqual(site["function"], MODULE + "/sub.Step")
        self.assertEqual(site["sha256"], hashlib.sha256(Path(site["file"]).read_bytes()).hexdigest())
        self.assertCountEqual([list(c["facts"]) for c in candidates], [["first_present"], ["second_present"]])
        self.assertTrue(all(c["verdict"] == "UNKNOWN" for c in candidates))

    def test_unresolved_callback_in_dependency_prevents_exclusion(self):
        with tempfile.TemporaryDirectory() as temp:
            project = Path(temp) / "app"
            shutil.copytree(ROOT / APP, project)
            (project / "sub/step.go").write_text(
                "package sub\nfunc invoke(f func()) { f() }\nfunc Step() { invoke(Second) }\n", encoding="utf-8")
            first, second, candidates = self.analyze("callback", ".", app=project)
        self.assertEqual((first["status"], second["status"]), ("TRUE", "FALSE"))
        self.assertNotIn("call_coverage", second["basis"])
        candidate, = candidates
        self.assertEqual(candidate["verdict"], "UNKNOWN")
        fact = candidate["facts"]["second_present"]
        self.assertEqual((fact["value"], fact["reason_code"], fact["request_id"]),
                         ("UNKNOWN", "incomplete_call_scope", second["request_id"]))
        proof = second["inspected_scope"]
        self.assertEqual(proof["initial_packages"], [MODULE])
        self.assertEqual(proof["outside_initial_packages"], [MODULE + "/sub"])
        self.assertFalse(proof["covers_typed_build"])

    def test_complete_scope_can_exclude_candidate(self):
        first, second, candidates = self.analyze("no-second", "./...", "--tags", "nosecond")
        self.assertEqual(first["status"], "TRUE")
        self.assertEqual(second["status"], "FALSE")
        files = {Path(e["file"]).relative_to(ROOT / APP).as_posix() for e in second["basis"]["evidence"]}
        self.assertEqual(files, {"main.go", "sub/second.go", "sub/step_nosecond.go"})
        candidate, = candidates
        self.assertEqual(candidate["verdict"], "EXCLUDED")
        self.assertEqual(candidate["facts"]["second_present"], {
            "value": "FALSE", "request_id": second["request_id"],
            "fact_id": f"{second['snapshot_id']}/{second['request_id']}/fact/0",
            "proof_ref": "/analysis/findings/0/scenarios/0/condition_results/1/basis/call_coverage",
        })
        coverage = second["basis"]["call_coverage"]
        self.assertEqual(coverage["receiver_sites"], [])
        evidence = second["basis"]["evidence"]
        inspected = {Path(evidence[index]["file"]).relative_to(ROOT / APP).as_posix()
                     for index in coverage["scope_evidence"]}
        self.assertEqual(inspected, files)
        proof = second["inspected_scope"]
        self.assertEqual(proof["packages"], [MODULE, MODULE + "/sub"])
        self.assertEqual(coverage["packages"], proof["packages"])
        self.assertTrue(coverage["calls_complete"] and coverage["states_complete"])
        self.assertTrue(proof["covers_typed_build"])

    def test_full_default_build_observes_second_in_step(self):
        first, second, _ = self.analyze("whole-build", "./...")
        self.assertEqual(first["status"], "TRUE")
        self.assertEqual(second["status"], "TRUE")
        loc, = second["basis"]["evidence"]
        self.assertEqual(Path(loc["file"]), ROOT / APP / "sub/step.go")
        self.assertEqual(loc["function"], MODULE + "/sub.Step")

    def test_library_package_alone_does_not_cover_its_callers(self):
        first, second, candidates = self.analyze("library", "./sub")
        self.assertEqual((first["status"], second["status"]), ("FALSE", "TRUE"))
        candidate, = candidates
        self.assertEqual(candidate["verdict"], "UNKNOWN")
        proof = first["inspected_scope"]
        self.assertEqual(proof["outside_initial_packages"], [])
        self.assertEqual(proof["outside_executable_builds"], [MODULE + "/sub"])
        self.assertFalse(proof["covers_typed_build"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--record", type=Path)
    options, remaining = parser.parse_known_args()
    if options.record:
        RECORD = options.record.resolve()
        RECORD.mkdir(parents=True, exist_ok=True)
    unittest.main(argv=[__file__, *remaining])
