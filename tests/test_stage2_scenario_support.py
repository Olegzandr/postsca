"""Separate the evidence for a Go call pair from the profile's claim about its effect."""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from tests.test_operation_contract import GO, ROOT
from tests.test_prepare import resolve_pointer


FIXTURE = ROOT / "tests/fixtures/joint-verdict-cases"
POSSIBLE = "EXPLOITATION_POSSIBLE"
RECORD = REPORTS = None


@unittest.skipUnless(GO, "These verdict controls use the Go helper")
class ScenarioSupportTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.out = RECORD or Path(temp.name)

    def analyze(self, folder, store, project, sca):
        out = folder / "analysis.json"
        cmd = [sys.executable, "-m", "postsca", "analyze", "--sca-format", "cyclonedx-json",
               "--sca", str(sca), "--profiles", str(store), "--project", str(project),
               "--package", ".", "--go", str(GO), "--out", str(out)]
        run = subprocess.run(cmd, cwd=ROOT, capture_output=True, timeout=240)
        if RECORD:
            (folder / "command.json").write_text(json.dumps(
                {"argv": cmd, "exit_code": run.returncode}, indent=2) + "\n", encoding="utf-8")
        self.assertEqual(run.returncode, 0, run.stderr.decode(errors="replace"))
        return json.loads(out.read_bytes())

    def receiver_report(self, name):
        if REPORTS and name != "mixed-reversed":
            folder = REPORTS / name
            profile = json.loads((folder / "profiles/receiver/1.json").read_bytes())
            return profile, json.loads((folder / "analysis.json").read_bytes())
        folder = self.out / name
        store = folder / "profiles"
        shutil.copytree(FIXTURE / "profiles", store, dirs_exist_ok=True)
        path = store / "receiver/1.json"
        profile = json.loads(path.read_bytes())
        scenarios = profile["scenarios"]
        first, = scenarios
        if name in ("mixed", "mixed-reversed"):
            stated = copy.deepcopy(first)
            stated["id"] = "independent_stated"
            scenarios.append(stated)
        if name in ("mixed", "mixed-reversed", "scenario-hypothesis"):
            first["support"]["basis"] = "hypothesis"
        if name == "mixed-reversed":
            scenarios.reverse()
        if name == "condition-hypothesis":
            first["conditions"][0]["support"]["basis"] = "hypothesis"
        path.write_text(json.dumps(profile, indent=2) + "\n", encoding="utf-8")
        return profile, self.analyze(folder, store, FIXTURE / "app", FIXTURE / "input.cdx.json")

    def assert_confirmed_pair(self, scenario, snapshot):
        candidate, = scenario["candidates"]
        check, = scenario["joint_checks"]
        request, response = check["request"], check["response"]
        self.assertEqual(request["request_id"], response["request_id"])
        self.assertEqual(candidate["joint_request_id"], request["request_id"])
        self.assertEqual((candidate["snapshot_id"], request["snapshot_id"], response["snapshot_id"]), (snapshot,) * 3)
        self.assertEqual((candidate["joint_feasibility"], response["status"], response["basis"]["code"]),
                         ("TRUE", "TRUE", "joint_path_confirmed"))
        source = FIXTURE / "app/alias.go"
        data = source.read_bytes()
        refs, evidence = [], []
        for row, method in zip(scenario["condition_results"], ("p.Begin", "q.Finish"), strict=True):
            self.assertEqual((row["status"], row["value"], row["basis"]["code"], row["snapshot_id"]),
                             ("TRUE", "TRUE", "typed_call_present", snapshot))
            case, = row["cases"]
            fact = candidate["facts"][row["condition_id"]]
            self.assertEqual((fact["request_id"], fact["case_ref"], fact["evidence_pointer"]),
                             (row["request_id"], case["case_ref"], case["evidence_pointer"]))
            point = resolve_pointer(row, case["evidence_pointer"])
            self.assertEqual((Path(point["file"]), point["sha256"]), (source, hashlib.sha256(data).hexdigest()))
            line = data.splitlines()[point["line"] - 1].decode()
            column = point["column"] - 1
            self.assertEqual((line[:column].strip(), line[column]), (method, "("))
            refs.append(case["case_ref"])
            evidence.append(point)
        self.assertEqual(len(set(refs)), 2)
        self.assertEqual(request["cases"], refs)
        self.assertEqual(candidate["case_refs"], refs)
        self.assertEqual(response["basis"]["evidence"][:2], evidence)

    def test_scenario_basis_and_independent_scenarios_in_both_orders(self):
        cases = {"stated": ([POSSIBLE], POSSIBLE), "scenario-hypothesis": (["UNKNOWN"], "UNKNOWN"),
                 "mixed": (["UNKNOWN", POSSIBLE], POSSIBLE), "mixed-reversed": ([POSSIBLE, "UNKNOWN"], POSSIBLE)}
        for name, (verdicts, cve) in cases.items():
            with self.subTest(case=name):
                profile, report = self.receiver_report(name)
                analysis = report["analysis"]
                self.assertEqual(analysis["technical_result"]["status"], "COMPLETE")
                finding, = analysis["findings"]
                self.assertEqual(finding["cve_result"]["verdict"], cve)
                self.assertEqual(finding["applicability"]["value"], "TRUE")
                self.assertEqual([s["verdict"] for s in finding["scenarios"]], verdicts)
                for index, scenario in enumerate(finding["scenarios"]):
                    self.assertEqual(scenario["scenario_id"], profile["scenarios"][index]["id"])
                    self.assert_confirmed_pair(scenario, analysis["snapshot_id"])
                    if verdicts[index] == "UNKNOWN":
                        self.assertEqual(scenario["reason_code"], "scenario_hypothesis")
                        self.assertTrue(scenario["reason"])
                        pointer = f"/scenarios/{index}/support/basis"
                        self.assertIn(pointer, [d["pointer"] for d in scenario["diagnostics"]])
                        self.assertEqual(resolve_pointer(profile, pointer), "hypothesis")

    def test_condition_hypothesis_stays_unknown_even_when_the_call_is_present(self):
        profile, report = self.receiver_report("condition-hypothesis")
        self.assertEqual(report["analysis"]["technical_result"]["status"], "COMPLETE")
        finding, = report["analysis"]["findings"]
        scenario, = finding["scenarios"]
        self.assertEqual((scenario["verdict"], finding["cve_result"]["verdict"]), ("UNKNOWN", "UNKNOWN"))
        first, second = scenario["condition_results"]
        self.assertEqual((first["status"], first["value"], second["value"]), ("TRUE", "UNKNOWN", "TRUE"))
        item, = [d for d in first["diagnostics"] if d["code"] == "profile_hypothesis"]
        self.assertEqual(item["pointer"], "/scenarios/0/conditions/0/support/basis")
        self.assertEqual(resolve_pointer(profile, item["pointer"]), "hypothesis")

    def test_fixed_build_version_excludes_independently_of_scenario_hypothesis(self):
        folder = self.out / "fixed-hypothesis"
        store = folder / "profiles"
        shutil.copytree(ROOT / "tests/fixtures/registry", store, dirs_exist_ok=True)
        edited = store / "CVE-2019-11254/2.json"
        profile = json.loads(edited.read_bytes())
        profile["scenarios"][0]["support"]["basis"] = "hypothesis"
        edited.write_text(json.dumps(profile, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        report = self.analyze(folder, store, ROOT / "tests/fixtures/yaml/fixed",
                              ROOT / "tests/fixtures/sca-evidence/trivy-yaml-http.cdx.json")
        analysis = report["analysis"]
        self.assertEqual(analysis["technical_result"]["status"], "COMPLETE")
        finding, = [f for f in analysis["findings"] if f["profile"]["status"] == "selected"]
        module = finding["applicability"]["selected_module"]
        self.assertEqual((module["Path"], module["Version"]), ("gopkg.in/yaml.v2", "v2.2.8"))
        self.assertEqual((finding["applicability"]["value"], finding["cve_result"]["verdict"],
                          finding["cve_result"]["reason_code"]), ("FALSE", "EXCLUDED", "version_not_affected"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--record", type=Path, help="save new CLI inputs, commands and reports")
    parser.add_argument("--reports", type=Path, help="read the four existing reports from the original reproduce.py")
    args, remaining = parser.parse_known_args()
    RECORD = args.record.resolve() if args.record else None
    REPORTS = args.reports.resolve() if args.reports else None
    unittest.main(argv=[__file__, *remaining])
