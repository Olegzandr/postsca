"""Static, source-pinned YAML scanner-class controls; never execute its witness."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from postsca.profile_validation import validate_profile
from postsca.wire_protocol import validate_response
from tests.test_operation_contract import GO, ROOT
from tests.test_prepare import resolve_pointer

FIXTURE = ROOT / "tests/fixtures/yaml-shape-registry"
EXPECTATIONS = json.loads((FIXTURE / "expectations.json").read_bytes())
CASES = {row["name"]: row for row in EXPECTATIONS["cases"]}
MODEL = ROOT / "postsca/go_analyzer/internal/classmodels/yaml_scanner_model.json"
RECORD = None


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


class YAMLShapeFixtureTests(unittest.TestCase):
    def test_profiles_are_valid_and_only_argument_is_switched(self):
        profiles = [json.loads((FIXTURE / f"profiles/arg{i}/fixture/1.json").read_bytes()) for i in (0, 1)]
        for profile in profiles:
            self.assertFalse(validate_profile(profile))
        for i, profile in enumerate(profiles):
            self.assertEqual(profile["scenarios"][0]["bindings"][1]["selector"]["index"], i)
            profile.pop("profile_id")
        profiles[1]["scenarios"][0]["bindings"][1]["selector"]["index"] = 0
        self.assertEqual(*profiles)


@unittest.skipUnless(GO, "Requires the offline Go toolchain and module dependencies")
class YAMLShapeRegistryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory()
        cls.output = RECORD or Path(cls.temporary.name)
        cls.output.mkdir(parents=True, exist_ok=True)
        cls.commands = []
        cls.results = []
        cls.reports = {}
        write(cls.output / "declared-expectations.json", EXPECTATIONS)

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def run_case(self, name, project=None, expected=None):
        if name in self.reports:
            return self.reports[name]
        case = CASES.get(name, CASES["raw"])
        destination = self.output / name
        destination.mkdir(exist_ok=True)
        app = project or FIXTURE / "app"
        store = FIXTURE / f"profiles/arg{case['argument_index']}"
        profile = store / "fixture/1.json"
        original = {str(p): sha(p) for p in app.rglob("*") if p.is_file()}
        command = [sys.executable, "-m", "postsca", "analyze", "--analysis-mode", "registry",
                   "--sca-format", "cyclonedx-json", "--sca", str(ROOT / "tests/fixtures/sca-evidence/trivy-yaml-http.cdx.json"),
                   "--profiles", str(store), "--project", str(app), "--go", str(GO),
                   "--out", str(destination / "analysis.json")]
        if case["mode"] != "raw":
            command += ["--tags", case["mode"]]
        command += ["--cache", os.environ.get("POSTSCA_TEST_LOCAL_CACHE", str(ROOT / ".postsca-cache"))]
        result = subprocess.run(command, cwd=ROOT, capture_output=True, timeout=300)
        (destination / "stdout.log").write_bytes(result.stdout)
        (destination / "stderr.log").write_bytes(result.stderr)
        record = {"command": command, "cwd": str(ROOT), "exit_code": result.returncode}
        write(destination / "command.json", record)
        self.commands.append(record)
        write(self.output / "commands.json", self.commands)
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8", errors="replace"))
        report = json.loads((destination / "analysis.json").read_bytes())
        analysis = report["analysis"]
        finding, = [r for r in analysis["findings"] if r["profile"]["status"] == "selected"]
        scenario, = finding["scenarios"]
        checks = {r["condition_id"]: r for r in scenario["condition_results"]}
        self.assertEqual(analysis["technical_result"]["status"], "COMPLETE")
        self.assertEqual(finding["profile"]["sha256"], sha(profile))
        # Only raw has all three supported positive conditions. Bounds leave
        # unrestricted control unknown, and the known suffix changes choose.
        self.assertEqual(finding["cve_result"]["verdict"], "EXPLOITATION_POSSIBLE" if name == "raw" else "UNKNOWN")
        expected_called = "UNKNOWN" if name == "unknown-transform" else "TRUE"
        self.assertEqual(checks["called"]["value"], expected_called, checks["called"]["basis"])
        shape = checks["shape"]
        self.assertEqual(shape["value"], expected or case["shape"], shape["basis"])
        self.assertEqual(shape["selected_handler"], "data_property.parser_class")
        self.assertTrue(shape["basis"]["reason"].strip())
        self.assertEqual({str(p): sha(p) for p in app.rglob("*") if p.is_file()}, original)
        self.assertEqual(len({row["request_id"] for row in checks.values()}), 3)
        for row in checks.values():
            self.assertEqual(row["request_id"], row["request"]["request_id"])
            self.assertEqual(row["snapshot_id"], analysis["snapshot_id"])
            validate_response({key: row[key] for key in ("protocol_version", "request_id", "snapshot_id", "status", "basis")}, row["request"])
            for point in row["basis"].get("evidence", []):
                source = Path(point["file"])
                self.assertEqual(sha(source), point["sha256"])
                lines = source.read_bytes().splitlines()
                self.assertIn(point["line"], range(1, len(lines) + 1))
                self.assertIn(point["column"], range(1, len(lines[point["line"] - 1]) + 2))
        proof = shape["basis"].get("parser_class")
        if shape["value"] != "UNKNOWN":
            self.assertIsNotNone(proof)
        if proof:
            self.assertEqual(proof["model_id"], "yaml.scanner.simple_key_flow/1")
            self.assertEqual(proof["model_sha256"], sha(MODEL))
            self.assertEqual((proof["feature"], proof["class_id"], proof["interpretation"]),
                             ("yaml.input", "yaml.scanner_pathological_nesting", "feasible"))
            self.assertEqual(proof["argument_index"], case["argument_index"])
            self.assertEqual(proof["path_id"], checks["called"]["basis"]["http_path"]["path_id"])
            for source in proof["model_sources"]:
                self.assertEqual(sha(ROOT / source["path"]), source["sha256"])
            for ref in [proof["target_evidence"], proof["argument_evidence"], *proof["chain_evidence"]]:
                self.assertIn(ref, range(len(shape["basis"]["evidence"])))
            if shape["value"] == "TRUE":
                witness = proof["witness"]
                self.assertEqual((witness["byte_length"], witness["sha256"]),
                                 (1020153, "f7c2360761f2b1b5b21152f1d0e068048898a3b46efd14741379d55a50374100"))
                suffix = base64.b64decode(proof["domain"].get("suffix_base64", ""))
                self.assertEqual(witness["source_byte_length"] + len(suffix), witness["byte_length"])
                if "max_bytes" in proof["domain"]:
                    self.assertLessEqual(witness["source_byte_length"], proof["domain"]["max_bytes"])
        for fact in scenario["fact_ledger"]["facts"]:
            self.assertEqual(resolve_pointer(report, fact["result_ref"])["request_id"], fact["request_id"])
            self.assertEqual(fact["value"], checks[fact["condition_id"]]["value"])
        joints = scenario["fact_ledger"]["joint_observations"]
        if name == "raw":
            observation, = joints
            self.assertEqual(observation["value"], "TRUE")
            proof = resolve_pointer(report, observation["basis_ref"])["http_joint"]
            self.assertEqual(proof["outcome_code"], "witness_valid")
            self.assertEqual(proof["common_witness"]["sha256"], shape["basis"]["parser_class"]["witness"]["sha256"])
            self.assertEqual(len(observation["fact_ids"]), 3)
        else:
            self.assertFalse(joints)
        session, = [row for row in analysis["commands"] if "--session" in row["command"]]
        self.assertEqual(sum(event["event"] == "project_load" for event in session["events"]), 1)
        self.results.append({"case": name, "expected": expected or case["shape"], "shape": shape["value"],
                             "called": checks["called"]["value"], "controlled": checks["controlled"]["value"],
                             "cve": finding["cve_result"]["verdict"], "basis": shape["basis"]["reason"],
                             "report": f"{name}/analysis.json"})
        write(self.output / "results.json", self.results)
        self.reports[name] = report, checks
        return report, checks

    def test_positive_witness_and_proven_safe_subsets(self):
        for name in ("raw", "sufficient-bound", "suffix-newline", "literal", "one-byte-bound"):
            with self.subTest(case=name):
                self.run_case(name)

    def test_failed_witness_search_does_not_prove_nonmembership(self):
        for name in ("below-witness-bound", "suffix-not-witness", "unknown-transform"):
            with self.subTest(case=name):
                self.run_case(name)

    def test_profile_argument_changes_only_the_checked_argument(self):
        original, first = self.run_case("raw")
        other, second = self.run_case("other-argument")
        self.assertEqual(original["analysis"]["build"], other["analysis"]["build"])
        self.assertEqual(first["shape"]["value"], "TRUE")
        self.assertEqual(second["shape"]["value"], "UNKNOWN")

    def test_local_replacement_is_outside_the_reviewed_parser_model(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = self.output / "replacement-input" if RECORD else Path(tmp)
            base.mkdir(parents=True, exist_ok=True)
            app = base / "app"
            shutil.copytree(FIXTURE / "app", app)
            dep = base / "yaml"
            cache = Path(os.environ.get("POSTSCA_TEST_LOCAL_CACHE", ROOT / ".postsca-cache"))
            shutil.copytree(cache / "mod/gopkg.in/yaml.v2@v2.2.7", dep)
            with (app / "go.mod").open("a", encoding="utf-8") as stream:
                stream.write("\nreplace gopkg.in/yaml.v2 => ../yaml\n")
            _, checks = self.run_case("local-replacement", app, "UNKNOWN")
            self.assertRegex(checks["shape"]["basis"]["reason"].lower(), "replacement|replace")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--record", type=Path)
    args, extra = parser.parse_known_args()
    RECORD = args.record.resolve() if args.record else None
    unittest.main(argv=[sys.argv[0], *extra])
