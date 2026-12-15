"""Real CLI checks of actual membership and feasible string-class domains."""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from postsca.analysis_protocol import ProtocolError
from postsca.profile_validation import validate_profile
from postsca.wire_protocol import validate_response
from tests.test_operation_contract import GO, ROOT
from tests.test_prepare import resolve_pointer


FIXTURE = ROOT / "tests/fixtures/shape-registry"
EXPECTATIONS = json.loads((FIXTURE / "expectations.json").read_bytes())
CASES = {row["name"]: row for row in EXPECTATIONS["cases"]}
# Both checks select one served invocation. A concrete literal or feasible
# admitted JSON value is now a sufficient common witness; applicability of this
# main-module fixture remains UNKNOWN independently of joint feasibility.
JOINT_TRUE = {"literal-valid-actual", "literal-valid-feasible", "raw-feasible", "permissive-bound-feasible"}
RECORD = None


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


class ShapeProfilesTests(unittest.TestCase):
    def test_profiles_preserve_actual_and_feasible_as_distinct_requests(self):
        for path in (FIXTURE / "profiles").glob("*/fixture/1.json"):
            with self.subTest(profile=path.parent.parent.name):
                errors = validate_profile(json.loads(path.read_bytes()))
                self.assertFalse(errors, errors)
        actual = json.loads((FIXTURE / "profiles/label-actual-0/fixture/1.json").read_bytes())
        feasible = json.loads((FIXTURE / "profiles/label-feasible-0/fixture/1.json").read_bytes())
        self.assertEqual(actual["scenarios"][0]["conditions"][1]["parameters"]["interpretation"], "actual")
        self.assertEqual(feasible["scenarios"][0]["conditions"][1]["parameters"]["interpretation"], "feasible")


@unittest.skipUnless(GO, "Requires Go 1.26.10 and the saved local dependencies")
class ShapeRegistryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory()
        cls.output = RECORD or Path(cls.temporary.name)
        cls.output.mkdir(parents=True, exist_ok=True)
        cls.runs = {}
        cls.commands = []
        write(cls.output / "declared-expectations.json", EXPECTATIONS)

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def record_command(self, destination, command, cwd, result):
        (destination / "stdout.log").write_bytes(result.stdout)
        (destination / "stderr.log").write_bytes(result.stderr)
        entry = {"command": command, "cwd": str(cwd), "exit_code": result.returncode}
        write(destination / "command.json", entry)
        self.commands.append(entry)
        write(self.output / "commands.json", self.commands)

    def analyze(self, api, case_name):
        key = api, case_name
        if key in self.runs:
            return self.runs[key]
        case = CASES[case_name]
        index = case["argument_index"]
        interpretation = case["interpretation"]
        byte = case["mode"] == "byte"
        profile_name = f"{api}-{interpretation}-{index}" + ("-byte" if byte else "")
        store = FIXTURE / "profiles" / profile_name
        profile_path = store / "fixture/1.json"
        app = FIXTURE / "app"
        before = {p: sha(p) for p in app.iterdir() if p.is_file()}
        profile_sha = sha(profile_path)
        destination = self.output / f"{api}-{case_name}"
        destination.mkdir()
        command = [sys.executable, "-m", "postsca", "analyze", "--analysis-mode", "registry",
                   "--sca-format", "cyclonedx-json", "--sca", str(FIXTURE / "input.cdx.json"),
                   "--profiles", str(store), "--project", str(app), "--go", str(GO),
                   "--out", str(destination / "analysis.json")]
        tags = (["pad"] if api == "pad" else []) + ([case["mode"]] if case["mode"] != "raw" else [])
        if tags:
            command += ["--tags", ",".join(tags)]
        if cache := os.environ.get("POSTSCA_TEST_LOCAL_CACHE"):
            command += ["--cache", cache]
        result = subprocess.run(command, cwd=ROOT, capture_output=True, timeout=300)
        self.record_command(destination, command, ROOT, result)
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8", errors="replace"))
        report = json.loads((destination / "analysis.json").read_bytes())
        analysis = report["analysis"]
        finding, = analysis["findings"]
        self.assertEqual(finding["profile"]["status"], "selected", finding["profile"])
        self.assertEqual(finding["profile"]["sha256"], profile_sha)
        self.assertEqual(sha(profile_path), profile_sha)
        self.assertEqual({p: sha(p) for p in app.iterdir() if p.is_file()}, before)
        self.assertEqual(analysis["technical_result"]["status"], "COMPLETE")
        expected_verdict = case.get("cve_verdict", EXPECTATIONS["default_cve_verdict"])
        self.assertEqual(finding["cve_result"]["verdict"], expected_verdict)
        scenario, = finding["scenarios"]
        checks = {r["condition_id"]: r for r in scenario["condition_results"]}
        self.assertEqual(set(checks), {"reachable", "shape"})
        shape = checks["shape"]
        self.assertEqual(shape["value"], case["shape"], shape["basis"])
        self.assertEqual(shape["selected_handler"], "data_property.local_value")
        self.assertTrue(shape["basis"]["reason"].strip())
        if case_name not in {"unknown-transform", "no-service", "unknown-branch"}:
            self.assertEqual(checks["reachable"]["value"], "TRUE", checks["reachable"]["basis"])
        self.assertEqual(len({r["request_id"] for r in checks.values()}), 2)
        expected_symbol = ("ByteLabel" if byte else "Label") if api == "label" else ("(BytePad).Stamp" if byte else "(Pad).Stamp")
        for row in checks.values():
            if case_name == "no-service" and row["condition_id"] == "reachable":
                self.assertEqual((row["value"], row["basis"]["code"]), ("FALSE", "complete_empty_call_search"))
                self.assertEqual(scenario["invariant_evaluation"]["decisive_conditions"], ["reachable"])
                search = scenario["instance_search"]
                self.assertEqual(row["basis"]["enumeration_request_id"], search["request"]["request_id"])
                self.assertEqual(row["snapshot_id"], analysis["snapshot_id"])
                validate_response(search["response"], search["request"])
                proof = resolve_pointer(report, row["basis"]["enumeration_ref"])
                self.assertEqual(proof, search["response"]["basis"]["instances"])
                self.assertTrue(proof["search_complete"] and proof["states_complete"])
                self.assertEqual(proof["instances"], [])
                continue
            request = row["request"]
            self.assertEqual(row["request_id"], request["request_id"])
            self.assertEqual(row["snapshot_id"], analysis["snapshot_id"])
            self.assertEqual(next(b["selector"]["names"] for b in request["bindings"] if b["id"] == "target"), [expected_symbol])
            response = {name: row[name] for name in ("protocol_version", "request_id", "snapshot_id", "status", "basis")}
            validate_response(response, request)
            for point in row["basis"].get("evidence", []):
                source = Path(point["file"])
                self.assertEqual(sha(source), point["sha256"])
                lines = source.read_bytes().splitlines()
                self.assertIn(point["line"], range(1, len(lines) + 1))
                self.assertIn(point["column"], range(1, len(lines[point["line"] - 1]) + 2))
        proof = shape["basis"].get("class_property")
        if case["shape"] != "UNKNOWN":
            self.assertIsNotNone(proof, shape["basis"])
        if proof:
            self.assertEqual(proof["model"], "class-domain/1")
            self.assertEqual(proof["class_id"], "json.array_of_strings")
            self.assertEqual(proof["interpretation"], interpretation)
            self.assertEqual(proof["argument_index"], index)
            self.assertTrue(proof["reason"].strip())
            self.assertIsInstance(proof["domain"], dict)
            self.assertIsInstance(proof["constraints"], list)
            self.assertIn(proof["target_evidence"], range(len(shape["basis"]["evidence"])))
            self.assertIn(proof["argument_evidence"], range(len(shape["basis"]["evidence"])))
            for ref in proof["chain_evidence"]:
                self.assertIn(ref, range(len(shape["basis"]["evidence"])))
            if interpretation == "feasible" and case["shape"] == "TRUE":
                witness = json.loads(proof["witness_value"])
                self.assertIsInstance(witness, list)
                self.assertTrue(all(isinstance(x, str) for x in witness))
                if proof["domain"]["kind"] == "singleton":
                    self.assertEqual(proof["witness_value"], proof["domain"]["value"])
                    self.assertNotIn("witness_source", proof)
                elif proof["domain"]["kind"] == "http_body":
                    source = proof["witness_source"]
                    self.assertIsInstance(source, str)
                    self.assertEqual(source + proof["domain"].get("suffix", ""), proof["witness_value"])
                    self.assertGreaterEqual(len(source.encode("utf-8")), proof["domain"].get("min_bytes", 0))
                    if "max_bytes" in proof["domain"]:
                        self.assertLessEqual(len(source.encode("utf-8")), proof["domain"]["max_bytes"])
            reachable_path = checks["reachable"]["basis"].get("http_path")
            if reachable_path:
                self.assertEqual(proof["path_id"], reachable_path["path_id"])
        for fact in scenario["fact_ledger"]["facts"]:
            resolve_pointer(report, fact["proof_ref"])
            if fact["condition_id"] == "shape":
                self.assertEqual(fact["value"], shape["value"])
                self.assertEqual(fact["request_id"], shape["request_id"])
        joint = scenario["fact_ledger"]["joint_observations"]
        self.assertEqual(any(c["joint_feasibility"] == "TRUE" for c in scenario["candidates"]), case_name in JOINT_TRUE)
        if case_name in JOINT_TRUE:
            self.assertTrue(joint)
            for observation in joint:
                joint_proof = resolve_pointer(report, observation["basis_ref"])["http_joint"]
                self.assertEqual(joint_proof["outcome_code"], "witness_valid")
                self.assertIsNotNone(joint_proof["common_witness"])
        if case["shape"] != "UNKNOWN":
            matches = [candidate for candidate in scenario["candidates"]
                       if candidate["facts"].get("shape", {}).get("request_id") == shape["request_id"]]
            self.assertTrue(matches, "Determinate class fact lost its candidate association")
            for candidate in matches:
                self.assertEqual(candidate["facts"]["shape"]["value"], shape["value"])
                self.assertEqual(resolve_pointer(report, candidate["facts"]["shape"]["proof_ref"]), proof)
        session, = [c for c in analysis["commands"] if "--session" in c["command"]]
        loads = [e for e in session["events"] if e["event"] == "project_load"]
        self.assertEqual(len(loads), 1)
        self.assertEqual(loads[0]["project_loads"], 1)
        self.runs[key] = report, checks
        summaries = []
        for (record_api, record_case), (record_report, record_checks) in self.runs.items():
            summaries.append({"api": record_api, "case": record_case,
                              "expected": CASES[record_case]["shape"],
                              "actual": record_checks["shape"]["value"],
                              "called": record_checks["reachable"]["value"],
                              "cve": record_report["analysis"]["findings"][0]["cve_result"]["verdict"],
                              "report": f"{record_api}-{record_case}/analysis.json"})
        write(self.output / "results.json", summaries)
        return report, checks

    def test_actual_and_feasible_known_literals_on_two_apis(self):
        for api in ("label", "pad"):
            for name in ("literal-valid-actual", "literal-valid-feasible", "literal-invalid-actual", "literal-invalid-feasible"):
                with self.subTest(api=api, case=name):
                    self.analyze(api, name)

    def test_http_domain_bounds_and_transformations(self):
        for api in ("label", "pad"):
            for name in ("raw-actual", "raw-feasible", "suffix-feasible", "short-bound-feasible", "permissive-bound-feasible"):
                with self.subTest(api=api, case=name):
                    self.analyze(api, name)

    def test_unknown_paths_and_byte_arguments_stay_unknown(self):
        for api in ("label", "pad"):
            for name in ("unknown-transform", "no-service", "unknown-branch", "byte-argument"):
                with self.subTest(api=api, case=name):
                    self.analyze(api, name)

    def test_only_profile_argument_switches_the_checked_value(self):
        for api in ("label", "pad"):
            with self.subTest(api=api):
                first, first_checks = self.analyze(api, "raw-feasible")
                other, other_checks = self.analyze(api, "neighbor-argument")
                self.assertEqual(first_checks["shape"]["value"], "TRUE")
                self.assertEqual(other_checks["shape"]["value"], "FALSE")
                self.assertEqual(first_checks["shape"]["basis"]["class_property"]["path_id"], other_checks["shape"]["basis"]["class_property"]["path_id"])
                self.assertEqual(first["analysis"]["build"], other["analysis"]["build"])

    def test_bounded_control_unknown_preserves_independent_shape_and_reachability(self):
        destination = self.output / "bounded-control"
        destination.mkdir()
        store = destination / "profiles"
        (store / "fixture").mkdir(parents=True)
        base = FIXTURE / "profiles/label-feasible-0"
        profile = json.loads((base / "fixture/1.json").read_bytes())
        index = json.loads((base / "index.json").read_bytes())
        profile["profile_id"] += ":bounded-control"
        index["active"][0]["profile_id"] = profile["profile_id"]
        scenario = profile["scenarios"][0]
        scenario["bindings"].append({"id": "actor", "kind": "principal",
                                     "selector": {"kind": "role", "role": "actor.untrusted"},
                                     "description": "Admitted client under the HTTP source model."})
        control = {"id": "controlled", "kind": "data_control",
                   "parameters": {"subject": "input", "actor": "actor", "extent": "choose", "at": "target"},
                   "support": copy.deepcopy(scenario["conditions"][0]["support"])}
        scenario["conditions"].insert(1, control)
        scenario["logic"] = {"all": [{"condition": name} for name in ("reachable", "controlled", "shape")]}
        write(store / "fixture/1.json", profile)
        write(store / "index.json", index)
        self.assertFalse(validate_profile(profile))
        write(destination / "expectations.json", {"declared_before_execution": True,
              "exit_code": 0, "technical_status": "COMPLETE", "reachable": "TRUE",
              "controlled": "UNKNOWN", "shape": "TRUE", "cve": "UNKNOWN"})
        command = [sys.executable, "-m", "postsca", "analyze", "--analysis-mode", "registry",
                   "--sca-format", "cyclonedx-json", "--sca", str(FIXTURE / "input.cdx.json"),
                   "--profiles", str(store), "--project", str(FIXTURE / "app"), "--tags", "large",
                   "--go", str(GO), "--out", str(destination / "analysis.json")]
        if cache := os.environ.get("POSTSCA_TEST_LOCAL_CACHE"):
            command += ["--cache", cache]
        result = subprocess.run(command, cwd=ROOT, capture_output=True, timeout=300)
        self.record_command(destination, command, ROOT, result)
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8", errors="replace"))
        report = json.loads((destination / "analysis.json").read_bytes())
        analysis = report["analysis"]
        self.assertEqual(analysis["technical_result"]["status"], "COMPLETE")
        finding, = analysis["findings"]
        self.assertEqual(finding["cve_result"]["verdict"], "UNKNOWN")
        scenario, = finding["scenarios"]
        checks = {row["condition_id"]: row for row in scenario["condition_results"]}
        self.assertEqual({key: row["value"] for key, row in checks.items()},
                         {"reachable": "TRUE", "controlled": "UNKNOWN", "shape": "TRUE"})
        self.assertEqual(checks["controlled"]["completion"], "completed")
        self.assertRegex(checks["controlled"]["basis"]["reason"].lower(), "restrict|constraint|bound|limit")
        self.assertTrue(checks["controlled"]["basis"]["evidence"])
        self.assertEqual(checks["shape"]["basis"]["class_property"]["domain"]["max_bytes"], 8)
        for row in checks.values():
            self.assertEqual(row["request_id"], row["request"]["request_id"])
            self.assertEqual(row["snapshot_id"], analysis["snapshot_id"])
            response = {key: row[key] for key in ("protocol_version", "request_id", "snapshot_id", "status", "basis")}
            validate_response(response, row["request"])
            for point in row["basis"]["evidence"]:
                self.assertEqual(sha(Path(point["file"])), point["sha256"])
        for candidate in scenario["candidates"]:
            self.assertNotEqual(candidate["joint_feasibility"], "TRUE")

    def test_forged_class_proofs_are_rejected(self):
        _, checks = self.analyze("label", "raw-feasible")
        row = checks["shape"]
        original = {name: row[name] for name in ("protocol_version", "request_id", "snapshot_id", "status", "basis")}
        edits = [lambda r: r["basis"]["class_property"].update(argument_index=1),
                 lambda r: r["basis"]["class_property"].update(interpretation="actual"),
                 lambda r: r["basis"]["class_property"].update(class_id="not-registered"),
                 lambda r: r["basis"]["class_property"].update(target_evidence=99999),
                 lambda r: r["basis"]["class_property"].update(witness_value="not JSON"),
                 lambda r: r.update(snapshot_id="other-snapshot")]
        for edit in edits:
            with self.subTest(edit=edit):
                forged = copy.deepcopy(original)
                edit(forged)
                with self.assertRaises(ProtocolError):
                    validate_response(forged, row["request"])

    def test_native_ordinary_requests_confirm_concrete_values_only(self):
        for api in ("label", "pad"):
            for mode in ("raw", "literalvalid", "suffix", "small", "large"):
                with self.subTest(api=api, mode=mode):
                    destination = self.output / f"native-{api}-{mode}"
                    destination.mkdir()
                    command = [str(GO), "test", "-count=1", "-v"]
                    tags = (["pad"] if api == "pad" else []) + ([mode] if mode != "raw" else [])
                    if tags:
                        command += ["-tags", ",".join(tags)]
                    result = subprocess.run(command, cwd=FIXTURE / "app", capture_output=True, timeout=180)
                    self.record_command(destination, command, FIXTURE / "app", result)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn(b"PASS", result.stdout)
                    self.assertIn(b"input=", result.stdout)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--record", type=Path)
    args, extra = parser.parse_known_args()
    RECORD = args.record.resolve() if args.record else None
    unittest.main(argv=[sys.argv[0], *extra])
