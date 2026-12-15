"""Real CLI checks of one conditional HTTP execution variant, on two APIs."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from postsca.profile_validation import validate_profile
from postsca.wire_protocol import validate_request, validate_response
from tests.test_operation_contract import GO, ROOT
from tests.test_prepare import resolve_pointer

FIXTURE = ROOT / "tests/fixtures/http-joint"
RECORD = None
EXPECTED = json.loads((FIXTURE / "expectations.json").read_bytes())


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def save(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


class HTTPJointFixtureTests(unittest.TestCase):
    def test_profiles_and_original_dependency_bytes(self):
        for path in sorted((FIXTURE / "profiles").glob("*/fixture/1.json")):
            with self.subTest(profile=str(path)):
                self.assertEqual(validate_profile(json.loads(path.read_bytes())), [])
        manifest = json.loads((FIXTURE / "dependency-manifest.json").read_bytes())
        for row in manifest["files"]:
            self.assertEqual(sha(ROOT / row["path"]), row["sha256"])
        for api in ("label", "pad"):
            before = json.loads((FIXTURE / f"profiles/{api}-ordinary/fixture/1.json").read_bytes())
            after = json.loads((FIXTURE / f"profiles/{api}-argument1/fixture/1.json").read_bytes())
            before.pop("profile_id"); after.pop("profile_id")
            after["scenarios"][0]["bindings"][1]["selector"]["index"] = 0
            self.assertEqual(before, after)


@unittest.skipUnless(GO, "Requires the pinned local Go toolchain and offline module proxy")
class HTTPJointRegistryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.output = RECORD or Path(cls.tmp.name)
        cls.output.mkdir(parents=True, exist_ok=True)
        cls.results = {}

    @classmethod
    def tearDownClass(cls):
        rows = [{k: v for k, v in result.items() if k not in ("report", "finding", "scenario", "checks")}
                for _, result in sorted(cls.results.items())]
        save(cls.output / "results.json", rows)
        cls.tmp.cleanup()

    def analyze(self, api, variant="ordinary", mode="raw"):
        key = f"{api}-{variant}-{mode}"
        if key in self.results:
            return self.results[key]
        out = self.output / key
        out.mkdir(parents=True)
        app = FIXTURE / "app"
        store = FIXTURE / f"profiles/{api}-{variant}"
        original = {p.relative_to(FIXTURE).as_posix(): sha(p) for parent in (app, store) for p in parent.rglob("*") if p.is_file()}
        command = [sys.executable, "-m", "postsca", "analyze", "--analysis-mode", "registry",
                   "--sca-format", "cyclonedx-json", "--sca", str(FIXTURE / "input.cdx.json"),
                   "--profiles", str(store), "--project", str(app), "--go", str(GO),
                   "--out", str(out / "analysis.json")]
        tags = (["pad"] if api == "pad" else []) + ([mode] if mode != "raw" else [])
        if tags:
            command += ["--tags", ",".join(tags)]
        if cache := os.environ.get("POSTSCA_TEST_LOCAL_CACHE"):
            command += ["--cache", cache]
        proc = subprocess.run(command, cwd=ROOT, capture_output=True, timeout=300)
        (out / "stdout.log").write_bytes(proc.stdout)
        (out / "stderr.log").write_bytes(proc.stderr)
        save(out / "command.json", {"argv": command, "cwd": str(ROOT), "exit_code": proc.returncode})
        self.assertEqual(proc.returncode, 0, proc.stderr.decode(errors="replace"))
        report = json.loads((out / "analysis.json").read_bytes())
        analysis = report["analysis"]
        self.assertEqual(analysis["technical_result"]["status"], "COMPLETE")
        finding, = analysis["findings"]
        self.assertEqual(finding["profile"]["status"], "selected", finding["profile"])
        self.assertEqual(finding["applicability"]["value"], "TRUE", finding["applicability"])
        scenario, = finding["scenarios"]
        checks = {r["condition_id"]: r for r in scenario["condition_results"]}
        for row in checks.values():
            self.assertEqual(row["request_id"], row["request"]["request_id"])
            self.assertEqual(row["snapshot_id"], analysis["snapshot_id"])
            response = {k: row[k] for k in ("protocol_version", "request_id", "snapshot_id", "status", "basis")}
            validate_response(response, row["request"])
            for point in row["basis"]["evidence"]:
                raw = Path(point["file"]).read_bytes()
                self.assertEqual(hashlib.sha256(raw).hexdigest(), point["sha256"])
                self.assertTrue(0 < point["line"] <= len(raw.splitlines()))
                self.assertTrue(0 < point["column"] <= len(raw.splitlines()[point["line"] - 1]) + 1)
        self.assertEqual(original, {p.relative_to(FIXTURE).as_posix(): sha(p) for parent in (app, store) for p in parent.rglob("*") if p.is_file()})
        save(out / "source-sha256.json", original)
        session, = [c for c in analysis["commands"] if "--session" in c["command"]]
        self.assertEqual(sum(e["event"] == "project_load" for e in session["events"]), 1)
        joint = scenario.get("joint_checks", [])
        wire_joint = [e for e in session["events"] if e.get("request", {}).get("query") == "joint_feasibility"]
        self.assertEqual([(e["request"], e["response"]) for e in wire_joint], [(j["request"], j["response"]) for j in joint])
        fact_ids = {f["fact_id"]: f for f in scenario["fact_ledger"]["facts"]}
        for item in joint:
            request, response = item["request"], item["response"]
            validate_request(request)
            validate_response(response, request)
            self.assertEqual(request["snapshot_id"], analysis["snapshot_id"])
            self.assertEqual((response["request_id"], response["snapshot_id"]), (request["request_id"], request["snapshot_id"]))
            self.assertTrue(request["cases"])
            proof = response["basis"].get("http_joint")
            if proof is not None:
                self.assertEqual(proof["case_refs"], request["cases"])
                self.assertEqual(proof["bindings"], request["bindings"])
                self.assertEqual(proof["constraints"], request["constraints"])
                by_request = {row["request_id"]: row for row in checks.values()}
                self.assertEqual([receipt["case_ref"] for receipt in proof["cases"]], request["cases"])
                for receipt in proof["cases"]:
                    original_row = by_request[receipt["request_id"]]
                    self.assertEqual(receipt["request"], original_row["request"])
                    self.assertEqual(receipt["response"], {k: original_row[k] for k in ("protocol_version", "request_id", "snapshot_id", "status", "basis")})
                if response["status"] == "TRUE":
                    witness = proof["common_witness"]
                    raw_witness = base64.b64decode(witness["value_base64"], validate=True)
                    self.assertEqual(len(raw_witness), witness["byte_length"])
                    self.assertEqual(hashlib.sha256(raw_witness).hexdigest(), witness["sha256"])
                    value = json.loads(raw_witness)
                    self.assertIsInstance(value, list)
                    self.assertTrue(all(isinstance(v, str) for v in value))
        for observation in scenario["fact_ledger"]["joint_observations"]:
            referenced = resolve_pointer(report, observation["check_ref"])
            self.assertEqual(observation["case_refs"], referenced["request"]["cases"])
            self.assertEqual(observation["value"], referenced["response"]["status"])
            for fact_id in observation.get("fact_ids", []):
                self.assertEqual(fact_ids[fact_id]["snapshot_id"], analysis["snapshot_id"])
        values = [j["response"]["status"] for j in joint]
        result = {"name": key, "api": api, "variant": variant, "mode": mode,
                  "conditions": {k: r["value"] for k, r in checks.items()}, "joint": values or ["UNKNOWN"],
                  "cve": finding["cve_result"]["verdict"], "report_path": f"{key}/analysis.json",
                  "report_sha256": sha(out / "analysis.json"), "exit_code": proc.returncode,
                  "report": report, "finding": finding, "scenario": scenario, "checks": checks}
        self.results[key] = result
        return result

    def test_two_apis_and_profile_selected_argument(self):
        for api in ("label", "pad"):
            for variant in ("ordinary", "argument1"):
                with self.subTest(api=api, variant=variant):
                    result = self.analyze(api, variant)
                    self.assertEqual(result["conditions"], dict.fromkeys(("reachable", "controlled", "shape"), "TRUE"))
                    self.assertIn("TRUE", result["joint"])
                    self.assertEqual(result["cve"], "EXPLOITATION_POSSIBLE")
                    expected_index = int(variant == "argument1")
                    proof = result["checks"]["shape"]["basis"]["class_property"]
                    self.assertEqual(proof["argument_index"], expected_index)

    def test_different_arguments_do_not_form_one_value(self):
        for api in ("label", "pad"):
            with self.subTest(api=api):
                result = self.analyze(api, "mixed-arguments")
                self.assertEqual(set(result["conditions"].values()), {"TRUE"})
                self.assertEqual(result["joint"], ["FALSE"])
                self.assertEqual(result["cve"], "UNKNOWN")

    def test_any_order_and_not_unknown(self):
        for api in ("label", "pad"):
            for variant in ("any-first", "any-last", "not-unknown"):
                with self.subTest(api=api, variant=variant):
                    result = self.analyze(api, variant)
                    self.assertEqual(result["conditions"]["unobserved_actual"], "UNKNOWN")
                    self.assertEqual(result["cve"], "UNKNOWN" if variant == "not-unknown" else "EXPLOITATION_POSSIBLE")
                    if variant != "not-unknown":
                        self.assertIn("TRUE", result["joint"])

    def test_two_feasible_conditions_share_one_witness(self):
        for api in ("label", "pad"):
            with self.subTest(api=api):
                result = self.analyze(api, "two-feasible")
                self.assertEqual(set(result["conditions"].values()), {"TRUE"})
                self.assertIn("TRUE", result["joint"])
                self.assertEqual(result["cve"], "EXPLOITATION_POSSIBLE")

    def test_actual_and_insufficient_information_remain_unknown(self):
        for api in ("label", "pad"):
            for variant, mode in (("actual", "raw"), ("ordinary", "unknown"), ("ordinary", "limited")):
                with self.subTest(api=api, variant=variant, mode=mode):
                    result = self.analyze(api, variant, mode)
                    self.assertEqual(result["cve"], "UNKNOWN")
                    self.assertNotIn("TRUE", result["joint"])
                    if variant == "actual":
                        self.assertEqual(result["conditions"]["shape"], "UNKNOWN")
                    elif mode == "limited":
                        self.assertEqual(result["conditions"]["shape"], "TRUE")
                        self.assertEqual(result["conditions"]["controlled"], "UNKNOWN")

    def test_individual_false_does_not_claim_joint_false_or_complete_exclusion(self):
        for api in ("label", "pad"):
            with self.subTest(api=api):
                result = self.analyze(api, mode="literal")
                self.assertEqual(result["conditions"], {"reachable": "TRUE", "controlled": "FALSE", "shape": "FALSE"})
                self.assertNotIn("FALSE", result["joint"])
                self.assertEqual(result["cve"], "UNKNOWN")

    def test_unestablished_exclusive_branches_do_not_create_joint_witness(self):
        for api in ("label", "pad"):
            with self.subTest(api=api):
                result = self.analyze(api, mode="branch")
                self.assertEqual(result["conditions"], dict.fromkeys(("reachable", "controlled", "shape"), "UNKNOWN"))
                self.assertEqual(result["joint"], ["UNKNOWN"])
                self.assertEqual(result["cve"], "UNKNOWN")
                self.assertTrue(all(row["basis"]["reason"].strip() for row in result["checks"].values()))

    def test_second_read_does_not_reuse_the_first_source_value(self):
        for api in ("label", "pad"):
            with self.subTest(api=api):
                first = self.analyze(api, "ordinary", "exhausted")
                second = self.analyze(api, "argument1", "exhausted")
                self.assertEqual(first["conditions"], dict.fromkeys(("reachable", "controlled", "shape"), "TRUE"))
                self.assertIn("TRUE", first["joint"])
                self.assertEqual(first["cve"], "EXPLOITATION_POSSIBLE")
                self.assertEqual(second["conditions"], {"reachable": "TRUE", "controlled": "FALSE", "shape": "FALSE"})
                self.assertEqual(second["joint"], ["UNKNOWN"])
                self.assertEqual(second["cve"], "UNKNOWN")
                self.assertEqual(second["checks"]["shape"]["basis"]["class_property"]["domain"],
                                 {"kind": "singleton", "complete": True, "value": ""})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--record", type=Path)
    args, extra = parser.parse_known_args()
    RECORD = args.record.resolve() if args.record else None
    unittest.main(argv=[sys.argv[0], *extra])
