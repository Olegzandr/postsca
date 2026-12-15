"""Finite HTTP call enumeration through the real registry CLI, on two APIs."""
import argparse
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

FIXTURE = ROOT / "tests/fixtures/http-instances"
EXPECTED = json.loads((FIXTURE / "expectations.json").read_bytes())
RECORD = None


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def save(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def check_points(test, value):
    if isinstance(value, dict):
        if {"file", "line", "column", "sha256"}.issubset(value):
            raw = Path(value["file"]).read_bytes()
            test.assertEqual(hashlib.sha256(raw).hexdigest(), value["sha256"])
            lines = raw.splitlines()
            test.assertTrue(0 < value["line"] <= len(lines))
            test.assertTrue(0 < value["column"] <= len(lines[value["line"] - 1]) + 1)
        for child in value.values():
            check_points(test, child)
    elif isinstance(value, list):
        for child in value:
            check_points(test, child)


class HTTPInstanceFixtureTests(unittest.TestCase):
    def test_generator_reproduces_checked_in_files(self):
        expected = [FIXTURE / name for name in ("app/go.mod", "app/go.sum", "input.cdx.json", "expectations.json")]
        expected.extend((FIXTURE / "profiles").rglob("*.json"))
        expected.extend((FIXTURE / "app").glob("mode_*.go"))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shutil.copytree(FIXTURE.parent / "http-joint", root / "http-joint")
            output = root / FIXTURE.name
            output.mkdir()
            script = shutil.copyfile(FIXTURE / "build-fixtures.py", output / "build-fixtures.py")
            subprocess.run([sys.executable, str(script)], cwd=root, check=True)
            generated = {p.relative_to(output) for p in output.rglob("*") if p.is_file() and p != script}
            self.assertEqual(generated, {p.relative_to(FIXTURE) for p in expected})
            for name in sorted(generated):
                with self.subTest(path=name):
                    self.assertEqual(sha(output / name), sha(FIXTURE / name))

    def test_profiles_reuse_existing_schema_and_dependency_bytes(self):
        for path in (FIXTURE / "profiles").rglob("1.json"):
            with self.subTest(path=str(path)):
                self.assertEqual(validate_profile(json.loads(path.read_bytes())), [])
        for name in ("go.mod", "go.sum"):
            self.assertEqual((FIXTURE / "app" / name).read_bytes(),
                             (FIXTURE.parent / "http-joint/app" / name).read_bytes())


@unittest.skipUnless(GO, "Requires pinned local Go and offline module proxy")
class HTTPInstanceCLITests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.output = RECORD or Path(cls.tmp.name)
        cls.output.mkdir(parents=True, exist_ok=True)
        cls.results = {}

    @classmethod
    def tearDownClass(cls):
        rows = [{k: v for k, v in item.items() if k not in ("report", "scenario", "finding", "search", "instances", "by_instance")}
                for _, item in sorted(cls.results.items())]
        save(cls.output / "results.json", rows)
        cls.tmp.cleanup()

    def analyze(self, api, mode="first_negative", limit=None):
        key = f"{api}-{mode}" + (f"-limit-{limit}" if limit else "")
        if key in self.results:
            return self.results[key]
        out = self.output / key
        out.mkdir(parents=True)
        variant = "mixed-arguments" if mode == "incompatible" else "ordinary"
        store = FIXTURE / f"profiles/{api}-{variant}"
        app = FIXTURE / "app"
        before = {p.relative_to(FIXTURE).as_posix(): sha(p) for base in (app, store) for p in base.rglob("*") if p.is_file()}
        command = [sys.executable, "-m", "postsca", "analyze", "--analysis-mode", "registry",
                   "--sca-format", "cyclonedx-json", "--sca", str(FIXTURE / "input.cdx.json"),
                   "--profiles", str(store), "--project", str(app), "--go", str(GO), "--out", str(out / "analysis.json")]
        tags = (["pad"] if api == "pad" else []) + ([mode] if mode != "first_negative" else [])
        if tags:
            command += ["--tags", ",".join(tags)]
        if limit is not None:
            command += ["--max-call-instances", str(limit)]
        if cache := os.environ.get("POSTSCA_TEST_LOCAL_CACHE"):
            command += ["--cache", cache]
        result = subprocess.run(command, cwd=ROOT, capture_output=True, timeout=300)
        (out / "stdout.log").write_bytes(result.stdout)
        (out / "stderr.log").write_bytes(result.stderr)
        save(out / "command.json", {"argv": command, "cwd": str(ROOT), "exit_code": result.returncode})
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        report = json.loads((out / "analysis.json").read_bytes())
        analysis = report["analysis"]
        self.assertEqual(analysis["technical_result"]["status"], "COMPLETE")
        finding, = analysis["findings"]
        self.assertEqual(finding["profile"]["status"], "selected")
        self.assertEqual(finding["applicability"]["value"], "TRUE")
        scenario, = finding["scenarios"]
        search = scenario["instance_search"]
        validate_response(search["response"], search["request"])
        payload = search["response"]["basis"]["instances"]
        instances = payload["instances"]
        instance_refs = [i["instance_ref"] for i in instances]
        self.assertEqual(len(instance_refs), len(set(instance_refs)))
        by_instance = {ref: {} for ref in instance_refs}
        all_requests = set()
        rows = scenario["condition_results"]
        for row in rows:
            if not instances:
                self.assertNotIn("instance_ref", row)
                continue
            self.assertIn(row["instance_ref"], by_instance)
            self.assertEqual(row["instance_ref"], row["request"]["instance_ref"])
            self.assertEqual(row["request_id"], row["request"]["request_id"])
            self.assertEqual(row["snapshot_id"], analysis["snapshot_id"])
            self.assertNotIn(row["request_id"], all_requests)
            all_requests.add(row["request_id"])
            response = {k: row[k] for k in ("protocol_version", "request_id", "snapshot_id", "status", "basis")}
            validate_response(response, row["request"])
            by_instance[row["instance_ref"]][row["condition_id"]] = row
        for facts in by_instance.values():
            self.assertEqual(set(facts), {"reachable", "controlled", "shape"})
        for joint in scenario.get("joint_checks", []):
            validate_response(joint["response"], joint["request"])
            candidate, = [c for c in scenario["candidates"] if c["candidate_id"] == joint["candidate_id"]]
            self.assertIn(candidate["instance_ref"], by_instance)
            receipt_requests = {row["request_id"] for row in joint["response"]["basis"]["http_joint"]["cases"]}
            self.assertTrue(receipt_requests.issubset({r["request_id"] for r in by_instance[candidate["instance_ref"]].values()}))
        for fact in scenario["fact_ledger"]["facts"]:
            original = resolve_pointer(report, fact["result_ref"])
            self.assertEqual(fact["request_id"], original["request_id"])
            self.assertEqual(fact["snapshot_id"], analysis["snapshot_id"])
        check_points(self, payload)
        check_points(self, rows)
        check_points(self, scenario.get("joint_checks", []))
        session, = [r for r in analysis["commands"] if "--session" in r["command"]]
        self.assertEqual(sum(r["event"] == "project_load" for r in session["events"]), 1)
        after = {p.relative_to(FIXTURE).as_posix(): sha(p) for base in (app, store) for p in base.rglob("*") if p.is_file()}
        self.assertEqual(before, after)
        save(out / "source-sha256.json", before)
        item = {"name": key, "api": api, "mode": mode, "limit": limit,
                "instance_count": len(instances), "search_complete": payload["search_complete"],
                "states_complete": payload["states_complete"], "reasons": payload["reasons"],
                "values": [{key: row["value"] for key, row in by_instance[ref].items()} for ref in instance_refs],
                "joint": [j["response"]["status"] for j in scenario.get("joint_checks", [])],
                "cve": finding["cve_result"]["verdict"], "scenario_verdict": scenario["verdict"],
                "report_path": f"{key}/analysis.json", "report_sha256": sha(out / "analysis.json"),
                "exit_code": result.returncode, "report": report, "scenario": scenario, "finding": finding,
                "search": payload, "instances": instances, "by_instance": by_instance}
        self.results[key] = item
        return item

    def assert_expected(self, result, mode):
        expected = EXPECTED[mode]
        self.assertEqual(result["instance_count"], expected["instances"], result["reasons"])
        self.assertEqual(result["search_complete"], expected["complete"], result["reasons"])
        self.assertEqual(result["states_complete"], expected["complete"], result["reasons"])
        self.assertEqual(result["scenario_verdict"], expected["verdict"])
        self.assertEqual(result["cve"], expected["verdict"])
        if expected["complete"]:
            self.assertEqual(result["reasons"], [])
        else:
            self.assertTrue(result["reasons"])
        if "values" in expected:
            self.assertEqual([r["controlled"] for r in result["values"]], expected["values"])
        if expected["verdict"] == "EXPLOITATION_POSSIBLE":
            self.assertIn("TRUE", result["joint"])

    def test_first_negative_does_not_hide_later_positive(self):
        for api in ("label", "pad"):
            with self.subTest(api=api):
                result = self.analyze(api)
                self.assert_expected(result, "first_negative")
                self.assertEqual([r["shape"] for r in result["values"]], ["FALSE", "TRUE"])
                calls = [i["call"] for i in result["instances"]]
                self.assertNotEqual(calls[0], calls[1])

    def test_multiple_values_remain_separate(self):
        for api in ("label", "pad"):
            with self.subTest(api=api):
                result = self.analyze(api, "multiple")
                self.assert_expected(result, "multiple")
                self.assertEqual([r["shape"] for r in result["values"]], ["FALSE", "TRUE", "TRUE"])

    def test_one_wrapper_point_keeps_both_contexts(self):
        for api in ("label", "pad"):
            with self.subTest(api=api):
                result = self.analyze(api, "wrapper")
                self.assert_expected(result, "wrapper")
                one, two = result["instances"]
                self.assertEqual(one["call"], two["call"])
                self.assertNotEqual(one["seed"]["frames"], two["seed"]["frames"])

    def test_incompatible_facts_are_not_merged(self):
        for api in ("label", "pad"):
            with self.subTest(api=api):
                result = self.analyze(api, "incompatible")
                self.assert_expected(result, "incompatible")
                self.assertEqual([(r["controlled"], r["shape"]) for r in result["values"]], [("TRUE", "FALSE"), ("FALSE", "TRUE")])
                self.assertNotIn("TRUE", result["joint"])

    def test_exhaustive_absence_dead_code_and_unserved_callback(self):
        for api in ("label", "pad"):
            for mode in ("no_calls", "dead", "unserved"):
                with self.subTest(api=api, mode=mode):
                    result = self.analyze(api, mode)
                    self.assert_expected(result, mode)
                    scenario = result["scenario"]
                    self.assertEqual(scenario["reason_code"], "invariant_logic_false")
                    evaluation = scenario["invariant_evaluation"]
                    self.assertEqual(evaluation["decisive_conditions"], ["reachable"])
                    basis = resolve_pointer(result["report"], evaluation["facts"]["reachable"]["proof_ref"])
                    self.assertEqual(basis["code"], "complete_empty_call_search")
                    self.assertEqual(resolve_pointer(result["report"], basis["enumeration_ref"]), result["search"])

    def test_unknown_continuation_preserves_prior_facts(self):
        for api in ("label", "pad"):
            for mode in ("unknown_continuation", "positive_unknown"):
                with self.subTest(api=api, mode=mode):
                    result = self.analyze(api, mode)
                    self.assert_expected(result, mode)

    def test_limit_is_incomplete_instead_of_no_further_calls(self):
        for api in ("label", "pad"):
            with self.subTest(api=api):
                result = self.analyze(api, limit=1)
                self.assertEqual(result["instance_count"], 1)
                self.assertFalse(result["search_complete"])
                self.assertFalse(result["states_complete"])
                self.assertIn("limit", json.dumps(result["reasons"]).lower())
                self.assertEqual(result["cve"], "UNKNOWN")

    def test_separate_receiver_objects(self):
        result = self.analyze("pad", "two_objects")
        self.assert_expected(result, "two_objects")
        one, two = result["instances"]
        self.assertNotEqual(one["seed"]["receiver_id"], two["seed"]["receiver_id"])

    def test_served_routes_have_independent_request_sources(self):
        for api in ("label", "pad"):
            with self.subTest(api=api):
                result = self.analyze(api, "routes")
                self.assert_expected(result, "routes")
                seeds = [i["seed"] for i in result["instances"]]
                self.assertEqual(len({s["route"]["source_id"] for s in seeds}), 2)
                self.assertEqual(len({s["route"]["request_id"] for s in seeds}), 2)
                self.assertEqual(sum(r["controlled"] == "TRUE" for r in result["values"]), 2)
                self.assertEqual(result["joint"].count("TRUE"), 2)

    def test_local_calls_are_not_labeled_http_controlled(self):
        for api in ("label", "pad"):
            with self.subTest(api=api):
                result = self.analyze(api, "local")
                self.assert_expected(result, "local")
                self.assertEqual({i["scope"] for i in result["instances"]}, {"local_main"})
                self.assertTrue(all(i["seed"] is None for i in result["instances"]))
                self.assertTrue(all(r["reachable"] == "TRUE" and r["controlled"] == "UNKNOWN" for r in result["values"]))
                self.assertNotIn("TRUE", result["joint"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--record", type=Path)
    args, rest = parser.parse_known_args()
    RECORD = args.record
    unittest.main(argv=[sys.argv[0], *rest])
