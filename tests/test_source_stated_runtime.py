"""Source citations state prerequisites. Only checked project facts enter the verdict."""
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from postsca.analysis_protocol import ProtocolError
from postsca.engine import evaluate_scenario
from postsca.wire_protocol import validate_response
from tests.go_fixtures import load_local_module
from tests.test_operation_contract import GO, ROOT


STATEMENT = "The selected deployment handles an incoming request."
LEAF = {"condition": "deployment_requirement"}


def add_requirement(scenario, operator):
    support = deepcopy(scenario["support"])
    scenario["conditions"].append({"id": LEAF["condition"], "kind": "source_stated",
                                   "parameters": {"statement": STATEMENT}, "support": support})
    scenario["logic"] = {operator: [scenario["logic"], LEAF]}


class SourceStatedEngineTests(unittest.TestCase):
    def test_custom_runtime_cannot_turn_authoring_support_into_project_truth(self):
        for reported in ("TRUE", "FALSE"):
            for negated in (False, True):
                with self.subTest(reported=reported, negated=negated):
                    logic = {"not": LEAF} if negated else LEAF
                    scenario = {"id": "example", "logic": logic,
                                "conditions": [{"id": LEAF["condition"], "kind": "source_stated"}]}
                    facts = {LEAF["condition"]: {"value": reported, "proof_ref": "/profile/claim"}}
                    candidate = {"facts": facts, "joint_feasibility": "TRUE"}
                    result = evaluate_scenario(scenario, [candidate], observed_candidates=[candidate], applicability="TRUE",
                                               invariant_facts=facts, search_complete=True, states_complete=True)
                    self.assertEqual(result["verdict"], "UNKNOWN")
                    self.assertEqual(result["invariant_evaluation"]["logic"], "UNKNOWN")
                    for record in result["candidates"] + result["observed_candidates"]:
                        self.assertEqual(record["logic"], "UNKNOWN")
                        self.assertEqual(record["facts"][LEAF["condition"]]["value"], "UNKNOWN")
                    self.assertEqual(facts[LEAF["condition"]]["value"], reported)


@unittest.skipUnless(GO, "Go is required for source-stated CLI controls")
class SourceStatedCLITests(unittest.TestCase):
    def analyze(self, fixture, store, update):
        fixture = ROOT / "tests/fixtures" / fixture
        source_store = fixture / store
        index = json.loads((source_store / "index.json").read_bytes())
        relative = index["active"][0]["path"]
        profile = json.loads((source_store / relative).read_bytes())
        profile.update(schema_version="0.4.2", catalog_version="0.3.2",
                       **{"$schema": "urn:vkr:cve-profile:schema:0.4.2"})
        update(profile)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            selected = root / "profiles"
            (selected / relative).parent.mkdir(parents=True)
            (selected / "index.json").write_text(json.dumps(index), encoding="utf-8")
            (selected / relative).write_text(json.dumps(profile), encoding="utf-8")
            output = root / "analyzed.json"
            argv = [sys.executable, "-B", "-m", "postsca", "analyze", "--project", str(fixture / "app"),
                    "--profiles", str(selected), "--sca", str(fixture / "input.cdx.json"),
                    "--sca-format", "cyclonedx-json", "--go", str(GO), "--out", str(output)]
            result = subprocess.run(argv, cwd=ROOT, capture_output=True, timeout=240)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
            run = json.loads(output.read_bytes())
            self.assertEqual(run["analysis"]["technical_result"]["status"], "COMPLETE")
            row, = run["analysis"]["findings"]
            self.assertEqual(row["profile"]["status"], "selected", run["diagnostics"])
            self.assertEqual(row["applicability"]["value"], "TRUE")
            for definition, observed in zip(profile["scenarios"], row["scenarios"], strict=True):
                expected_refs = definition["conditions"][-1]["support"]["evidence"]
                statements = [r for r in observed["condition_results"] if r["condition_id"] == LEAF["condition"]]
                self.assertTrue(statements)
                for statement in statements:
                    self.assertEqual((statement["value"], statement["status"]), ("UNKNOWN", "UNKNOWN"))
                    self.assertEqual(statement["completion"], "not_dispatched")
                    self.assertIsNone(statement["selected_handler"])
                    self.assertNotIn("request", statement)
                    self.assertEqual(statement["basis"]["code"], "source_stated_unverified")
                    self.assertIn("нет автоматической проверки", statement["basis"]["reason"])
                    self.assertEqual(statement["basis"]["statement"], STATEMENT)
                    self.assertEqual(statement["basis"]["source_refs"], expected_refs)
                    self.assertEqual(statement["basis"]["evidence"], [])
            return row

    def test_conjunction_with_present_and_untraced_api(self):
        def update(profile):
            present, absent = profile["scenarios"]
            present["conditions"] = present["conditions"][:1]
            present["logic"] = {"condition": present["conditions"][0]["id"]}
            untraced = deepcopy(present)
            untraced["id"] = "present_without_trace"
            untraced["conditions"][0]["parameters"]["state"] = "executed"
            absent["conditions"][0]["parameters"]["state"] = "executed"
            profile["scenarios"] = [present, untraced, absent]
            for scenario in profile["scenarios"]:
                add_requirement(scenario, "all")

        row = self.analyze("planner-any", "profiles", update)
        present, untraced, absent = row["scenarios"]
        self.assertEqual((present["condition_results"][0]["value"], present["verdict"]), ("TRUE", "UNKNOWN"))
        possible = untraced["condition_results"][0]
        self.assertEqual((possible["value"], possible["basis"]["code"]), ("UNKNOWN", "trace_missing"))
        self.assertEqual(untraced["verdict"], "UNKNOWN")
        impossible = absent["condition_results"][0]
        self.assertEqual((impossible["value"], impossible["basis"]["code"]), ("FALSE", "declaring_package_absent"))
        self.assertEqual(absent["verdict"], "EXCLUDED")
        self.assertEqual(absent["invariant_evaluation"]["decisive_conditions"], [impossible["condition_id"]])
        fact, = [f for f in absent["fact_ledger"]["facts"] if f["condition_id"] == impossible["condition_id"]]
        self.assertEqual((fact["scope"]["kind"], fact["scope"]["site_count"]), ("all_applicable_calls", 0))
        self.assertNotIn("trace_scope", fact["scope"])
        self.assertEqual(row["cve_result"]["verdict"], "UNKNOWN")

        response = {k: impossible[k] for k in ("protocol_version", "request_id", "snapshot_id", "status", "basis")}
        validate_response(response, impossible["request"])
        for code in ("declaring_package_absent", "typed_call_absent"):
            with self.subTest(code=code), self.assertRaises(ProtocolError):
                bare = deepcopy(response)
                del bare["basis"]["call_coverage"]
                bare["basis"]["code"] = code
                validate_response(bare, impossible["request"])
        wrong_declaration = deepcopy(response)
        wrong_declaration["basis"]["evidence"][0]["function"] = "golang.org/x/sync/semaphore.NewWeighted"
        with self.assertRaises(ProtocolError):
            validate_response(wrong_declaration, impossible["request"])

    def test_complete_absence_of_required_call_excludes_finding(self):
        for state, code in (("present", "typed_call_absent"), ("reachable", "declaring_package_absent"),
                            ("executed", "declaring_package_absent")):
            with self.subTest(state=state):
                def update(profile):
                    absent = profile["scenarios"][1]
                    absent["conditions"][0]["parameters"]["state"] = state
                    profile["scenarios"] = [absent]
                    add_requirement(absent, "all")

                row = self.analyze("planner-any", "profiles", update)
                absent, = row["scenarios"]
                proof = absent["condition_results"][0]
                self.assertEqual((proof["value"], proof["basis"]["code"]), ("FALSE", code))
                self.assertTrue(proof["basis"]["call_coverage"]["calls_complete"])
                self.assertEqual((absent["verdict"], absent["reason_code"]), ("EXCLUDED", "invariant_logic_false"))
                self.assertEqual(row["cve_result"]["verdict"], "EXCLUDED")

    def test_optimized_instances_and_joint_alternatives_keep_independent_proofs(self):
        def update(profile):
            required, = profile["scenarios"]
            alternative = deepcopy(required)
            alternative["id"] = "alternative"
            profile["scenarios"].append(alternative)
            add_requirement(required, "all")
            add_requirement(alternative, "any")

        load_local_module(GO, ROOT / "tests/fixtures/http-joint/app", ROOT / ".postsca-cache")
        row = self.analyze("http-joint", "profiles/label-ordinary", update)
        required, alternative = row["scenarios"]
        for scenario in (required, alternative):
            self.assertEqual(scenario["instance_search"]["completion"], "completed")
            self.assertTrue(scenario["candidates"])
        self.assertEqual(required["verdict"], "UNKNOWN")
        self.assertEqual(alternative["verdict"], "EXPLOITATION_POSSIBLE")
        self.assertEqual(row["cve_result"]["verdict"], "EXPLOITATION_POSSIBLE")
