"""Regression checks for snapshot-bound case selection and partial joint exchanges."""
import json
from pathlib import Path
import unittest
from unittest.mock import Mock

from postsca.engine import evaluate_cve
from postsca.go_runner import GoError
from postsca.planner import check_scenario


PROFILE = Path(__file__).parent / "fixtures/stage2-methods/profiles/presence/1.json"


class JointPlannerTests(unittest.TestCase):
    def setUp(self):
        self.profile = json.loads(PROFILE.read_bytes())
        self.profile.update(schema_version="0.4.0", **{"$schema": "urn:vkr:cve-profile:schema:0.4.0"})
        self.scenario = self.profile["scenarios"][0]
        self.scenario["bindings"] = self.scenario["bindings"][:2]
        self.scenario["conditions"] = self.scenario["conditions"][:2]
        self.scenario["logic"]["all"] = self.scenario["logic"]["all"][:2]
        self.receivers = []
        for name in ("target", "address"):
            identifier = name + "_receiver"
            self.scenario["bindings"].append({"id": identifier, "kind": "object",
                "description": "Receiver of the observed method call",
                "selector": {"kind": "receiver", "of": name}})
            self.receivers.append(identifier)
        self.scenario["constraints"] = [{"kind": "same_instance", "bindings": self.receivers}]
        self.session = Mock(snapshot_id="test-snapshot", executable_operations=(), source_review=None,
            project_ref={"directory": ".", "package": ".", "tags": []},
            joint_capabilities={"local_receiver_pair"}, capabilities=[
                {"handler_id": "operation.present", "kind": "operation", "state": "present",
                 "binding": {"symbol": {"form": form}}}
                for form in ("go_value_method", "go_pointer_method")])
        self.lines = {"target_present": [4], "address_present": [8]}
        self.answers = iter(["TRUE"])
        self.session.check_request.side_effect = self.observe

    def observe(self, request):
        header = {k: request[k] for k in ("protocol_version", "request_id", "snapshot_id")}
        if request["query"] == "joint_feasibility":
            status = next(self.answers)
            if isinstance(status, Exception):
                raise status
            return {**header, "status": status, "basis": {
                "code": "joint_checked", "reason": "Result for these two cases", "evidence": []}}
        evidence = [{"file": "main.go", "line": line, "column": 8, "sha256": "a" * 64,
                     "function": "main.main", "detail": "Typed direct method call"}
                    for line in self.lines[request["condition"]["id"]]]
        return {**header, "status": "TRUE", "basis": {
            "code": "typed_call_present", "reason": "Observed method calls", "evidence": evidence}}

    def run_scenario(self, state=None):
        return check_scenario(self.profile, 0, 0, {"path": str(PROFILE)}, "TRUE", self.session, state=state)

    def test_source_cases_and_identity_constraint_survive_actual_request(self):
        result = self.run_scenario()
        candidate, = result["candidates"]
        check, = result["joint_checks"]
        request = check["request"]
        self.assertEqual(candidate["joint_request_id"], request["request_id"])
        self.assertEqual(check["response"]["snapshot_id"], request["snapshot_id"])
        refs = []
        for row in result["condition_results"]:
            case, = row["cases"]
            refs.append(case["case_ref"])
            self.assertEqual(case["case_ref"], f"{request['snapshot_id']}/{row['request_id']}/call/0")
            self.assertEqual(case["evidence_pointer"], "/basis/evidence/0")
            self.assertEqual(candidate["facts"][row["condition_id"]]["case_ref"], case["case_ref"])
        self.assertEqual((request["cases"], candidate["case_refs"]), (refs, refs))
        self.assertEqual(request["bindings"], dict.fromkeys(self.receivers, "shared_receiver"))
        self.assertEqual(request["constraints"], [{"kind": "same_path", "cases": refs},
                                                  {"kind": "same_instance", "bindings": self.receivers}])
        self.assertEqual(candidate["verdict"], "EXPLOITATION_POSSIBLE")

    def test_rejected_pair_does_not_exclude_scenario_or_cve(self):
        self.answers = iter(["FALSE"])
        result = self.run_scenario()
        candidate, = result["candidates"]
        self.assertEqual((candidate["logic"], candidate["reason_code"]), ("TRUE", "joint_infeasible"))
        self.assertEqual(result["verdict"], "UNKNOWN")
        self.assertEqual(evaluate_cve([result], version_applicability="TRUE")["verdict"], "UNKNOWN")

    def test_shared_operation_requires_same_call_site(self):
        self.scenario["constraints"] = []
        self.scenario["conditions"][1]["parameters"]["subject"] = "target"
        different = self.run_scenario()
        self.assertEqual(different["joint_checks"], [])
        self.assertEqual(different["verdict"], "UNKNOWN")
        self.lines["address_present"] = [4]
        same = self.run_scenario()
        check, = same["joint_checks"]
        self.assertEqual(check["request"]["bindings"], {"target": "target"})
        self.assertEqual(same["verdict"], "EXPLOITATION_POSSIBLE")

    def test_disjunction_does_not_supply_a_mandatory_pair(self):
        self.scenario["logic"] = {"any": self.scenario["logic"]["all"]}
        result = self.run_scenario()
        self.assertEqual(self.session.check_request.call_count, 2)
        self.assertEqual(result["joint_diagnostic"]["code"], "unsupported")
        self.assertEqual(result["verdict"], "UNKNOWN")

    def test_old_helper_has_no_joint_capability(self):
        self.session.joint_capabilities = frozenset()
        result = self.run_scenario()
        self.assertEqual(self.session.check_request.call_count, 2)
        self.assertEqual(result["joint_diagnostic"]["code"], "unsupported")
        self.assertEqual(result["verdict"], "UNKNOWN")

    def test_eof_during_second_pair_preserves_completed_exchange_and_condition_evidence(self):
        self.lines["address_present"].append(9)
        self.answers = iter(["TRUE", GoError("EOF during joint check")])
        state = {}
        with self.assertRaisesRegex(GoError, "EOF"):
            self.run_scenario(state)
        first, second = state["joint_checks"]
        self.assertEqual((first["response"]["status"], first["completion"]), ("TRUE", "completed"))
        self.assertIsNone(second["response"])
        self.assertEqual((second["completion"], second["diagnostic"]["code"]), ("interrupted", "check_interrupted"))
        self.assertEqual([c["joint_feasibility"] for c in state["candidates"]], ["TRUE", "UNKNOWN"])
        self.assertEqual([len(r["basis"]["evidence"]) for r in state["condition_results"]], [1, 2])
        self.assertEqual(state["verdict"], "EXPLOITATION_POSSIBLE")

    def test_hypothetical_condition_does_not_supply_a_case(self):
        self.scenario["conditions"][1]["support"]["basis"] = "hypothesis"
        result = self.run_scenario()
        self.assertEqual(self.session.check_request.call_count, 2)
        self.assertEqual(result["condition_results"][1]["cases"], [])
        self.assertEqual(result["verdict"], "UNKNOWN")
