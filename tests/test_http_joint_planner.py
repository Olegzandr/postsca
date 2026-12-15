"""Planner selection tests; the separate protocol/session suites validate proofs."""
from copy import deepcopy
import unittest
from unittest.mock import Mock

from postsca.engine import evaluate_scenario
from postsca.go_runner import GoError
from postsca.http_joint_planner import check_http_joint, positive_alternatives
from postsca.scoped_facts import build_fact_ledger
from postsca.observed_candidates import link_candidate_facts


def row(name, kind, value="TRUE"):
    params = {"subject": "call", "state": "reachable"} if kind == "operation" else {"at": "call", "subject": "input"}
    condition = {"id": name, "kind": kind, "parameters": params}
    case = {"model": "http-admitted-joint/1", "case_ref": "snapshot/" + name + "/http/0",
            "request_id": name, "snapshot_id": "snapshot", "kind": kind, "seed": {"test": True}}
    point = {"file": "main.go", "sha256": "a" * 64, "line": 6, "column": 4}
    basis = {"code": "reachable_call_chain" if kind == "operation" else "http_argument_identity",
             "reason": "Planner fixture", "evidence": [point], "http_case": case,
             "http_path": {"target_evidence": 0, "path_id": "path"}}
    if kind == "data_property":
        basis.update(code="class_property_known", class_property={"target_evidence": 0, "argument_evidence": 0,
                     "path_id": "path", "scope": "admitted_request", "interpretation": "feasible"})
    return {"condition_id": name, "request_id": name, "snapshot_id": "snapshot", "value": value,
            "status": value, "completion": "completed", "operation_binding": "call", "basis": basis,
            "request": {"request_id": name, "snapshot_id": "snapshot", "condition": condition}}


class HTTPJointPlannerTests(unittest.TestCase):
    def setUp(self):
        self.rows = [row("called", "operation"), row("controlled", "data_control"), row("shape", "data_property")]
        self.logic = {"all": [{"condition": name} for name in ("called", "controlled", "shape")]}
        self.session = Mock(snapshot_id="snapshot", project_ref={"directory": ".", "package": ".", "tags": []},
                            joint_capabilities={"http_argument_joint"})
        self.session.check_request.side_effect = lambda req: {
            **{k: req[k] for k in ("protocol_version", "request_id", "snapshot_id")}, "status": "TRUE",
            "basis": {"code": "http_joint_compatible", "reason": "Test of selected alternative only", "evidence": []}}

    def plan(self, logic=None, state=None):
        scenario = {"id": "s", "conditions": [r["request"]["condition"] for r in self.rows],
                    "logic": logic or self.logic}
        candidates = []
        state = {} if state is None else state
        state["condition_results"] = self.rows
        check_http_joint(scenario, self.rows, self.session, state, candidates, "finding-0/scenario-0")
        return scenario, state, candidates

    def test_all_sends_cases_and_links_unique_facts_without_path_inference(self):
        scenario, state, candidates = self.plan()
        check, = state["joint_checks"]
        self.assertEqual(check["request"]["bindings"], {"call": "shared_http_call", "input": "shared_http_argument"})
        self.assertEqual(check["request"]["cases"], [r["basis"]["http_case"]["case_ref"] for r in self.rows])
        ledger = build_fact_ledger(scenario, state, finding_index=0, scenario_index=0, snapshot_id="snapshot")
        link_candidate_facts(ledger, candidates)
        self.assertEqual(len(ledger["joint_observations"][0]["fact_ids"]), 3)
        self.assertTrue(all(f.get("fact_id") for f in candidates[0]["facts"].values()))
        self.assertEqual(evaluate_scenario(scenario, candidates, applicability="TRUE")["verdict"], "EXPLOITATION_POSSIBLE")

    def test_any_unknown_sibling_does_not_change_selected_positive_alternative(self):
        missing = row("unsupported", "data_property", "UNKNOWN")
        missing["basis"].pop("http_case")
        self.rows.append(missing)
        for children in ([{"condition": "unsupported"}, self.logic], [self.logic, {"condition": "unsupported"}]):
            with self.subTest(order=children):
                scenario, _, candidates = self.plan({"any": children})
                self.assertEqual(set(candidates[0]["facts"]), {"called", "controlled", "shape"})
                self.assertEqual(evaluate_scenario(scenario, candidates, applicability="TRUE")["verdict"], "EXPLOITATION_POSSIBLE")

    def test_package_is_bound_to_build_and_never_counts_as_a_runtime_case(self):
        self.rows = self.rows[:2]
        member = row("package", "environment")
        member["request"]["condition"]["parameters"] = {"feature": "go.build.packages"}
        member.update(selected_handler="go.build.packages",
                      inspected_scope={"complete": True, "matched_packages": ["example.org/fixture"],
                                       "project_ref": self.session.project_ref, "snapshot_id": "snapshot"},
                      basis={"code": "build_package_present", "reason": "fixture graph", "evidence": []})
        self.rows.append(member)
        logic = {"all": [{"condition": r["condition_id"]} for r in self.rows]}
        scenario, state, candidates = self.plan(logic)
        self.assertEqual(len(state["joint_checks"][0]["request"]["cases"]), 2)
        ledger = build_fact_ledger(scenario, state, finding_index=0, scenario_index=0, snapshot_id="snapshot")
        link_candidate_facts(ledger, candidates)
        self.assertTrue(candidates[0]["facts"]["package"]["proof_ref"].endswith("/inspected_scope"))
        self.assertEqual(evaluate_scenario(scenario, candidates, applicability="TRUE",
                         positive_sufficiency={"status": "passed"})["verdict"], "EXPLOITATION_POSSIBLE")
        self.assertFalse(self.plan({"all": [{"condition": "package"}, {"condition": "called"}]})[2])
        member["inspected_scope"]["snapshot_id"] = "other"
        self.assertFalse(self.plan(logic)[2])

    def test_not_unknown_and_hypothesis_do_not_supply_positive_leaf_sets(self):
        self.rows[-1].update(value="UNKNOWN")
        self.assertEqual(positive_alternatives(self.logic, self.rows), [])
        self.assertEqual(positive_alternatives({"not": {"condition": "shape"}}, self.rows), [])
        self.rows[-1].update(value="TRUE", diagnostics=[{"code": "profile_hypothesis"}])
        self.assertEqual(positive_alternatives(self.logic, self.rows), [])

    def test_joint_false_only_rejects_one_candidate_with_incomplete_search(self):
        response = self.session.check_request.side_effect
        self.session.check_request.side_effect = lambda req: {**response(req), "status": "FALSE"}
        scenario, _, candidates = self.plan()
        result = evaluate_scenario(scenario, candidates, applicability="TRUE")
        self.assertEqual(result["candidates"][0]["reason_code"], "joint_infeasible")
        self.assertEqual(result["verdict"], "UNKNOWN")

    def test_additional_profile_constraints_are_not_ignored(self):
        scenario = {"id": "s", "logic": self.logic, "constraints": [{"kind": "same_instance", "bindings": ["a", "b"]}]}
        state, candidates = {}, []
        check_http_joint(scenario, self.rows, self.session, state, candidates, "scenario")
        self.session.check_request.assert_not_called()
        self.assertEqual(state["joint_diagnostic"]["code"], "unsupported")

    def test_eof_preserves_first_alternative_and_all_condition_facts(self):
        other = row("other_shape", "data_property")
        self.rows.append(other)
        first = self.session.check_request.side_effect
        def reply(req):
            if req["request_id"].endswith("-1"):
                raise GoError("EOF in second HTTP joint")
            return first(req)
        self.session.check_request.side_effect = reply
        logic = {"all": [{"condition": "called"}, {"condition": "controlled"},
                         {"any": [{"condition": "shape"}, {"condition": "other_shape"}]}]}
        state = {}
        with self.assertRaisesRegex(GoError, "second HTTP joint"):
            self.plan(logic, state)
        self.assertEqual([x["completion"] for x in state["joint_checks"]], ["completed", "interrupted"])
        self.assertEqual(state["joint_checks"][0]["response"]["status"], "TRUE")
        self.assertEqual(len(state["condition_results"]), 4)

