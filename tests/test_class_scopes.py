"""Class facts keep their argument path; a class witness is not a joint proof."""
from copy import deepcopy
import unittest

from postsca.engine import evaluate_cve, evaluate_scenario
from postsca.observed_candidates import link_candidate_facts
from postsca.planner import _call_candidates
from postsca.scoped_facts import build_fact_ledger


POINT = {"file": "main.go", "sha256": "a" * 64, "line": 10, "column": 7,
         "function": "main.main", "detail": "Selected call"}


def shape_row(identifier="shape", path="path-a", value="TRUE"):
    condition = {"id": identifier, "kind": "data_property", "parameters": {
        "at": "target", "subject": "input", "feature": "value.string", "operator": "matches_class",
        "expected": {"literal": "json.array_of_strings"}, "interpretation": "feasible"}}
    proof = {"target_evidence": 0, "argument_evidence": 1, "path_id": path,
             "scope": "admitted_request", "argument_index": 0, "interpretation": "feasible",
             "class_id": "json.array_of_strings", "domain": {"kind": "singleton", "value": "[]"}}
    return condition, {"condition_id": identifier, "request_id": "r-" + identifier,
        "snapshot_id": "snapshot", "value": value, "status": value, "completion": "completed",
        "operation_binding": "target", "selected_handler": "data_property.local_value",
        "request": {"condition": condition, "snapshot_id": "snapshot", "request_id": "r-" + identifier},
        "basis": {"code": "class_property_known", "reason": "Scoped class result", "class_property": proof,
                  "http_path": {"path_id": path}, "evidence": [POINT, {**POINT, "column": 8}]}}


class ClassScopeTests(unittest.TestCase):
    def test_parser_witness_is_linked_without_inventing_joint_feasibility(self):
        condition, row = shape_row()
        condition["parameters"].update(feature="yaml.input", expected={"literal": "yaml.scanner_pathological_nesting"})
        row["selected_handler"] = "data_property.parser_class"
        row["basis"]["code"] = "parser_class_known"
        row["basis"]["parser_class"] = row["basis"].pop("class_property")
        row["basis"]["parser_class"]["class_id"] = "yaml.scanner_pathological_nesting"
        scenario = {"id": "sample", "conditions": [condition], "logic": {"condition": "shape"}}
        ledger = build_fact_ledger(scenario, {"condition_results": [row]}, finding_index=0, scenario_index=0, snapshot_id="snapshot")
        candidates = _call_candidates([row])
        link_candidate_facts(ledger, candidates)
        fact = candidates[0]["facts"]["shape"]
        self.assertEqual(fact["value"], "TRUE")
        self.assertTrue(fact["proof_ref"].endswith("/basis/parser_class"))
        self.assertEqual(ledger["facts"][0]["scope"]["parser_class"], row["basis"]["parser_class"])
        result = evaluate_scenario(scenario, candidates, applicability="TRUE")
        self.assertEqual(result["candidates"][0]["joint_feasibility"], "UNKNOWN")
        self.assertEqual(evaluate_cve([result], version_applicability="TRUE")["verdict"], "UNKNOWN")

    def test_different_argument_paths_at_one_site_do_not_merge(self):
        _, first = shape_row("first", "path-a")
        _, second = shape_row("second", "path-b")
        candidates = _call_candidates([first, second])
        self.assertEqual(len(candidates), 2)
        self.assertEqual([set(c["facts"]) for c in candidates], [{"first"}, {"second"}])
        self.assertTrue(all(c["joint_feasibility"] == "UNKNOWN" for c in candidates))

    def test_class_proof_links_to_ledger_without_establishing_joint(self):
        condition, row = shape_row()
        called_condition = {"id": "called", "kind": "operation", "parameters": {"subject": "target", "state": "reachable"}}
        called = deepcopy(row)
        called.update(condition_id="called", request_id="r-called", selected_handler="operation.reachable")
        called["request"] = {"condition": called_condition, "snapshot_id": "snapshot", "request_id": "r-called"}
        called["basis"] = {"code": "reachable_call_chain", "reason": "Scoped path", "evidence": [POINT],
                           "http_path": {"path_id": "path-a"}}
        scenario = {"id": "sample", "conditions": [called_condition, condition],
                    "logic": {"all": [{"condition": "called"}, {"condition": "shape"}]}}
        state = {"condition_results": [called, row]}
        ledger = build_fact_ledger(scenario, state, finding_index=0, scenario_index=0, snapshot_id="snapshot")
        candidates = _call_candidates(state["condition_results"])
        link_candidate_facts(ledger, candidates)
        candidate, = candidates
        self.assertEqual(candidate["facts"]["shape"]["value"], "TRUE")
        self.assertTrue(candidate["facts"]["shape"]["proof_ref"].endswith("/basis/class_property"))
        self.assertEqual(ledger["facts"][1]["scope"]["argument_site"]["column"], 8)
        result = evaluate_scenario(scenario, candidates, applicability="TRUE")
        self.assertEqual(result["candidates"][0]["logic"], "TRUE")
        self.assertEqual(result["candidates"][0]["joint_feasibility"], "UNKNOWN")
        self.assertEqual(evaluate_cve([result], version_applicability="TRUE")["verdict"], "UNKNOWN")

    def test_one_path_class_exclusion_does_not_exclude_cve(self):
        condition, row = shape_row(value="FALSE")
        scenario = {"id": "sample", "conditions": [condition], "logic": {"condition": "shape"}}
        result = evaluate_scenario(scenario, _call_candidates([row]), applicability="TRUE")
        self.assertEqual(result["candidates"][0]["verdict"], "EXCLUDED")
        self.assertEqual(evaluate_cve([result], version_applicability="TRUE")["verdict"], "UNKNOWN")


if __name__ == "__main__":
    unittest.main()
