"""Identity and scope of observations in a harmless two-step display operation."""
from copy import deepcopy
import unittest

from postsca.scoped_facts import build_fact_ledger, invariant_facts


SNAPSHOT = "open-7"
DIGEST = "a" * 64
POINT = {"file": "/demo/main.go", "line": 9, "column": 8, "sha256": DIGEST,
         "function": "display.main", "detail": "Selected call"}


def result(kind, code, status="TRUE", **basis):
    condition = {"id": "entry", "kind": kind, "parameters": {"state": "present"} if kind == "operation" else {}}
    return {"condition_id": "entry", "request_id": "query", "snapshot_id": SNAPSHOT, "status": status,
            "completion": "completed", "value": status, "selected_handler": kind,
            "basis": {"code": code, "reason": "Observed in the display demo", "evidence": [], **basis},
            "request": {"condition": condition, "request_id": "query", "snapshot_id": SNAPSHOT, "bindings": []}}


def ledger(row, **state):
    return build_fact_ledger({"conditions": [row["request"]["condition"]]},
        {"condition_results": [row], **state}, finding_index=2, scenario_index=1, snapshot_id=SNAPSHOT)


class ScopedFactTests(unittest.TestCase):
    def test_report_question_preserves_build_proof_but_changed_predicate_does_not(self):
        row = result("operation", "typed_call_absent", "FALSE", call_coverage={"receiver_sites": []})
        row["operation_binding"] = "display"
        condition = {**row["request"]["condition"], "manual_question": "Did the display open?"}
        for state, expected in (("present", "FALSE"), ("executed", "UNKNOWN")):
            with self.subTest(state=state):
                condition["parameters"] = {"state": state}
                observed = build_fact_ledger({"conditions": [condition]}, {"condition_results": [row]},
                    finding_index=0, scenario_index=0, snapshot_id=SNAPSHOT)
                self.assertEqual(observed["facts"][0]["value"], expected)

    def test_receiver_inventory_describes_static_configuration_at_use(self):
        origin, mutation = {**POINT, "line": 2}, {**POINT, "line": 4}
        proof = {"model": "demo.button/v1", "module": "example.org/demo", "version": "v1.0.0",
                 "symbol": "(*Button).Show", "receiver_binding": "p", "call_evidence": 1,
                 "origin_evidence": 0, "mutation_evidence": [2], "elements": ["green"]}
        row = result("configuration", "receiver_inventory_known", receiver_inventory=proof,
                     evidence=[origin, POINT, mutation])
        row["operation_binding"] = "display"
        fact, = ledger(row)["facts"]
        scope = fact["scope"]
        self.assertEqual((scope["kind"], scope["receiver_variable"], scope["elements"]),
                         ("receiver_state_if_reached", "p", ["green"]))
        self.assertEqual(scope["site"]["line"], 9)
        self.assertEqual((scope["origin_site"], scope["mutation_sites"]), (origin, [mutation]))
        self.assertEqual((scope["module"], scope["version"]), ("example.org/demo", "v1.0.0"))
        self.assertNotIn("object_id", scope)
        self.assertNotIn("run_id", scope)
        self.assertTrue(fact["proof_ref"].endswith("/basis/receiver_inventory"))

    def test_physical_sites_are_distinct_from_execution_instances_and_requested_bindings(self):
        for kind, code in (("operation", "typed_call_present"), ("data_property", "property_value_known"),
                           ("data_flow", "local_string_flow"), ("configuration", "configuration_state_known")):
            with self.subTest(kind=kind):
                row = result(kind, code, evidence=[POINT])
                row["operation_binding"] = "display"
                row["request"]["bindings"] = [{"id": "color"}, {"id": "display"}]
                raw = deepcopy(row)
                fact, = ledger(row)["facts"]
                self.assertEqual(row, raw)
                self.assertEqual(fact["scope"]["kind"], "static_site")
                self.assertEqual(fact["scope"]["site"],
                                 {"binding": "display", "file": POINT["file"], "line": 9, "column": 8, "sha256": DIGEST})
                self.assertEqual(fact["scope"]["requested_bindings"], ["color", "display"])
                self.assertNotIn("object_id", fact["scope"])
                self.assertNotIn("run_id", fact["scope"])
                self.assertEqual(fact["proof_ref"],
                                 "/analysis/findings/2/scenarios/1/condition_results/0/basis/evidence/0")

    def test_missing_digest_and_foreign_snapshot_do_not_identify_a_site(self):
        row = result("operation", "typed_call_present", evidence=[{k:v for k,v in POINT.items() if k != "sha256"}])
        row["operation_binding"] = "display"
        fact, = ledger(row)["facts"]
        self.assertEqual(fact["scope"]["kind"], "source_observation")
        self.assertNotIn("site", fact["scope"])
        row["snapshot_id"] = "previous-session"
        fact, = ledger(row)["facts"]
        self.assertEqual((fact["value"], fact["scope"]), ("UNKNOWN", {"kind": "unbound"}))
        self.assertIn("different open snapshot", fact["uncertainty"])

    def test_event_instances_keep_individual_values_and_their_run_and_stream(self):
        pairs = [{"first": "a", "second": end, "first_stream": "ui", "second_stream": "ui",
                  "first_objects": ["panel"], "second_objects": ["panel"],
                  "status": value, "reason": reason, "source_pointers": ["/events/0", "/events/1"]}
                 for end, value, reason in (("b", "TRUE", "forward"), ("c", "FALSE", "reverse"))]
        row = result("sequence", "sequence_observed_order", sequence={"run_id": "run-1",
                     "trace_sha256": DIGEST, "raw_sha256": "b"*64, "pairs": pairs})
        row["trace_scope"] = {"run_id": "run-1", "trace_sha256": DIGEST}
        row["request"]["external_refs"] = [{"kind": "trace", "sha256": DIGEST, "snapshot_id": SNAPSHOT}]
        aggregate, forward, reverse = ledger(row)["facts"]
        self.assertEqual([f["scope"]["kind"] for f in (aggregate, forward, reverse)],
                         ["observed_pairs", "event_pair", "event_pair"])
        self.assertEqual({forward["value"], reverse["value"]}, {"TRUE", "FALSE"})
        self.assertEqual(forward["scope"]["run_id"], "run-1")
        self.assertEqual(forward["scope"]["pair"], pairs[0])
        row["value"] = "UNKNOWN"
        row["diagnostics"] = [{"code": "profile_hypothesis", "message": "The role is unverified"}]
        self.assertEqual({f["value"] for f in ledger(row)["facts"]}, {"UNKNOWN"})
        row["trace_scope"]["run_id"] = "another"
        only, = ledger(row)["facts"]
        self.assertEqual(only["value"], "UNKNOWN")
        self.assertIn("different run", only["uncertainty"])

    def test_finite_suite_does_not_assign_aggregate_truth_to_every_input(self):
        rows = [{"instance_id": ident, "input": text, "object_id": "panel"}
                for ident, text in (("one", "green"), ("two", "amber"), ("three", "violet"))]
        row = result("protection", "protection_reached", "FALSE", protection={"scope_id": "checked-colors",
            "run_id": "one-run", "domain": ["green", "amber", "violet"], "cases": rows,
            "blocked_instances": ["two"], "reached_instances": ["three"]})
        self.assertEqual(ledger(row)["facts"][0]["value"], "UNKNOWN")
        row["context_scope"] = {"sha256": DIGEST}
        row["basis"]["observations"] = [{"sha256": DIGEST, "pointer": "/values/0"}]
        row["request"]["external_refs"] = [{"kind": "context", "sha256": DIGEST, "snapshot_id": SNAPSHOT}]
        family, neutral, blocked, reached = ledger(row)["facts"]
        self.assertEqual(family["scope"]["kind"], "finite_suite")
        self.assertEqual([fact["value"] for fact in (family, neutral, blocked, reached)],
                         ["FALSE", "UNKNOWN", "TRUE", "FALSE"])
        self.assertEqual(reached["scope"]["trial"], rows[2])
        self.assertNotEqual(neutral["fact_id"], blocked["fact_id"])
        row["value"] = "UNKNOWN"
        row["effective_basis"] = {"reason": "Invalid input receipt"}
        self.assertTrue(all(f["uncertainty"] == "Invalid input receipt" for f in ledger(row)["facts"]))

    def test_context_experiment_and_build_preserve_different_scope(self):
        decision = {"instance_id": "button-press", "run_id": "run", "principal": "operator", "resource": "lamp",
                    "action": "show", "requested": "allowed", "mapped": "allowed", "result_json": "true"}
        row = result("authorization", "authorization_observed", decision=decision, evidence=[POINT],
                     observations=[{"sha256": DIGEST, "pointer": "/values/3"}])
        row["operation_binding"] = "authorize"
        row["context_scope"] = {"configuration_id": "preview", "build_id": "binary", "sha256": DIGEST}
        row["request"]["external_refs"] = [{"kind": "context", "sha256": DIGEST, "snapshot_id": SNAPSHOT}]
        fact, = ledger(row)["facts"]
        self.assertEqual(fact["scope"]["decision"], decision)
        self.assertEqual(fact["scope"]["context_scope"]["configuration_id"], "preview")
        row["request"]["external_refs"] = []
        self.assertEqual(ledger(row)["facts"][0]["value"], "UNKNOWN")
        row = result("data_control", "finite_trial_choice")
        row["experiment_scope"] = {"document_sha256": DIGEST, "run_id": "one-run", "target_domain": ["a", "b"]}
        row["request"]["external_refs"] = [{"kind": "context", "sha256": DIGEST, "snapshot_id": SNAPSHOT}]
        fact, = ledger(row)["facts"]
        self.assertEqual(fact["scope"]["kind"], "experiment")
        self.assertEqual(fact["scope"]["experiment_scope"], row["experiment_scope"])
        row = result("environment", "environment_value_known", build_parameters=["GOOS"])
        fact, = ledger(row)["facts"]
        self.assertEqual((fact["scope"]["kind"], fact["scope"]["build_parameters"]), ("build_configuration", ["GOOS"]))
        self.assertEqual(invariant_facts(ledger(row))["entry"]["value"], "TRUE")
        row["value"] = "UNKNOWN"
        self.assertEqual(invariant_facts(ledger(row))["entry"]["value"], "UNKNOWN")

    def test_negative_search_and_joint_results_remain_scoped(self):
        row = result("operation", "typed_call_absent", "FALSE")
        row["inspected_scope"] = {"covers_typed_build": False, "initial": ["example.org/demo"]}
        fact, = ledger(row)["facts"]
        self.assertFalse(fact["scope"]["inspected_scope"]["covers_typed_build"])
        row = result("operation", "typed_call_present", evidence=[POINT, {**POINT, "column": 12}])
        row["operation_binding"] = "op"
        refs = [SNAPSHOT + "/query/call/" + str(i) for i in range(2)]
        row["cases"] = [{"case_ref": ref, "evidence_pointer": f"/basis/evidence/{i}"} for i, ref in enumerate(refs)]
        joint = {"request": {"cases": refs, "snapshot_id": SNAPSHOT, "request_id": "test-pair",
                             "constraints": [{"kind": "same_path", "cases": refs}]},
                 "response": {"snapshot_id": SNAPSHOT, "request_id": "test-pair", "status": "FALSE"}}
        indexed = ledger(row, joint_checks=[joint])
        association, = indexed["joint_observations"]
        self.assertEqual(association["value"], "FALSE")
        self.assertEqual(association["fact_ids"], [f["fact_id"] for f in indexed["facts"]])
        self.assertEqual([f["value"] for f in indexed["facts"]], ["TRUE", "TRUE"])
        joint["response"]["snapshot_id"] = "other"
        association, = ledger(row, joint_checks=[joint])["joint_observations"]
        self.assertEqual(association["value"], "UNKNOWN")
        self.assertNotIn("fact_ids", association)
