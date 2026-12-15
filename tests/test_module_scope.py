from copy import deepcopy
from types import SimpleNamespace
import unittest

from postsca.engine import evaluate_scenario
from postsca.module_scope import HANDLER, OTEL_BAGGAGE_INPUT, absent_library, observe_absent_module
from postsca.scoped_facts import build_fact_ledger, invariant_facts


class ModuleScopeTests(unittest.TestCase):
    def setUp(self):
        self.module = "example.com/reader"
        # A separately versioned nested module has the same path prefix.
        nested, project = self.module + "/helpers", "example.com/tool"
        self.image = {"root": project, "main": project, "modules": [nested, project]}
        self.graph = {"command_ref": "/analysis/commands/2", "roots": {project},
                      "packages": {project: project, nested: nested, "bytes": "stdlib"}}
        record = {"snapshot_id": "snap"}
        self.session = SimpleNamespace(
            snapshot_id="snap", executable_scope_supported=True, record=record,
            runner=SimpleNamespace(commands=[record], build_package_graph=self.graph,
                                   modules=[{"Path": self.module, "Version": "v1.3.0"}]),
            inventory={"run_status": "OK", "modules": [{"Path": project, "Main": True}, {"Path": nested}]},
            operation_scope={"initial_packages": [project], "outside_initial_packages": [nested, "bytes"],
                             "opaque_initial_packages": [], "outside_executable_builds": []},
            executable_scope=lambda: {"linked_module_inventory": self.image})
        self.profile = {"components": [{"id": "lib", "ecosystem": "Go", "name": self.module}]}
        self.guard = {"component": "lib", "version": "v1.0.0", "go_sum": "reviewed older release",
                      "entry_points": ["op"]}
        self.scenario = {"id": "reader", "component_refs": ["lib"], "conditions": [
            {"id": "call", "kind": "operation", "support": {"basis": "stated"},
             "parameters": {"subject": "op", "state": "reachable"}}],
            "bindings": [{"id": "op", "selector": {"kind": "symbol", "component": "lib",
                          "package": self.module, "names": ["Read"]}}],
            "logic": {"condition": "call"}}
        self.rows = [{"condition_id": "call", "status": "UNKNOWN", "completion": "completed"}]

    def check(self):
        self.last_rows = [
            {"snapshot_id": "snap", "request_id": f"q-{i}", "value": row["status"],
             "basis": {"code": "initial", "reason": "Initial synthetic observation", "evidence": []},
             **deepcopy(row)} for i, row in enumerate(self.rows)
        ]
        observe_absent_module(self.profile, self.scenario, self.last_rows, self.session)
        ledger = build_fact_ledger(self.scenario, {"condition_results": self.last_rows},
                                   finding_index=0, scenario_index=0, snapshot_id="snap")
        return evaluate_scenario(self.scenario, [], applicability="UNKNOWN", invariant_facts=invariant_facts(ledger))

    def test_absence_from_both_images_and_complete_graph_covers_in_process_calls(self):
        result = self.check()
        self.assertEqual(result["verdict"], "EXCLUDED")
        self.assertEqual(self.last_rows[0]["basis"]["code"], "component_implementation_absent")
        proof = self.last_rows[0]["inspected_scope"]
        self.assertEqual((proof["value"], proof["module"], proof["selected_version"]), ("FALSE", self.module, "v1.3.0"))
        self.assertEqual(proof["graph_ref"], self.graph["command_ref"])

    def test_release_specific_entry_list_cannot_exclude_on_its_own(self):
        self.scenario["logic"] = {"any": [{"condition": "call"}], "exclusion_coverage": self.guard}
        self.assertEqual(self.check()["verdict"], "UNKNOWN")

    def test_supplementary_source_review_preserves_independent_build_disproof(self):
        self.session.source_review = {"status": "matched", "values": [{"id": "another-module-input"}]}
        self.assertEqual(self.check()["verdict"], "EXCLUDED")
        for field in ("context_info", "trace_info", "control_info", "observation_errors"):
            with self.subTest(field=field):
                setattr(self.session, field, {"document": "runtime"})
                self.assertEqual(self.check()["verdict"], "UNKNOWN")
                delattr(self.session, field)

    def test_disagreeing_missing_or_open_inventories_do_not_disprove(self):
        self.image["modules"].append(self.module)
        self.assertIsNone(absent_library(self.module, self.session))
        self.image["modules"].pop()
        self.graph["packages"]["unseen"] = self.module
        self.assertIsNone(absent_library(self.module, self.session))
        del self.graph["packages"]["unseen"]
        self.session.operation_scope["opaque_initial_packages"] = list(self.graph["roots"])
        self.assertIsNone(absent_library(self.module, self.session))
        self.session.operation_scope["opaque_initial_packages"].clear()
        self.session.runner.modules[0]["Replace"] = {"Dir": "elsewhere"}
        self.assertIsNone(absent_library(self.module, self.session))
        del self.session.runner.modules[0]["Replace"]
        self.session.executable_scope = lambda: {}
        self.assertIsNone(absent_library(self.module, self.session))

    def test_unrelated_alternative_or_reported_call_keeps_unknown(self):
        self.rows[0]["status"] = "TRUE"
        self.assertEqual(self.check()["verdict"], "UNKNOWN")
        self.rows[0]["status"] = "UNKNOWN"
        guarded = deepcopy(self.scenario["logic"])
        self.scenario["logic"] = {"any": [guarded, {"condition": "unrelated"}]}
        self.assertEqual(self.check()["verdict"], "UNKNOWN")
        self.scenario["logic"] = guarded
        self.scenario["conditions"][0]["parameters"]["state"] = "present"
        self.assertEqual(self.check()["verdict"], "UNKNOWN")

    def test_build_only_or_other_owner_is_not_a_runtime_call_of_this_library(self):
        self.scenario["bindings"][0]["selector"]["component"] = "other"
        self.assertEqual(self.check()["verdict"], "UNKNOWN")
        self.scenario["bindings"][0]["selector"]["component"] = "lib"
        self.scenario["conditions"][0]["support"]["basis"] = "hypothesis"
        self.assertEqual(self.check()["verdict"], "UNKNOWN")

    def test_present_package_from_separately_versioned_module_is_not_refuted(self):
        self.scenario["bindings"][0]["selector"]["package"] = self.module + "/helpers"
        self.assertEqual(self.check()["verdict"], "UNKNOWN")

    def test_reviewed_extraction_requirement_is_refuted_independently_of_the_version_guard(self):
        module = "go.opentelemetry.io/otel"
        self.profile["components"][0]["name"] = module
        self.session.runner.modules[0]["Path"] = module
        self.scenario["bindings"][0]["selector"]["package"] = module + "/propagation"
        self.scenario["bindings"].extend([
            {"id": "run", "selector": {"kind": "root_context", "name": "runtime"}},
            {"id": "ex", "selector": {"kind": "domain_object", "context": "run", "type": "web.http.exchange"}}])
        params = {"subject": "ex", "fact": OTEL_BAGGAGE_INPUT}
        self.scenario["conditions"].append({"id": "input", "kind": "manual_observation",
                                            "parameters": params, "support": {"basis": "stated"}})
        self.rows.append({"condition_id": "input", "status": "UNKNOWN", "completion": "not_dispatched"})
        self.scenario["logic"] = {"all": [{"condition": "input"},
                                          {"any": [{"condition": "call"}], "exclusion_coverage": self.guard}]}
        result = self.check()
        self.assertEqual(result["verdict"], "EXCLUDED")
        self.assertEqual(self.last_rows[1]["selected_handler"], HANDLER)
        self.assertIn("input", result["invariant_evaluation"]["decisive_conditions"])
        self.scenario["bindings"][1]["selector"]["name"] = "deployment"
        self.assertEqual(self.check()["verdict"], "UNKNOWN")
        self.scenario["bindings"][1]["selector"]["name"] = "runtime"
        params["fact"] = "Any extraction, including by an external service."
        self.assertEqual(self.check()["verdict"], "UNKNOWN")

    def test_exact_typed_implementation_in_runtime_only(self):
        self.scenario["bindings"] = [
            {"id": "run", "selector": {"kind": "root_context", "name": "runtime"}},
            {"id": "instance", "selector": {"kind": "domain_object", "context": "run", "type": "web.http.exchange"}}]
        params = {"subject": "instance", "property": "web.http.implementation_module", "operator": "eq",
                  "expected": {"literal": self.module}}
        self.scenario["conditions"][0].update(kind="domain_property", parameters=params)
        self.assertEqual(self.check()["verdict"], "EXCLUDED")
        params["expected"]["literal"] = self.module + "/helpers"
        self.assertEqual(self.check()["verdict"], "UNKNOWN")

    def test_runtime_observation_conflict_or_negated_requirement_never_proves_positive(self):
        self.rows[0]["basis"] = {"code": "partial", "reason": "Conflicting observations", "evidence": [],
                                 "object_observations": [{"frame": "f", "binding": "op", "object_id": "o",
                                                          "proof": "local instance", "value": "TRUE"}]}
        self.assertEqual(self.check()["verdict"], "UNKNOWN")
        del self.rows[0]["basis"]
        self.scenario["logic"] = {"not": {"condition": "call"}}
        self.assertEqual(self.check()["verdict"], "UNKNOWN")
