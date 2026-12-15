import copy
import json
from pathlib import Path
import unittest

from postsca.analyze import map_conditions, scenario_plan
from postsca.analysis_protocol import ProtocolError, validate_session_capabilities
from postsca.engine import evaluate_cve, evaluate_scenario
from postsca.property_bindings import property_descriptor


ROOT = Path(__file__).resolve().parents[1]


class ConfigurationMappingTests(unittest.TestCase):
    def setUp(self):
        self.profile = json.loads((ROOT / "tests/fixtures/registry/CVE-2021-42576/1.json").read_bytes())
        self.component = self.profile["components"][0]
        self.scenario = self.profile["scenarios"][0]
        self.condition = next(condition for condition in self.scenario["conditions"]
                              if condition["kind"] == "configuration")

    def candidate(self, status="TRUE", condition_id=None):
        return {
            "id": "sanitize:1",
            "bindings": {"context": {"id": "context:1"}, "call": {"id": "sanitize:1"},
                         "object": {"id": "policy:1"}, "argument": {"id": "input:1"}},
            "operation": {"status": "TRUE", "reason": "Same selected call", "evidence": ["call:1"]},
            "control": {"status": "TRUE", "reason": "Same input", "evidence": ["input:1"]},
            "shape": {"status": "TRUE", "reason": "A different capability", "evidence": []},
            "configuration_facts": {
                condition_id or self.condition["id"]: {
                    "status": status, "reason": "Configuration of policy:1 at sanitize:1",
                    "evidence": ["constructor:1", "mutation:1", "sanitize:1"],
                },
            },
        }

    def mapped(self, candidate=None):
        plan = scenario_plan(self.scenario, self.component)
        return map_conditions(self.scenario, plan, candidate or self.candidate(),
                              profile_path="profiles/CVE-2021-42576/1.json", scenario_pointer="/scenarios/0")

    def test_plan_binds_receiver_and_first_explicit_argument(self):
        plan = scenario_plan(self.scenario, self.component)
        self.assertEqual(plan["symbol"], "(*Policy).Sanitize")
        self.assertEqual(plan["operation"], "sanitize")
        self.assertEqual(plan["receiver"], "policy")
        self.assertEqual(plan["argument"], "input")
        self.assertEqual(plan["argument_index"], 0)
        self.assertEqual(plan["configurations"], [{
            "id": "elements", "feature": "bluemonday.policy.allowed_elements",
            "operator": "contains_all", "expected": ["select", "option", "style"],
        }])

    def test_inventory_capabilities_bind_each_reader_in_its_declaring_package(self):
        profile = json.loads((ROOT / "tests/fixtures/stage7-blue-inventory/profiles/CVE-2021-42576/2.json").read_bytes())
        scenario = profile["scenarios"][0]
        request = {"condition": scenario["conditions"][0], "bindings": scenario["bindings"], "components": profile["components"]}
        selector = next(b["selector"] for b in request["bindings"] if b["kind"] == "operation")
        module = request["components"][0]["name"]
        readers = ["(*Policy).Sanitize", "(*Policy).SanitizeBytes", "(*Policy).SanitizeReader", "(*Policy).SanitizeReaderToWriter"]
        capabilities = []
        for name in readers:
            selector["names"] = [name]
            descriptor = property_descriptor(request)
            self.assertEqual(descriptor["binding"]["symbol"]["names"], [name])
            capabilities.append({"handler_id": "configuration.receiver_inventory", **descriptor})
        validate_session_capabilities(capabilities, extended_inventory=True)
        with self.assertRaises(ProtocolError):
            validate_session_capabilities(capabilities)
        validate_session_capabilities(capabilities[:1])  # Previous helper advertised Sanitize alone.
        for names in ([], readers, ["(*Other).SanitizeReader"], ["(*Policy).AllowElements"]):
            with self.subTest(names=names):
                selector["names"] = names
                self.assertIsNone(property_descriptor(request))
                invalid = copy.deepcopy(capabilities[0])
                invalid["binding"]["symbol"]["names"] = names
                with self.assertRaises(ProtocolError):
                    validate_session_capabilities([invalid], extended_inventory=True)
        selector["names"] = [readers[-1]]
        selector["package"] = module + "/other"
        self.assertIsNone(property_descriptor(request))
        selector["package"] = module
        request["components"][0]["name"] = "example.org/unrelated"
        self.assertIsNone(property_descriptor(request))

    def test_renamed_ids_and_profile_elements_select_the_same_capability(self):
        remap = {"sanitize": "cleanup", "policy": "receiver_instance", "input": "payload"}
        for binding in self.scenario["bindings"]:
            binding["id"] = remap.get(binding["id"], binding["id"])
            selector = binding["selector"]
            if "of" in selector:
                selector["of"] = remap.get(selector["of"], selector["of"])
        for condition in self.scenario["conditions"]:
            for key in ("subject", "at", "from", "to"):
                value = condition["parameters"].get(key)
                if value in remap:
                    condition["parameters"][key] = remap[value]
        self.condition["id"] = "selected_tags"
        self.condition["parameters"]["expected"]["literal"] = ["p", "custom-element"]
        plan = scenario_plan(self.scenario, self.component)
        self.assertEqual(plan["receiver"], "receiver_instance")
        self.assertEqual(plan["operation"], "cleanup")
        self.assertEqual(plan["argument"], "payload")
        self.assertEqual(plan["configurations"][0]["expected"], ["p", "custom-element"])
        fact = self.mapped(self.candidate(condition_id="selected_tags"))["selected_tags"]
        self.assertEqual(fact["value"], "TRUE")
        self.assertEqual(fact["candidate_id"], "sanitize:1")
        self.assertEqual(fact["binding_context"], "context:1")
        self.assertEqual(fact["profile_parameters"]["id"], "selected_tags")
        self.assertEqual(fact["profile_parameters"]["expected"], ["p", "custom-element"])

    def test_unsupported_parameters_do_not_reuse_a_configuration_fact(self):
        cases = (
            ("subject", "input"), ("at", "render"), ("feature", "other.allowed_elements"),
            ("operator", "contains_any"), ("expected", {"literal": "style"}),
            ("expected", {"binding": "policy", "feature": "bluemonday.policy.allowed_elements"}),
            ("unimplemented_parameter", True),
        )
        original = copy.deepcopy(self.condition["parameters"])
        for field, value in cases:
            with self.subTest(field=field, value=value):
                self.condition["parameters"] = {**copy.deepcopy(original), field: value}
                plan = scenario_plan(self.scenario, self.component)
                self.assertEqual(plan["configurations"], [])
                self.assertEqual(self.mapped()[self.condition["id"]]["value"], "UNKNOWN")

    def test_receiver_of_another_operation_cannot_supply_selected_configuration(self):
        receiver = next(binding for binding in self.scenario["bindings"] if binding["id"] == "policy")
        receiver["selector"]["of"] = "render"
        plan = scenario_plan(self.scenario, self.component)
        self.assertNotIn("receiver", plan)
        self.assertEqual(self.mapped()[self.condition["id"]]["value"], "UNKNOWN")

    def test_multiple_configuration_queries_keep_distinct_parameters_and_results(self):
        other = copy.deepcopy(self.condition)
        other["id"] = "paragraphs"
        other["parameters"]["expected"]["literal"] = ["p", "a"]
        self.scenario["conditions"].append(other)
        plan = scenario_plan(self.scenario, self.component)
        self.assertEqual([query["expected"] for query in plan["configurations"]],
                         [["select", "option", "style"], ["p", "a"]])
        candidate = self.candidate("FALSE")
        candidate["configuration_facts"]["paragraphs"] = {
            "status": "TRUE", "reason": "Present in the audited baseline", "evidence": ["baseline:1"],
        }
        facts = self.mapped(candidate)
        self.assertEqual(facts["elements"]["value"], "FALSE")
        self.assertEqual(facts["paragraphs"]["value"], "TRUE")
        for identifier, expected in (("elements", ["select", "option", "style"]), ("paragraphs", ["p", "a"])):
            self.assertEqual(facts[identifier]["profile_parameters"]["expected"], expected)
        candidate["configuration_facts"].pop("paragraphs")
        self.assertEqual(self.mapped(candidate)["paragraphs"]["value"], "UNKNOWN")

    def test_hypothetical_configuration_keeps_observation_separate(self):
        self.condition["support"]["basis"] = "hypothesis"
        condition_index = self.scenario["conditions"].index(self.condition)
        for status in ("TRUE", "FALSE"):
            with self.subTest(status=status):
                candidate = self.candidate(status)
                before = copy.deepcopy(candidate)
                fact = self.mapped(candidate)[self.condition["id"]]
                self.assertEqual(fact["value"], "UNKNOWN")
                self.assertEqual(fact["analyzer_observation"], candidate["configuration_facts"][self.condition["id"]])
                self.assertEqual(fact["diagnostics"][0]["pointer"],
                                 f"/scenarios/0/conditions/{condition_index}/support/basis")
                self.assertEqual(candidate, before)

    def test_full_profile_formula_does_not_become_the_configuration_verdict(self):
        before = copy.deepcopy(self.scenario)
        self.assertEqual(len(self.scenario["conditions"]), 9)
        for configuration in ("TRUE", "FALSE", "UNKNOWN"):
            with self.subTest(configuration=configuration):
                raw = self.candidate(configuration)
                facts = self.mapped(raw)
                # HTML input class and browser/output predicates are outside
                # this adapter; a YAML-oriented shape slot cannot answer them.
                for identifier in ("shape", "to_browser", "rendered", "html_context", "different_viewer", "blocked"):
                    self.assertEqual(facts[identifier]["value"], "UNKNOWN")
                scenario = evaluate_scenario(self.scenario, [{
                    "candidate_id": raw["id"], "facts": facts, "bindings": raw["bindings"],
                    "applicability": "TRUE", "joint_feasibility": "UNKNOWN",
                }])
                self.assertEqual(scenario["candidates"][0]["logic"],
                                 "FALSE" if configuration == "FALSE" else "UNKNOWN")
                self.assertEqual(scenario["verdict"], "UNKNOWN")
                result = evaluate_cve([scenario], version_applicability="TRUE", profile_complete=False)
                self.assertEqual(result["verdict"], "UNKNOWN")
        self.assertEqual(self.scenario, before)
