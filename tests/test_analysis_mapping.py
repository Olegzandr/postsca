from contextlib import nullcontext
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from postsca.analyze import (_build_inputs, _finish_partial_report, _verify_build, analyze,
                             map_conditions, module_applicability, scenario_plan)
from postsca.cyclonedx import normalize
from postsca.engine import evaluate_scenario
from postsca.profile_store import ProfileStore
from tests.test_planner_eof import mixed_store


ROOT = Path(__file__).resolve().parents[1]


class BuildIntegrityTests(unittest.TestCase):
    def test_unvisited_active_scenario_and_invalidated_build_prevent_exclusion(self):
        checked = {"id": "checked", "logic": {"condition": "configuration"}}
        profile = {"scenarios": [checked, {"id": "unvisited"}]}
        review = {"status": "unverified", "reason": "The conditions are only necessary.", "evidence": []}
        fact = {"configuration": {"value": "FALSE", "proof_ref": "/coverage"}}
        for integrity in ([], [{"message": "go.mod changed"}]):
            with self.subTest(integrity=integrity):
                scenario = evaluate_scenario(checked, [], applicability="TRUE", invariant_facts=fact)
                scenario["profile_pointer"] = "/scenarios/0"
                self.assertEqual(scenario["verdict"], "EXCLUDED")
                row = {"applicability": {"value": "TRUE"}, "scenarios": [scenario],
                       "expected_scenario_ids": ["checked", "unvisited"]}
                report = {"findings": [{"profile": {"status": "selected", "positive_sufficiency": {"checked": review}}}]}
                analysis = {"findings": [row], "technical_result": {"diagnostics": [{"message": "session closed"}]}}
                _finish_partial_report(report, [profile], analysis, integrity)
                self.assertEqual(row["cve_result"]["verdict"], "UNKNOWN")
                self.assertEqual(row["cve_result"]["scenario_coverage"]["missing"], ["unvisited"])
                if integrity:
                    self.assertNotIn("invariant_evaluation", scenario)
                    self.assertEqual(scenario["verdict"], "UNKNOWN")
                    self.assertEqual(scenario["positive_sufficiency"], review)

    def test_scenario_hypothesis_pointer_survives_partial_report_recalculation(self):
        definition = {"id": "focus", "logic": {"condition": "called"}, "support": {"basis": "hypothesis"}}
        profile = {"scenarios": [{"id": "other"}, definition]}
        pointer = "/scenarios/1"
        candidate = {"facts": {"called": {"value": "TRUE"}}, "joint_feasibility": "TRUE"}
        scenario = evaluate_scenario(definition, [candidate], applicability="TRUE", scenario_pointer=pointer)
        scenario["profile_pointer"] = pointer
        row = {"applicability": {"value": "TRUE"}, "scenarios": [scenario]}
        report = {"findings": [{"profile": {"status": "selected"}}]}
        analysis = {"findings": [row], "technical_result": {"diagnostics": [{"message": "session closed"}]}}
        _finish_partial_report(report, [profile], analysis, [{"message": "go.mod changed"}])
        self.assertEqual(row["cve_result"]["reason_code"], "build_integrity_failed")
        refreshed, = row["cve_result"]["scenarios"]
        self.assertEqual(refreshed["diagnostics"][0]["pointer"], "/scenarios/1/support/basis")
        self.assertEqual(refreshed["candidates"][0]["facts"]["called"]["snapshot_value"], "TRUE")

    def test_versions_are_already_attached_when_the_first_condition_starts(self):
        class FirstCondition(Exception):
            pass

        fixture = ROOT / "tests/fixtures/planner-eof"
        modules = [{"Path": "gopkg.in/yaml.v2", "Version": "v2.2.7"},
                   {"Path": "example.org/postsca-operation-control", "Main": True}]
        runner = Mock(modules=modules)
        runner.open_session.return_value = nullcontext(SimpleNamespace(
            snapshot_id="test-snapshot", inventory={"run_status": "OK", "modules": modules}))
        runner.collect.side_effect = FirstCondition  # legacy scenario collector
        with TemporaryDirectory() as directory:
            store = ProfileStore(mixed_store(Path(directory) / "profiles"))
            for reverse in (False, True):
                with self.subTest(reverse=reverse):
                    document = json.loads((fixture / "two-findings.cdx.json").read_bytes())
                    if reverse:
                        document["vulnerabilities"].reverse()
                    report = normalize(document, {})
                    store.attach(report)
                    with patch("postsca.analyze.GoRunner", return_value=runner), \
                         patch("postsca.analyze.check_scenario", side_effect=FirstCondition), \
                         self.assertRaises(FirstCondition):
                        analyze(report, store, project=fixture / "app")
                    rows = report["analysis"]["findings"]
                    self.assertEqual([r["applicability"]["selected_module"]["Path"] for r in rows],
                                     [f["component_name"] for f in report["findings"]])
                    self.assertEqual([r["applicability"]["value"] for r in rows],
                                     ["UNKNOWN", "TRUE"] if reverse else ["TRUE", "UNKNOWN"])

    def test_changed_manifest_set_is_reported_alongside_module_verification_error(self):
        with TemporaryDirectory() as directory:
            folder = Path(directory)
            (folder / "go.mod").write_bytes(b"module example.org/fixture\n")
            sums = folder / "go.sum"
            for action in ("add", "remove"):
                with self.subTest(action=action):
                    analysis = {"input_files": _build_inputs(folder)}
                    if action == "add":
                        sums.write_bytes(b"")
                    else:
                        sums.unlink()
                    runner = Mock()
                    runner.verify_modules.side_effect = ValueError("Module cache integrity check failed")
                    errors = _verify_build(runner, folder, analysis)
                    self.assertEqual([e["code"] for e in errors], ["build_integrity_failed"] * 2)
                    self.assertIn("Module cache integrity", errors[0]["message"])
                    self.assertIn(sums.as_posix(), errors[1]["message"])


class AnalysisMappingTests(unittest.TestCase):
    def setUp(self):
        self.profile = json.loads((ROOT / "tests/fixtures/registry/CVE-2019-11254/2.json").read_bytes())
        self.component = self.profile["components"][0]
        self.scenario = self.profile["scenarios"][0]

    def test_condition_and_binding_identifiers_are_not_capability_names(self):
        scenario = self.scenario
        remap = {"unmarshal": "parser_call", "input": "payload", "actor": "client"}
        for binding in scenario["bindings"]:
            binding["id"] = remap[binding["id"]]
            if "of" in binding["selector"]:
                binding["selector"]["of"] = remap[binding["selector"]["of"]]
        for condition in scenario["conditions"]:
            condition["id"] = "renamed_" + condition["id"]
            for key in ("subject", "at", "actor"):
                if key in condition["parameters"]:
                    condition["parameters"][key] = remap[condition["parameters"][key]]
        plan = scenario_plan(scenario, self.component)
        candidate = {"id": "one-call", "bindings": {"context": {"id": "one-context"}},
                     **{key: {"status": value, "reason": "scoped fact", "evidence": []}
                        for key, value in (("operation", "TRUE"), ("control", "FALSE"), ("shape", "UNKNOWN"))}}
        facts = map_conditions(scenario, plan, candidate)
        self.assertEqual([f["value"] for f in facts.values()], ["TRUE", "FALSE", "UNKNOWN"])
        self.assertEqual(set(facts), {"renamed_called", "renamed_controlled", "renamed_shape"})
        self.assertEqual(plan["operation"], "parser_call")

    def test_unregistered_class_is_unknown(self):
        self.scenario["conditions"][2]["parameters"]["expected"]["literal"] = "other.class"
        candidate = {"id": "c", "bindings": {"context": {"id": "ctx"}},
                     "shape": {"status": "TRUE", "reason": "different class", "evidence": []}}
        facts = map_conditions(self.scenario, scenario_plan(self.scenario, self.component), candidate)
        self.assertEqual(facts["shape"]["value"], "UNKNOWN")

    def test_unresolved_binding_context_is_unknown_not_a_loader_error(self):
        facts = map_conditions(self.scenario, scenario_plan(self.scenario, self.component),
                               {"id": "unresolved", "bindings": {}})
        self.assertTrue(all(f["value"] == "UNKNOWN" for f in facts.values()))

    def test_hypothesis_does_not_promote_true_or_false_observations(self):
        self.scenario["conditions"][2]["support"]["basis"] = "hypothesis"
        for status in ("TRUE", "FALSE", "UNKNOWN"):
            observation = {"status": status, "reason": "Concrete code observation", "evidence": ["observation:1"]}
            candidate = {"id": "c", "bindings": {"context": {"id": "ctx"}}, "shape": observation}
            fact = map_conditions(self.scenario, scenario_plan(self.scenario, self.component), candidate,
                                  profile_path="profiles/2.json", scenario_pointer="/scenarios/3")["shape"]
            self.assertEqual(fact["value"], "UNKNOWN")
            self.assertEqual(fact["analyzer_observation"], observation)
            self.assertEqual(fact["diagnostics"][0]["pointer"], "/scenarios/3/conditions/2/support/basis")
            self.assertEqual(fact["diagnostics"][0]["path"], "profiles/2.json")
        self.assertEqual(observation["status"], "UNKNOWN")

    def test_range_conflict_does_not_discard_sca_version_mismatch(self):
        self.component["affected"]["intervals"][0]["upper"]["inclusive"] = True
        module = {"Path": "gopkg.in/yaml.v2", "Version": "v2.2.8"}
        result = module_applicability({"version": "v2.2.7"}, self.component,
                                     SimpleNamespace(modules=[module]), {"run_status": "OK", "modules": [module]},
                                     profile_path="profiles/2.json", component_pointer="/components/4")
        self.assertEqual(result["value"], "UNKNOWN")
        self.assertEqual([d["code"] for d in result["diagnostics"]],
                         ["sca_build_version_mismatch", "fixed_release_affected"])
        self.assertEqual(result["diagnostics"][1]["pointer"], "/components/4/affected/fixed_releases/0")
        self.assertEqual(result["diagnostics"][1]["interval_pointer"], "/components/4/affected/intervals/0")

    def test_replacement_or_unloaded_package_cannot_authorize_version_exclusion(self):
        finding = {"version": "v2.2.7", "affected_versions": []}
        module = {"Path": "gopkg.in/yaml.v2", "Version": "v2.2.8"}
        runner = SimpleNamespace(modules=[module])
        loaded = {"run_status": "OK", "modules": [module]}
        result = module_applicability(finding, self.component, runner, loaded)
        self.assertEqual(result["value"], "FALSE")
        self.assertTrue(result["version_mismatch"])
        self.assertEqual(module_applicability(finding, self.component, runner, {"run_status": "OK", "modules": []})["value"], "UNKNOWN")
        replacement = {**module, "Replace": {"Path": "../local-yaml"}}
        self.assertEqual(module_applicability(finding, self.component, SimpleNamespace(modules=[replacement]), loaded)["value"], "UNKNOWN")

    def test_only_profile_range_controls_version_decision(self):
        finding = {"version": "v9.0.0", "affected_versions": [{"version": "v2.2.7", "status": "unaffected"}]}
        module = {"Path": "gopkg.in/yaml.v2", "Version": "v2.2.7"}
        result = module_applicability(finding, self.component, SimpleNamespace(modules=[module]),
                                      {"run_status": "OK", "modules": [module]})
        self.assertEqual(result["value"], "TRUE")
        self.assertEqual(result["sca_affected_versions"], finding["affected_versions"])


if __name__ == "__main__":
    unittest.main()
