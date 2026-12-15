"""Package-scoped advisories distinguish missing imports from proof of unsafe use."""
import json
from pathlib import Path
from types import SimpleNamespace
from unittest import TestCase, skipUnless
from unittest.mock import Mock

from postsca.analyze import _assess_versions, _check_scenarios
from postsca.engine import evaluate_scenario
from postsca.go_runner import GoRunner
from postsca.planner import check_scenario
from postsca.profile_validation import validate_profile
from tests.test_analyze import GO, ROOT


MODULE = "example.org/planner-scope"


def profile_for(paths):
    condition = {"id": "affected_packages", "kind": "environment",
                 "parameters": {"subject": "build", "at": "build", "feature": "go.build.packages",
                                "operator": "contains_any", "expected": {"literal": paths}},
                 "support": {"basis": "fact"}}
    scenario = {"id": "warning", "effect": "unsafe_package_use", "component_refs": ["module"],
                "bindings": [{"id": "build", "kind": "context", "selector": {"kind": "root_context", "name": "build"}}],
                "conditions": [condition], "logic": {"condition": condition["id"]}}
    return {"components": [{"id": "module", "ecosystem": "Go", "name": MODULE}], "scenarios": [scenario]}


def check(paths, session):
    return check_scenario(profile_for(paths), 0, 0, {"path": "profile.json"}, "TRUE", session)


class PackageGraphTests(TestCase):
    def session(self, packages, outside):
        graph = {"command_ref": "/analysis/commands/1", "roots": {MODULE}, "packages": packages}
        return SimpleNamespace(snapshot_id="open-snapshot", project_ref={"package": ".", "tags": [], "directory": "."},
                               operation_scope={"initial_packages": [MODULE], "outside_initial_packages": outside},
                               runner=SimpleNamespace(build_package_graph=graph))

    def test_exact_paths_and_module_ownership(self):
        path = MODULE + "/sample"
        paths = {MODULE: MODULE, path: MODULE + "/sample", path + "/sub": MODULE}
        scenario = check([path, MODULE + "/other"], self.session(paths, list(paths)[1:]))
        result, = scenario["condition_results"]
        self.assertEqual((result["basis"]["code"], result["value"]), ("build_package_absent", "FALSE"))
        self.assertEqual(scenario["invariant_evaluation"]["decisive_conditions"], ["affected_packages"])
        self.assertEqual(scenario["verdict"], "EXCLUDED")
        self.assertEqual(result["inspected_scope"]["matched_packages"], [])

    def test_incomplete_or_changed_graph_never_proves_absence(self):
        session = self.session({MODULE: MODULE}, [MODULE + "/changed"])
        for error in (None, "Package could not be loaded"):
            with self.subTest(error=error):
                if error:
                    session.runner.build_package_graph["error"] = error
                scenario = check([MODULE + "/changed"], session)
                result, = scenario["condition_results"]
                self.assertEqual((result["value"], scenario["verdict"]), ("UNKNOWN", "UNKNOWN"))
                self.assertFalse(result["inspected_scope"]["complete"])
                self.assertEqual(result["basis"]["code"], "package_graph_incomplete")

    def test_graph_disagreement_outside_the_requested_packages_blocks_absence(self):
        session = self.session({MODULE: MODULE}, [MODULE + "/unrelated"])
        scenario = check([MODULE + "/required"], session)
        observation, = scenario["condition_results"]
        self.assertEqual((observation["value"], observation["basis"]["code"]), ("UNKNOWN", "package_graph_incomplete"))
        self.assertEqual(scenario["verdict"], "UNKNOWN")

    def test_package_prerequisites_across_the_advisory_range(self):
        first, second = MODULE + "/first", MODULE + "/second"
        profile = profile_for([first])
        profile.update(schema_version="0.4.25", catalog_version="0.3.21")
        alternative = profile_for([second])["scenarios"][0]
        alternative["id"] = "other_route"
        profile["scenarios"].append(alternative)
        profile["components"][0]["affected"] = {
            "scheme": "go", "mode": "ranges", "fixed_releases": ["v1.3.0"],
            "intervals": [{"lower": {"value": "v1.0.0", "inclusive": True},
                           "upper": {"value": "v1.3.0", "inclusive": False}}]}

        def analyze(version, dependencies):
            packages = {path: MODULE for path in [MODULE, *dependencies]}
            session = self.session(packages, dependencies)
            session.runner.modules = [{"Path": MODULE, "Version": version}]
            inventory = {"modules": session.runner.modules, "run_status": "OK"}
            finding = {"version": version, "ecosystem": "Go", "component_name": MODULE,
                       "source_refs": [], "profile": {"path": "profile.json"}}
            rows = []
            selected = _assess_versions([finding], [profile], rows, session.runner, inventory, session.snapshot_id)
            _check_scenarios(selected, session.runner, session)
            return rows[0]

        for version in ("v1.0.0", "v1.2.9"):
            with self.subTest(version=version):
                both_absent = analyze(version, [])
                self.assertEqual(both_absent["applicability"]["value"], "TRUE")
                self.assertEqual([s["verdict"] for s in both_absent["scenarios"]], ["EXCLUDED", "EXCLUDED"])
                self.assertEqual(both_absent["cve_result"]["verdict"], "EXCLUDED")
                second_present = analyze(version, [second])
                self.assertEqual([s["verdict"] for s in second_present["scenarios"]], ["EXCLUDED", "UNKNOWN"])
                self.assertEqual(second_present["cve_result"]["verdict"], "UNKNOWN")
        profile["coverage"] = {"open_areas": [{"id": "other", "kind": "scenario", "component": "module"}]}
        self.assertEqual(analyze("v1.2.9", [])["cve_result"]["reason_code"], "open_scenario_coverage")
        self.assertEqual(analyze("v1.3.0", [second])["cve_result"]["reason_code"], "version_not_affected")

    def test_go_list_incomplete_or_empty_metadata_is_not_a_complete_graph(self):
        for output in ('{"ImportPath":"broken","Incomplete":true}', ""):
            with self.subTest(output=output):
                runner = GoRunner.__new__(GoRunner)
                runner.go, runner.tags, runner.package = "go", ["tagged"], "./cmd"
                runner.project, runner.target_env, runner.commands = Path("."), {"GOOS": "linux"}, []
                runner.run = Mock(return_value=output)
                self.assertIn("error", runner.build_package_graph)
                runner.run.assert_called_once()
                self.assertIn("-tags=tagged", runner.run.call_args.args[0])
                self.assertEqual(runner.run.call_args.kwargs["env"], runner.target_env)

    def test_package_membership_alone_cannot_be_a_positive_witness(self):
        scenario = profile_for([MODULE])["scenarios"][0]
        candidate = {"candidate_id": "build", "facts": {"affected_packages": {"value": "TRUE"}},
                     "joint_feasibility": "TRUE"}
        for effect in ("unsafe_package_use", "panic_or_crash", "proxy_bypass"):
            with self.subTest(effect=effect):
                result = evaluate_scenario({**scenario, "effect": effect}, [candidate], applicability="TRUE")
                self.assertEqual((result["verdict"], result["reason_code"]), ("UNKNOWN", "package_presence_only"))
                self.assertEqual(result["candidates"][0]["verdict"], "UNKNOWN")
        # A separately sufficient behavioral alternative can provide a joint witness.
        scenario["effect"] = "panic_or_crash"
        scenario["conditions"].append({"id": "acted", "kind": "operation"})
        package = scenario["logic"]
        scenario["logic"] = {"any": [package, {"all": [package, {"condition": "acted"}]}]}
        candidate["facts"]["acted"] = {"value": "TRUE"}
        self.assertEqual(evaluate_scenario(scenario, [candidate], applicability="TRUE")["verdict"], "EXPLOITATION_POSSIBLE")

    def test_package_presence_with_conflicting_build_wide_absence_is_unknown(self):
        scenario = profile_for([MODULE])["scenarios"][0]
        candidate = {"candidate_id": "build", "facts": {"affected_packages": "TRUE"}, "joint_feasibility": "TRUE"}
        invariant = {"affected_packages": {"value": "FALSE", "proof_ref": "/graph"}}
        result = evaluate_scenario(scenario, [candidate], applicability="TRUE", invariant_facts=invariant)
        self.assertEqual((result["verdict"], result["reason_code"]), ("UNKNOWN", "conflicting_evidence"))
        self.assertEqual(result["candidates"][0]["reason_code"], "package_presence_only")
        self.assertNotIn("witnesses", result)

    def test_behavior_from_another_candidate_does_not_upgrade_package_presence(self):
        scenario = profile_for([MODULE])["scenarios"][0]
        scenario["conditions"].append({"id": "acted", "kind": "operation"})
        scenario["logic"] = {"any": [scenario["logic"], {"condition": "acted"}]}
        candidate = {"candidate_id": "build", "joint_feasibility": "TRUE",
                     "facts": {"affected_packages": "TRUE", "acted": {"value": "TRUE", "candidate_id": "other"}}}
        result = evaluate_scenario(scenario, [candidate], applicability="TRUE")
        self.assertEqual((result["verdict"], result["reason_code"]), ("UNKNOWN", "package_presence_only"))
        self.assertNotIn("witnesses", result)

    @skipUnless(GO, "Go is required for the executed call coverage check")
    def test_executed_absence_needs_agreement_with_the_independent_package_graph(self):
        fixture = ROOT / "tests/fixtures/planner-any"
        profile = json.loads((fixture / "profiles/alternatives/1.json").read_bytes())
        profile["scenarios"][1]["conditions"][0]["parameters"]["state"] = "executed"
        runner = GoRunner(fixture / "app", go=GO, cache=ROOT / ".postsca-cache")
        runner.build_helper()
        graph = runner.build_package_graph
        self.assertNotIn("error", graph)
        incomplete = {"error": "A dependency could not be loaded"}
        different_packages = {"packages": {**graph["packages"], "example.org/other": "example.org/other"}}
        target_present = {"packages": {**graph["packages"], "golang.org/x/sync/errgroup": "golang.org/x/sync"}}
        with runner.open_session() as session:
            for i, change in enumerate((incomplete, different_packages, target_present, {"roots": set()})):
                with self.subTest(change=change):
                    runner.build_package_graph = {**graph, **change}
                    result = check_scenario(profile, 1, i, {"path": "profile.json"}, "TRUE", session)
                    row, = result["condition_results"]
                    self.assertEqual((row["status"], row["basis"]["code"]), ("FALSE", "declaring_package_absent"))
                    self.assertFalse(row["inspected_scope"]["covers_typed_build"])
                    self.assertEqual((row["value"], row["effective_basis"]["code"]), ("UNKNOWN", "package_graph_incomplete"))
                    fact, = result["fact_ledger"]["facts"]
                    self.assertEqual((fact["value"], result["verdict"]), ("UNKNOWN", "UNKNOWN"))

    @skipUnless(GO, "Go is required for the selected-build package graph control")
    def test_real_selected_build_and_dependency_share_one_inventory(self):
        project = ROOT / "tests/fixtures/planner-scope/app"
        runner = GoRunner(project, go=GO, cache=ROOT / ".postsca-cache", package="./sub", tags=("nosecond",))
        runner.build_helper()
        with runner.open_session() as session:
            present = check([MODULE + "/sub"], session)
            absent = check([MODULE], session)
        self.assertEqual((present["verdict"], present["reason_code"]), ("UNKNOWN", "package_presence_only"))
        self.assertEqual(present["condition_results"][0]["inspected_scope"]["matched_packages"], [MODULE + "/sub"])
        self.assertEqual(absent["verdict"], "EXCLUDED")
        graph_commands = [item for item in runner.commands if "-deps" in item["command"]]
        command, = graph_commands
        self.assertIn("-tags=nosecond", command["command"])
        self.assertEqual(command["command"][-1], "./sub")

    @skipUnless(GO, "Go is required for execution checks through the legacy collector")
    def test_legacy_auto_excludes_impossible_execution(self):
        fixture = ROOT / "tests/fixtures/planner-any"
        profile = json.loads((fixture / "profiles/alternatives/1.json").read_bytes())
        profile.update(schema_version="0.2.0", catalog_version="0.2.0",
                       **{"$schema": "urn:vkr:cve-profile:schema:0.2.0"})
        scenario = profile["scenarios"][1]
        scenario["conditions"][0]["parameters"]["state"] = "executed"
        profile["scenarios"] = [scenario]
        self.assertFalse(validate_profile(profile))
        runner = GoRunner(fixture / "app", go=GO, cache=ROOT / ".postsca-cache")
        runner.build_helper()
        finding = {"applicability": {"value": "TRUE"}, "expected_scenario_ids": [scenario["id"]],
                   "profile": {"path": "profile.json"}, "scenarios": []}
        with runner.open_session() as session:
            _check_scenarios([(0, finding, profile, profile["components"][0])], runner, session, mode="auto")
        result, = finding["scenarios"]
        self.assertEqual((result["collection_mode"], result["verdict"]), ("legacy_collector", "EXCLUDED"))
        self.assertEqual(finding["cve_result"]["verdict"], "EXCLUDED")
