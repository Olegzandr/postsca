import base64
from copy import deepcopy
import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from zipfile import ZipFile

from postsca.engine import evaluate_scenario
from postsca.exclusion_coverage import build_coverage_receipts
from postsca.manual_review import review_priority


class BuildScopedAlternativesTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        directory = Path(temp.name)
        self.module = name = "example.org/library"
        filename = name + "@v1.0.1/api.go"
        source = b"package library\nfunc A() {}\nfunc B() {}\n"
        digest = hashlib.sha256(source).hexdigest()
        go_sum = "h1:" + base64.b64encode(hashlib.sha256(f"{digest}  {filename}\n".encode()).digest()).decode()
        with ZipFile(directory / "v1.0.1.zip", "w") as archive:
            archive.writestr(filename, source)
        module = {"Path": name, "Version": "v1.0.1", "Sum": go_sum, "GoMod": str(directory / "v1.0.1.mod"),
                  "Dir": str(directory)}
        graph = {"roots": {"app"}, "packages": {"app": "app", name: name}, "command_ref": "/analysis/commands/4"}
        self.session = SimpleNamespace(snapshot_id="current", runner=SimpleNamespace(modules=[module], build_package_graph=graph),
            inventory={"modules": [deepcopy(module)]}, operation_scope={"initial_packages": ["app"],
            "outside_initial_packages": [name], "opaque_initial_packages": [], "outside_executable_builds": []})
        self.profile = {"components": [{"id": "module", "name": name}]}
        guard = {"component": "module", "version": "v1.0.1", "go_sum": go_sum, "entry_points": ["a", "b"]}
        self.scenario = {"id": "s", "bindings": [], "logic": {"all": [{"condition": "common"},
            {"any": [{"condition": "a"}, {"condition": "b"}], "exclusion_coverage": guard}]}}
        self.rows, self.ledger = [], {"facts": []}
        for op in ("a", "b"):
            selector = {"package": name, "names": [op.upper()]}
            self.scenario["bindings"].append({"id": op, "selector": selector})
            proof = {"module": name, "package": name, "symbol": op.upper(), "calls_complete": True,
                     "states_complete": True, "scope_evidence": [0]}
            self.rows.append({"request_id": op, "operation_binding": op, "inspected_scope": {"covers_typed_build": True},
                "basis": {"code": "typed_call_absent", "call_coverage": proof, "evidence": [
                {"file": str(directory / "api.go"), "sha256": digest, "function": name + ".<source-scope>"}]}})
            self.ledger["facts"].append({"request_id": op, "proof_ref": "/results/" + op, "scope": {
                "kind": "all_applicable_calls"}, "snapshot_id": "current", "value": "FALSE"})

    def check(self, **overrides):
        receipts = build_coverage_receipts(self.profile, self.scenario, "/scenarios/0", self.rows, self.ledger, self.session)
        values = {"a": "FALSE", "b": "FALSE", **overrides}
        facts = {key: {"value": value, "proof_ref": "/facts/" + key} for key, value in values.items()}
        return evaluate_scenario(self.scenario, [], applicability="TRUE", invariant_facts=facts,
                                 scenario_pointer="/scenarios/0", exclusion_coverage=receipts)

    def test_exact_release_and_both_receipts_close_only_a_false_disjunction(self):
        checked = self.check()
        self.assertEqual(checked["verdict"], "EXCLUDED")
        receipt, = checked["exclusion_coverage"]
        self.assertEqual(receipt["entry_point_receipts"], {"a": "/results/a", "b": "/results/b"})
        self.assertEqual(checked["invariant_evaluation"]["decisive_conditions"], ["a", "b"])
        self.assertEqual(self.check(b="UNKNOWN")["verdict"], "UNKNOWN")
        self.assertEqual(self.check(b="TRUE")["verdict"], "UNKNOWN")

    def test_release_mismatch_requires_coverage_only_for_the_guarded_group(self):
        self.session.runner.modules[0]["Version"] = "v1.0.0"
        result = self.check()
        self.assertEqual(result["verdict"], "UNKNOWN")
        self.assertIn("v1.0.0", result["exclusion_coverage"][0]["reason"])
        self.assertEqual(self.check(common="FALSE")["verdict"], "EXCLUDED")

    def test_linked_operations_require_reviewed_release_and_exact_compiled_sources(self):
        digest = self.rows[0]["basis"]["evidence"][0]["sha256"]
        record = {}
        self.session.runner.commands = [record]
        self.session.record = record
        self.session.executable_operations_supported = True
        proof = {"absent_operations": [[self.module, self.module, n] for n in ("A", "B")],
                 "operation_package_files": {self.module: {"api.go": digest}}}
        self.session.executable_scope = lambda: proof
        self.ledger["facts"] = []
        self.scenario["conditions"] = []
        for id, row in zip(("a", "b"), self.rows):
            row.update(condition_id=id, value="UNKNOWN")
            self.scenario["conditions"].append({"id": id, "kind": "operation", "support": {"basis": "derived"},
                                                "parameters": {"subject": id, "state": "reachable"}})
        self.assertEqual(self.check()["exclusion_coverage"][0]["status"], "complete")
        proof["operation_package_files"][self.module]["api.go"] = "0" * 64
        self.assertEqual(self.check()["verdict"], "UNKNOWN")
        proof["operation_package_files"][self.module]["api.go"] = digest
        self.scenario["conditions"][1]["parameters"]["state"] = "present"
        self.assertEqual(self.check()["verdict"], "UNKNOWN")
        self.scenario["conditions"][1]["parameters"]["state"] = "reachable"
        self.rows[1]["value"] = "TRUE"
        self.assertEqual(self.check()["verdict"], "UNKNOWN")
        self.rows[1]["value"] = "UNKNOWN"
        self.session.runner.modules[0]["Version"] = "v1.0.2"
        self.assertEqual(self.check()["verdict"], "UNKNOWN")

    def test_manual_review_explains_open_group_from_the_selected_build(self):
        self.session.inventory["modules"][0]["Replace"] = {"Dir": "."}
        result = self.check()
        result["profile_pointer"] = "/scenarios/0"
        self.scenario.update(effect="unknown", title="Test operation", conditions=[
            {"id": key, "kind": "source_stated", "parameters": {"statement": key}, "support": {"basis": "stated"}}
            for key in ("common", "a", "b")])
        row = {"profile": {"status": "selected"}, "applicability": {"value": "TRUE"}, "scenarios": [result],
               "cve_result": {"verdict": "UNKNOWN", "reason": result["reason"]}}
        review = review_priority(row, {"scenarios": [self.scenario]}, 0)
        questions = [q for q in review["questions"] if q.get("logic_pointer") == "/scenarios/0/logic/all/1"]
        self.assertEqual(questions[0]["reason"], result["exclusion_coverage"][0]["reason"])
        self.assertEqual(review["priority"], "normal")

    def test_release_package_gate_requires_matching_graph_sources_and_absence(self):
        guard = self.scenario["logic"]["all"][1]["exclusion_coverage"]
        guard["entry_points"] = ["a"]
        self.scenario["logic"]["all"][1]["any"] = [{"condition":"a"}]
        paths = [self.module + "/processing"]
        self.scenario["conditions"] = [{"id":"a","kind":"environment","support":{"basis":"derived"},
                                       "parameters":{"feature":"go.build.packages","operator":"contains_any",
                                                     "expected":{"literal":paths}}}]
        digest = self.rows[0]["basis"]["evidence"][0]["sha256"]
        signature = hashlib.sha256(f"api.go {digest}\n".encode()).hexdigest()
        members = {self.module: [signature, "api.go"]}
        self.session.executable_scope = lambda: {"compiled_package_members":members}
        row = dict(condition_id="a", request_id="q", selected_handler="go.build.packages", value="FALSE",
                   basis={}, inspected_scope=dict(complete=True,snapshot_id="current",
                                                  component_modules=[self.module],requested_packages=paths,matched_packages=[]))
        def status():
            return build_coverage_receipts(self.profile,self.scenario,"/scenarios/0",[row],self.ledger,self.session)[0]["status"]
        self.assertEqual(status(),"complete")
        row["inspected_scope"]["requested_packages"] = [self.module + "/other"]
        self.assertEqual(status(),"unverified")
        row["inspected_scope"]["requested_packages"] = paths
        paths[0] = self.module
        self.assertEqual(status(),"unverified")
        paths[0] = self.module + "/processing"
        members[self.module][0] = "0"*64
        self.assertEqual(status(),"unverified")
        members[self.module][0] = signature
        row["value"] = "TRUE"
        self.assertEqual(status(),"unverified")
        row["value"] = "FALSE"
        self.session.runner.modules[0]["Version"] = "v1.0.2"
        self.assertEqual(status(),"unverified")

    def test_incomplete_scope_and_unresolved_second_operation_remain_open(self):
        self.session.runner.build_package_graph["packages"]["extra"] = "extra"
        self.assertEqual(self.check()["exclusion_coverage"][0]["status"], "unverified")
        del self.session.runner.build_package_graph["packages"]["extra"]
        self.ledger["facts"][1]["snapshot_id"] = "stale"
        result = self.check()
        self.assertEqual(result["verdict"], "UNKNOWN")
        self.assertIn("for: b", result["exclusion_coverage"][0]["reason"])

    def test_replaced_module_modified_source_or_checksum_cannot_close_group(self):
        self.session.inventory["modules"][0]["Replace"] = {"Dir": "."}
        self.assertEqual(self.check()["verdict"], "UNKNOWN")
        del self.session.inventory["modules"][0]["Replace"]
        self.rows[0]["basis"]["evidence"][0]["sha256"] = "0" * 64
        self.assertIn("api.go", self.check()["exclusion_coverage"][0]["reason"])
        with ZipFile(Path(self.session.runner.modules[0]["GoMod"]).with_suffix(".zip"), "w") as archive:
            archive.writestr(self.module + "@v1.0.1/api.go", b"package library")
        self.assertIn("checksum", self.check()["exclusion_coverage"][0]["reason"])

    def test_proven_branch_can_still_confirm_a_candidate_without_negative_coverage(self):
        candidate = {"facts": {"a": "TRUE", "common": "TRUE"}, "joint_feasibility": "TRUE"}
        self.assertEqual(evaluate_scenario(self.scenario, [candidate], applicability="TRUE")["verdict"],
                         "EXPLOITATION_POSSIBLE")
        candidate["facts"] = {"a": "FALSE", "b": "FALSE"}
        self.assertEqual(evaluate_scenario(self.scenario, [candidate], applicability="TRUE",
                                          search_complete=True, states_complete=True)["verdict"], "UNKNOWN")
