import copy
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
import unittest

from postsca.domain_observations import observe_domain_properties
from postsca.engine import evaluate_scenario
from postsca.external_inputs import IDENTITY
from postsca.reviewed_inputs import reviewed_candidates, reviewed_frames
from postsca.scoped_facts import build_fact_ledger, condition_row
from postsca.target_context import match_source_review


class ReviewedInputTests(unittest.TestCase):
    def setUp(self):
        project = Path.cwd()
        op = ["example.org/demo", "example.org/demo", "Read"]
        site = {"file": "reader.go", "function": "demo.ReadInput", "line": 8, "column": 4, "sha256": "a" * 64}
        self.linked_site = {**site, "file": str(project / site["file"])}
        self.inventory = {"elf_sha256": "b" * 64, "inline_calls": [{"operation": op, "site": self.linked_site}]}
        self.profile = {"profile_id": "demo", "revision": 1, "schema_version": "0.4.24", "catalog_version": "0.3.21",
                        "components": [{"id": "lib", "name": op[0]}]}
        self.selection = {"sha256": "c" * 64}
        self.scenario = {"id": "read", "bindings": [
            {"id": "call", "selector": {"kind": "symbol", "component": "lib", "package": op[1], "names": [op[2]]}},
            {"id": "label", "selector": {"kind": "domain_object", "type": "web.host.conversion", "context": "call"}}],
            "conditions": [{"id": "present", "kind": "operation", "parameters": {"subject": "call", "state": "present"}},
                           {"id": "part", "kind": "domain_property", "support": {"basis": "stated", "evidence": []},
                            "parameters": {"subject": "label", "property": "web.idna.label_encoding",
                                           "operator": "eq", "expected": {"literal": "literal"}}}],
            "logic": {"all": [{"condition": "present"}, {"condition": "part"}]}}
        note = "The selected reader accepts an ordinary literal label at this call."
        self.value = {"assertion": "jointly_admissible_at_call", "profile_sha256": self.selection["sha256"],
                      "elf_sha256": self.inventory["elf_sha256"], "operation": op, "site": site,
                      "review": note, "review_sha256": hashlib.sha256(note.encode()).hexdigest(),
                      "object_type": "web.host.conversion", "properties": {"web.idna.label_encoding": "literal"}}
        self.record = {"eligible": True, "root": "build", "path": ["reviewed_call_input", "demo", "1", "read", "label"],
                       "id": "proof", "pointer": "/values/0", "provenance": {"origin": "target"}}
        self.session = SimpleNamespace(snapshot_id="S", source_review={"values": [self.record], "sha256": "ctx"},
                                       runner=SimpleNamespace(project=project), executable_operations_supported=True,
                                       executable_scope=lambda: self.inventory)

    def frames(self):
        self.record["value_json"] = json.dumps(self.value)
        return list(reviewed_frames(self.profile, self.scenario, self.selection, self.session))

    def verdict(self, *, status="passed", call_line=8):
        frames = self.frames()
        rows = [condition_row(c, i, "/scenarios/0", str(i), "S") for i, c in enumerate(self.scenario["conditions"])]
        rows[0].update(value="TRUE", status="TRUE", completion="completed", selected_handler="operation.present",
                       operation_binding="call", basis={"code": "typed_call_present", "reason": "typed",
                                                        "evidence": [{**self.linked_site, "line": call_line}]})
        observe_domain_properties(self.profile, self.scenario, rows, self.session, frames)
        ledger = build_fact_ledger(self.scenario, {"condition_results": rows}, finding_index=0, scenario_index=0, snapshot_id="S")
        candidates = list(reviewed_candidates(ledger, frames, self.scenario["logic"]))
        return evaluate_scenario(self.scenario, candidates, applicability="TRUE", joint_observations=ledger["joint_observations"],
                                 positive_sufficiency={"status": status})["verdict"]

    def test_explicit_source_review_supports_only_the_same_call(self):
        self.assertEqual(self.verdict(), "EXPLOITATION_POSSIBLE")
        self.assertEqual(self.verdict(call_line=9), "UNKNOWN")
        self.assertEqual(self.verdict(status="unverified"), "UNKNOWN")
        self.session.source_review = None
        self.assertEqual(self.verdict(), "UNKNOWN")

    def test_stale_mismatched_or_unbound_artifact_is_ignored(self):
        original = copy.deepcopy(self.value)
        for field, value in [("profile_sha256", "d" * 64), ("elf_sha256", "f" * 64), ("review", "other"),
                             ("operation", ["elsewhere", "elsewhere", "Read"]), ("object_type", "another"),
                             ("site", {**self.value["site"], "column": 7}),
                             ("site", {**self.value["site"], "file": "../reader.go"})]:
            with self.subTest(field=field, value=value):
                self.value = {**original, field: value}
                self.assertEqual(self.frames(), [])

    def test_duplicate_and_extra_constraints_are_not_joint_proofs(self):
        self.session.source_review["values"].append(self.record)
        self.assertEqual(self.verdict(), "UNKNOWN")
        self.session.source_review["values"].pop()
        self.scenario["constraints"] = [{"kind": "another_obligation"}]
        self.assertEqual(self.verdict(), "UNKNOWN")

    def test_dependency_site_needs_exact_selected_caller_module(self):
        dep = {"path": "example.org/consumer", "version": "v1.2.0"}
        folder = self.session.runner.project / "module-cache" / "consumer"
        self.linked_site["file"] = str(folder / "reader.go")
        self.session.inventory = {"modules": [{"Path": dep["path"], "Version": dep["version"], "Dir": str(folder)}]}
        self.inventory["inline_calls"][0]["caller_module"] = {**dep, "file": "reader.go"}
        self.assertEqual(self.frames(), [])
        self.value["caller_module"] = dep.copy()
        self.assertEqual(self.verdict(), "EXPLOITATION_POSSIBLE")
        self.value["caller_module"]["version"] = "v1.2.1"
        self.assertEqual(self.frames(), [])
        self.value["caller_module"] = dep
        self.session.inventory["modules"][0]["Replace"] = {"Dir": "other"}
        self.assertEqual(self.frames(), [])

    def test_build_configuration_and_source_identity_must_all_match(self):
        context = {k: "selected-" + k for k in IDENTITY}
        for field in IDENTITY:
            with self.subTest(field=field):
                session = SimpleNamespace(context_identity=context)
                other = {**context, field: "another"}
                match_source_review(other, session)
                self.assertEqual(other["status"], "identity_mismatch")
                self.assertFalse(hasattr(session, "source_review"))
        session = SimpleNamespace(context_identity=context.copy())
        match_source_review(context, session)
        self.assertEqual(session.source_review["status"], "matched")
        self.assertFalse(hasattr(session, "context_info"))

    def test_review_cannot_discharge_a_separate_runtime_requirement(self):
        self.scenario["logic"]["all"].append({"condition": "runtime_decision"})
        self.assertEqual(self.verdict(), "UNKNOWN")

    def test_missing_and_nonmatching_values_cannot_exclude(self):
        for properties in [{}, {"web.idna.label_encoding": "punycode"}, {"web.input.origin": "untrusted_peer"}]:
            with self.subTest(properties=properties):
                self.value["properties"] = properties
                self.assertEqual(self.verdict(), "UNKNOWN")
