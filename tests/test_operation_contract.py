"""Shared wire examples and a real profile -> Python -> Go operation exchange."""

import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import unittest
from unittest import mock

from postsca.analysis_protocol import (
    ProtocolError, operation_request, validate_request, validate_response,
)
from postsca.go_runner import GoRunner
from postsca.profile_validation import validate_profile


ROOT = Path(__file__).resolve().parents[1]
CONTRACT = ROOT / "tests/fixtures/analysis"
PROJECT = ROOT / "tests/fixtures/operation"
GO = os.environ.get("POSTSCA_GO") or shutil.which("go")
if not GO and (ROOT / ".tools/go/bin/go.exe").is_file():
    GO = str(ROOT / ".tools/go/bin/go.exe")


def profile_fixture():
    return json.loads((CONTRACT / "operation-profile.json").read_bytes())


def selected(profile):
    scenario = profile["scenarios"][0]
    condition = next(c for c in scenario["conditions"] if c["kind"] == "operation")
    binding = next(b for b in scenario["bindings"] if b["id"] == condition["parameters"]["subject"])
    return scenario, condition, binding


def build_request(profile=None, *, request_id="profile-operation-1"):
    if profile is None:
        profile = profile_fixture()
    scenario, condition, _ = selected(profile)
    return operation_request(
        profile, scenario["id"], condition["id"], request_id=request_id,
        project_ref={"directory": str(PROJECT), "package": ".", "tags": []},
    )


class OperationContractTests(unittest.TestCase):
    def test_control_profile_passes_the_existing_profile_contract(self):
        self.assertEqual(validate_profile(profile_fixture()), [])

    def test_shared_json_fixture_validates_and_has_no_join_contract(self):
        # The Go protocol tests read these same bytes, not an independently
        # rewritten request/response example.
        fixture = json.loads((CONTRACT / "operation-exchange.json").read_bytes())
        validate_request(fixture["request"])
        validate_response(fixture["response"], fixture["request"])
        self.assertEqual(fixture["request"]["request_id"], fixture["response"]["request_id"])

    def test_builder_resolves_the_function_from_the_profile_without_mutation(self):
        profile = profile_fixture()
        original = copy.deepcopy(profile)
        scenario, condition, binding = selected(profile)
        request = build_request(profile)
        validate_request(request)
        self.assertEqual(request["protocol_version"], "1.0.0")
        self.assertEqual(request["condition"]["id"], condition["id"])
        self.assertEqual(request["condition"]["state"], condition["parameters"]["state"])
        self.assertEqual(request["condition"]["binding"]["id"], binding["id"])
        self.assertEqual(request["condition"]["binding"]["component_id"], binding["selector"]["component"])
        self.assertEqual(request["condition"]["binding"]["symbol"], "First")
        self.assertEqual(profile, original)
        self.assertTrue(scenario["id"])

    def test_legacy_profile_binding_uses_the_same_request_builder(self):
        for revision in (1, 2):
            with self.subTest(revision=revision):
                profile = json.loads((ROOT / f"tests/fixtures/registry/CVE-2019-11254/{revision}.json").read_bytes())
                request = build_request(profile)
                self.assertEqual(request["condition"]["binding"]["symbol"], "Unmarshal")
                self.assertEqual(request["condition"]["binding"]["module"], "gopkg.in/yaml.v2")
                self.assertEqual(request["condition"]["state"], "reachable")

    def test_unknown_protocol_version_and_missing_request_fields_are_rejected(self):
        baseline = build_request()
        for field in ("protocol_version", "request_id", "project_ref", "condition"):
            request = copy.deepcopy(baseline)
            request.pop(field)
            with self.subTest(missing=field), self.assertRaises(ProtocolError):
                validate_request(request)
        request = copy.deepcopy(baseline)
        request["protocol_version"] = "1.0.1"
        with self.assertRaises(ProtocolError):
            validate_request(request)
        request = copy.deepcopy(baseline)
        request["request_id"] = ""
        with self.assertRaises(ProtocolError):
            validate_request(request)

    def test_unsupported_extra_contract_fields_are_not_silently_accepted(self):
        for field in ("seed", "joint_feasibility"):
            request = build_request()
            request[field] = {}
            with self.subTest(field=field), self.assertRaises(ProtocolError):
                validate_request(request)

    def test_response_schema_distinguishes_forbidden_keys_from_evidence_text(self):
        fixture = json.loads((CONTRACT / "operation-exchange.json").read_bytes())
        response = fixture["response"]
        response["basis"]["evidence"] = [{
            "file": "stage2_joint_feasibility_review/seed/main.go", "line": 1, "column": 1,
            "function": "main.seed", "detail": "Source path contains joint_feasibility",
        }]
        validate_response(response, fixture["request"])
        for location in ((), ("basis",), ("basis", "evidence", 0)):
            for field in ("seed", "joint_feasibility"):
                with self.subTest(location=location, field=field):
                    changed = copy.deepcopy(response)
                    obj = changed
                    for key in location:
                        obj = obj[key]
                    obj[field] = {}
                    with self.assertRaisesRegex(ProtocolError, field):
                        validate_response(changed, fixture["request"])

    def test_profile_resource_pair_is_explicit_and_package_stays_in_project(self):
        profile = profile_fixture()
        profile["catalog_version"] = "0.1.2"
        with self.assertRaises(ProtocolError):
            build_request(profile)
        for package in ("../outside", "./../outside", "./nested/../../outside", "C:/outside"):
            request = build_request()
            request["project_ref"]["package"] = package
            with self.subTest(package=package), self.assertRaises(ProtocolError):
                validate_request(request)

    def test_response_version_and_request_id_must_match(self):
        fixture = json.loads((CONTRACT / "operation-exchange.json").read_bytes())
        for field, value in (("request_id", "unrelated-request"),
                             ("protocol_version", "0.9.0"), ("status", "PASS")):
            response = copy.deepcopy(fixture["response"])
            response[field] = value
            with self.subTest(field=field), self.assertRaises(ProtocolError):
                validate_response(response, fixture["request"])

    def test_builder_rejects_unresolved_ambiguous_or_unsupported_bindings(self):
        def missing_binding(profile):
            selected(profile)[1]["parameters"]["subject"] = "missing"

        def duplicate_binding(profile):
            scenario, _, binding = selected(profile)
            scenario["bindings"].append(copy.deepcopy(binding))

        def duplicate_scenario(profile):
            profile["scenarios"].append(copy.deepcopy(profile["scenarios"][0]))

        def duplicate_condition(profile):
            scenario, condition, _ = selected(profile)
            scenario["conditions"].append(copy.deepcopy(condition))

        def unknown_component(profile):
            selected(profile)[2]["selector"]["component"] = "missing"

        def duplicate_component(profile):
            profile["components"].append(copy.deepcopy(profile["components"][0]))

        def multiple_symbols(profile):
            selected(profile)[2]["selector"]["names"] = ["First", "Second"]

        def non_go_component(profile):
            profile["components"][0]["ecosystem"] = "npm"

        def argument_binding(profile):
            selected(profile)[2]["kind"] = "value"

        def extra_parameter(profile):
            selected(profile)[1]["parameters"]["extra"] = True

        for mutate in (missing_binding, duplicate_binding, duplicate_scenario,
                       duplicate_condition, unknown_component, duplicate_component,
                       multiple_symbols, non_go_component, argument_binding, extra_parameter):
            with self.subTest(case=mutate.__name__):
                profile = profile_fixture()
                scenario, condition, _ = selected(profile)
                scenario_id, condition_id = scenario["id"], condition["id"]
                mutate(profile)
                with self.assertRaises(ProtocolError):
                    operation_request(profile, scenario_id, condition_id, request_id="invalid-binding",
                                      project_ref={"directory": str(PROJECT), "package": ".", "tags": []})


@unittest.skipUnless(GO, "Go >=1.26 is required for the real operation protocol exchange")
class OperationExchangeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.runner = GoRunner(PROJECT, go=GO, cache=ROOT / ".postsca-cache")
        cls.runner.build_helper()

    def check(self, profile, request_id):
        scenario, condition, _ = selected(profile)
        return self.runner.check_operation(profile, scenario["id"], condition["id"], request_id=request_id)

    def test_exact_shared_fixture_request_round_trips_through_real_helper(self):
        fixture = json.loads((CONTRACT / "operation-exchange.json").read_bytes())
        request = fixture["request"]
        # Resolve the portable path; all other wire fields are the shared
        # fixture also decoded and executed by the Go tests.
        request["project_ref"]["directory"] = str(ROOT / request["project_ref"]["directory"])
        validate_request(request)
        raw = self.runner.run([str(self.runner.binary), "--operation"], self.runner.project,
                              env=self.runner.target_env, input_text=json.dumps(request))
        response = json.loads(raw)
        validate_response(response, request)
        self.assertEqual(response["request_id"], request["request_id"])
        self.assertEqual(response["status"], "TRUE", response)
        self.assertTrue(response["basis"]["evidence"])

    def test_transport_rejects_wrong_id_invalid_json_and_exit_status_mismatch(self):
        response = json.loads((CONTRACT / "operation-exchange.json").read_bytes())["response"]
        response["request_id"] = "transport-control"
        wrong_id = {**response, "request_id": "some-other-request"}
        erroneous = {**response, "status": "ERROR"}
        controls = (
            ("non-json", "not JSON", 0, "invalid JSON"),
            ("wrong-id", json.dumps(wrong_id), 0, "request_id"),
            ("error-exit-with-nonerror-report", json.dumps(response), 2, "exit code"),
            ("success-exit-with-error-report", json.dumps(erroneous), 0, "exit code"),
        )
        for name, raw, exit_code, message in controls:
            with self.subTest(case=name):
                process = subprocess.CompletedProcess([], exit_code, stdout=raw, stderr="")
                capabilities = json.loads((CONTRACT / "capabilities-exchange.json").read_bytes())["response"]
                with mock.patch.object(self.runner, "capabilities", return_value=capabilities), \
                        mock.patch("postsca.go_runner.subprocess.run", return_value=process) as invoke:
                    with self.assertRaisesRegex(ProtocolError, message):
                        self.check(profile_fixture(), "transport-control")
                    invoke.assert_called_once()

    def test_changing_only_profile_function_changes_the_real_go_check(self):
        before = {p.name: p.read_bytes() for p in PROJECT.iterdir() if p.is_file()}
        profile = profile_fixture()
        response = self.check(profile, "function-first")
        validate_response(response, build_request(profile, request_id="function-first"))
        self.assertEqual(response["status"], "TRUE", response)
        evidence = response["basis"]["evidence"]
        self.assertTrue(evidence)
        for item in evidence:
            path = Path(item["file"])
            self.assertTrue(path.is_file(), item)
            content = path.read_bytes()
            self.assertEqual(hashlib.sha256(content).hexdigest(), item["sha256"])
            self.assertGreaterEqual(item["line"], 1)
            self.assertLessEqual(item["line"], len(content.splitlines()))
        self.assertTrue(any(b"First" in Path(e["file"]).read_bytes().splitlines()[e["line"] - 1]
                            for e in evidence), evidence)

        selected(profile)[2]["selector"]["names"] = ["Second"]
        second = self.check(profile, "function-second")
        validate_response(second, build_request(profile, request_id="function-second"))
        self.assertEqual(second["status"], "FALSE", second)
        self.assertTrue(second["basis"]["reason"])
        self.assertEqual({p.name: p.read_bytes() for p in PROJECT.iterdir() if p.is_file()}, before)

    def test_reachability_and_execution_are_not_inferred_from_call_presence(self):
        for state in ("reachable", "executed"):
            with self.subTest(state=state):
                profile = profile_fixture()
                selected(profile)[1]["parameters"]["state"] = state
                response = self.check(profile, "unsupported-" + state)
                self.assertEqual(response["status"], "UNKNOWN", response)
                self.assertEqual(response["basis"]["code"], "unsupported", response)
                self.assertEqual(response["request_id"], "unsupported-" + state)
                self.assertTrue(response["basis"]["reason"])

if __name__ == "__main__":
    unittest.main()
