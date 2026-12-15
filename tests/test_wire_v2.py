"""Shared, committed examples of each stage-one query and both identity fields."""
import copy
import hashlib
import json
from pathlib import Path
import unittest

from postsca.analysis_protocol import ProtocolError
from postsca.go_runner import GoRunner
from postsca.wire_protocol import condition_request, joint_request, read_request, validate_request, validate_response
from tests.test_operation_contract import GO, ROOT


FIXTURES = ROOT / "tests/fixtures/analysis-v2"
PROJECT = ROOT / "tests/fixtures/bindings-operation"
FORMS = ("operation", "data_flow", "data_control", "data_property", "configuration",
         "environment", "authorization", "sequence", "protection", "joint_feasibility")


def fixture(name, *, local=False):
    request = read_request((FIXTURES / f"{name}.json").read_bytes())
    if local:
        request["project_ref"]["directory"] = str(ROOT / request["project_ref"]["directory"])
    return request


def key_and_operand_request():
    request = fixture("data_property", local=True)
    request["bindings"].append({"id": "entry", "kind": "value", "description": "Selected element",
                                "selector": {"kind": "element", "of": "payload", "key": {"literal": "entry"}}})
    request["condition"]["parameters"]["expected"] = {"binding": "entry", "feature": "value.length"}
    return request


def invalid_requests():
    joint = fixture("joint_feasibility", local=True)
    for name, index, field, invalid in (
            ("missing_case", 0, "cases", ["case-start", "unknown"]),
            ("self_order", 1, "after", "case-start"),
            ("unknown_instance_binding", 2, "bindings", ["origin", "missing"])):
        request = copy.deepcopy(joint)
        request["constraints"][index][field] = invalid
        yield name, request
    request = copy.deepcopy(joint)
    request["bindings"]["destination"] = "another-instance"
    yield "conflicting_instances", request
    request = copy.deepcopy(joint)
    request["condition"] = fixture("operation")["condition"]
    yield "joint_with_condition", request
    request = fixture("environment", local=True)
    request["external_refs"][0]["snapshot_id"] = "another-snapshot"
    yield "wrong_external_snapshot", request
    request = fixture("data_control", local=True)
    request["condition"]["parameters"]["at"] = "missing"
    yield "dangling_at", request
    request = fixture("protection", local=True)
    request["related_conditions"] = []
    yield "missing_property_descriptor", request
    request = key_and_operand_request()
    request["bindings"][-1]["selector"]["key"] = {"binding": "entry"}
    yield "cycle_via_operand_key", request
    request = key_and_operand_request()
    request["bindings"][-1]["selector"]["key"] = {"binding": "target"}
    yield "key_ref_to_operation", request
    request = key_and_operand_request()
    request["condition"]["parameters"]["expected"]["binding"] = "missing"
    yield "missing_additional_operand", request


class WireV2FixtureTests(unittest.TestCase):
    def test_all_nine_forms_and_joint_are_valid(self):
        self.assertEqual(set(FORMS), {p.stem for p in FIXTURES.glob("*.json")})
        for name in FORMS:
            with self.subTest(name=name):
                request = fixture(name)
                validate_request(request)
                if name == "joint_feasibility":
                    self.assertNotIn("condition", request)
                else:
                    self.assertEqual(request["condition"]["kind"], name)
                for link in request.get("external_refs", []):
                    path = ROOT / f"tests/fixtures/external-inputs/{link['kind']}.json"
                    self.assertEqual(link["sha256"], hashlib.sha256(path.read_bytes()).hexdigest())
                    self.assertEqual(link["snapshot_id"], json.loads(path.read_bytes())["snapshot_id"])

    def test_profile_builder_resolves_identical_condition_and_binding_closure(self):
        profile = json.loads((ROOT / "tests/fixtures/conditions-v030/complex-profile.json").read_bytes())
        for name in FORMS[:-1]:
            with self.subTest(name=name):
                wanted = fixture(name)
                if name == "data_control":
                    # Preserve the previously omitted source constraint. The
                    # original standalone wire examples remain valid bytes.
                    origin = fixture("data_flow")
                    wanted["related_conditions"] = [origin["condition"]]
                    by_id = {b["id"]: b for b in wanted["bindings"]}
                    by_id.update({b["id"]: b for b in origin["bindings"]})
                    wanted["bindings"] = list(by_id.values())
                options = {k: wanted[k] for k in ("request_id", "snapshot_id", "project_ref")}
                if "external_refs" in wanted:
                    options["external_refs"] = wanted["external_refs"]
                built = condition_request(profile, "all_forms", wanted["condition"]["id"], **options)
                # The profile grants no semantic significance to binding-list order.
                self.assertEqual(sorted(built["bindings"], key=lambda b: b["id"]),
                                 sorted(wanted["bindings"], key=lambda b: b["id"]))
                self.assertEqual(built["condition"], wanted["condition"])
                self.assertEqual(built.get("related_conditions", []), wanted.get("related_conditions", []))
                self.assertEqual(built.get("external_refs", []), wanted.get("external_refs", []))
                self.assertEqual(built["components"], wanted["components"])

    def test_manual_question_is_report_metadata_for_primary_and_related_conditions(self):
        profile = json.loads((ROOT / "tests/fixtures/conditions-v030/complex-profile.json").read_bytes())
        profile.update(schema_version="0.4.4", catalog_version="0.3.4",
                       **{"$schema": "urn:vkr:cve-profile:schema:0.4.4"})
        wanted = fixture("data_control")
        options = {k: wanted[k] for k in ("request_id", "snapshot_id", "project_ref")}
        identifier = wanted["condition"]["id"]
        expected = condition_request(profile, "all_forms", identifier, **options)
        self.assertTrue(expected["related_conditions"])
        for condition in profile["scenarios"][0]["conditions"]:
            condition["manual_question"] = "Which field supplies the value in this call?"
        actual = condition_request(profile, "all_forms", identifier, **options)
        self.assertEqual(actual, expected)
        self.assertIn("manual_question", profile["scenarios"][0]["conditions"][0])

    def test_joint_builder_emits_fixture(self):
        request = fixture("joint_feasibility")
        args = {k: v for k, v in request.items() if k not in ("query", "protocol_version")}
        self.assertEqual(request, joint_request(**args))

    def test_invalid_cross_references_are_rejected(self):
        for name, request in invalid_requests():
            with self.subTest(name=name), self.assertRaises(ProtocolError):
                validate_request(request)


@unittest.skipUnless(GO, "Go is required for registry exchange")
class WireV2ExchangeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.runner = GoRunner(PROJECT, go=GO, cache=ROOT / ".postsca-cache")
        cls.runner.build_helper()

    def test_actual_results_and_identity(self):
        for name in FORMS:
            with self.subTest(name=name):
                request = fixture(name, local=True)
                response = self.runner.check_request(request)
                validate_response(response, request)
                self.assertEqual(response["status"], "TRUE" if name == "operation" else "UNKNOWN")
                self.assertEqual(response["basis"]["code"],
                                 "typed_call_present" if name == "operation" else "unsupported")
                for field in ("request_id", "snapshot_id"):
                    with self.subTest(field=field), self.assertRaises(ProtocolError):
                        validate_response({**response, field: "foreign"}, request)

    def test_registry_does_not_advertise_future_handlers(self):
        response = self.runner.capabilities(request_id="v2-registry")
        self.assertEqual([(r["kind"], r["state"], r["binding"]["symbol"]["form"])
                          for r in response["capabilities"]], [("operation", "present", "go_function")])
        request = fixture("operation", local=True)
        request["condition"]["parameters"]["state"] = "reachable"
        observation = self.runner.check_request(request)
        self.assertEqual((observation["status"], observation["basis"]["code"]), ("UNKNOWN", "unsupported"))

    def test_literal_and_operand_traverse_the_wire_without_false_cycle(self):
        request = key_and_operand_request()
        validate_request(request)
        response = self.runner.check_request(request)
        self.assertEqual((response["status"], response["basis"]["code"]), ("UNKNOWN", "unsupported"))
