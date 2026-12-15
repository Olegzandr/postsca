"""Go registry discovery and matching whole capability combinations from Python."""

import copy
import json
import subprocess
import unittest
from unittest import mock

from postsca.analysis_protocol import (
    ProtocolError, capabilities_request, matching_capabilities,
    validate_capabilities_response, validate_response,
)
from postsca.go_runner import GoRunner
from tests.test_operation_contract import (
    CONTRACT, GO, PROJECT, ROOT, build_request, profile_fixture, selected,
)


def capability_fixture():
    return json.loads((CONTRACT / "capabilities-exchange.json").read_bytes())


def split_capabilities():
    return json.loads((CONTRACT / "capability-matching.json").read_bytes())["capabilities"]


class CapabilityContractTests(unittest.TestCase):
    def test_shared_discovery_json_is_the_python_request_and_valid_response(self):
        fixture = capability_fixture()
        request = capabilities_request(fixture["request"]["request_id"])
        self.assertEqual(request, fixture["request"])
        validate_capabilities_response(fixture["response"], request)
        self.assertEqual(fixture["response"]["status"], "OK")
        self.assertTrue(fixture["response"]["capabilities"])

    def test_discovery_rejects_wrong_version_id_and_unsupported_fields(self):
        fixture = capability_fixture()
        for field, value in (("protocol_version", "2.0.0"), ("request_id", "another-request"),
                             ("status", "PASS"), ("capabilities", None)):
            response = copy.deepcopy(fixture["response"])
            response[field] = value
            with self.subTest(field=field), self.assertRaises(ProtocolError):
                validate_capabilities_response(response, fixture["request"])
        for field in ("feature", "operator", "mode"):
            response = copy.deepcopy(fixture["response"])
            response["capabilities"][0][field] = "not-part-of-protocol-1.0.0"
            with self.subTest(extra=field), self.assertRaises(ProtocolError):
                validate_capabilities_response(response, fixture["request"])

    def test_supported_present_does_not_advertise_reachable(self):
        capabilities = capability_fixture()["response"]["capabilities"]
        request = build_request()
        self.assertEqual(len(matching_capabilities(request, capabilities)), 1)
        request["condition"]["state"] = "reachable"
        self.assertEqual(matching_capabilities(request, capabilities), [])

    def test_invalid_explicit_function_names_are_rejected(self):
        fixture = capability_fixture()
        for names in ([], ["First", "First"], ["func"], [""], ["(*Policy).Sanitize"]):
            response = copy.deepcopy(fixture["response"])
            response["capabilities"][0]["binding"]["symbol"]["names"] = names
            with self.subTest(names=names), self.assertRaises(ProtocolError):
                validate_capabilities_response(response, fixture["request"])

    def test_parameters_from_different_capabilities_are_never_combined(self):
        fixture = json.loads((CONTRACT / "capability-matching.json").read_bytes())
        capabilities = fixture["capabilities"]
        request = build_request()
        for case in fixture["cases"]:
            request["condition"]["state"] = case["state"]
            request["condition"]["binding"]["symbol"] = case["symbol"]
            with self.subTest(state=case["state"], symbol=case["symbol"]):
                matches = matching_capabilities(request, capabilities)
                self.assertEqual([row["handler_id"] for row in matches], case["handler_ids"])

    def test_symbol_selector_requires_a_callable_go_identifier(self):
        capabilities = capability_fixture()["response"]["capabilities"]
        fixture = json.loads((CONTRACT / "capability-matching.json").read_bytes())
        request = build_request()
        for case in fixture["identifier_cases"]:
            request["condition"]["binding"]["symbol"] = case["symbol"]
            with self.subTest(symbol=case["symbol"]):
                self.assertEqual(bool(matching_capabilities(request, capabilities)), case["matches"])


@unittest.skipUnless(GO, "Go >=1.26 is required for registry integration checks")
class CapabilityIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.runner = GoRunner(PROJECT, go=GO, cache=ROOT / ".postsca-cache")
        cls.runner.build_helper()

    def check(self, profile, request_id):
        scenario, condition, _ = selected(profile)
        return self.runner.check_operation(profile, scenario["id"], condition["id"], request_id=request_id)

    def test_registered_present_is_discovered_and_checks_the_profile_function(self):
        request = capabilities_request("registry-from-python")
        response = self.runner.capabilities(request_id=request["request_id"])
        validate_capabilities_response(response, request)
        self.assertEqual(response["request_id"], request["request_id"])
        self.assertEqual(response["status"], "OK")
        self.assertEqual(response["capabilities"], capability_fixture()["response"]["capabilities"])
        profile = profile_fixture()
        result = self.check(profile, "registry-present")
        validate_response(result, build_request(profile, request_id="registry-present"))
        self.assertEqual(result["status"], "TRUE", result)
        self.assertTrue(result["basis"]["evidence"])
        self.assertTrue(any("First" in item["detail"] for item in result["basis"]["evidence"]))

    def test_reachable_is_unknown_unsupported_with_original_request_id(self):
        profile = profile_fixture()
        selected(profile)[1]["parameters"]["state"] = "reachable"
        before = len(self.runner.commands)
        response = self.check(profile, "registry-reachable")
        self.assertEqual(response["request_id"], "registry-reachable")
        self.assertEqual(response["status"], "UNKNOWN", response)
        self.assertEqual(response["basis"]["code"], "unsupported", response)
        self.assertFalse(any("--operation" in row["command"] for row in self.runner.commands[before:]))

    def test_split_capability_match_does_not_invoke_a_handler(self):
        response = copy.deepcopy(capability_fixture()["response"])
        response["capabilities"] = split_capabilities()
        profile = profile_fixture()
        selected(profile)[2]["selector"]["names"] = ["Second"]
        with mock.patch.object(self.runner, "capabilities", return_value=response), \
                mock.patch.object(self.runner, "run") as invoke:
            result = self.check(profile, "split-match")
            invoke.assert_not_called()
        self.assertEqual(result["request_id"], "split-match")
        self.assertEqual(result["status"], "UNKNOWN", result)
        self.assertEqual(result["basis"]["code"], "unsupported", result)

    def test_empty_registry_has_no_catalog_or_hardcoded_fallback(self):
        response = copy.deepcopy(capability_fixture()["response"])
        response["capabilities"] = []
        with mock.patch.object(self.runner, "capabilities", return_value=response), \
                mock.patch.object(self.runner, "run") as invoke:
            result = self.check(profile_fixture(), "no-registry-support")
            invoke.assert_not_called()
        self.assertEqual(result["status"], "UNKNOWN", result)
        self.assertEqual(result["basis"]["code"], "unsupported", result)

    def test_matching_multiple_handlers_is_rejected_before_operation(self):
        response = copy.deepcopy(capability_fixture()["response"])
        alternative = copy.deepcopy(response["capabilities"][0])
        alternative["handler_id"] = "fixture.another_present_handler"
        response["capabilities"].append(alternative)
        with mock.patch.object(self.runner, "capabilities", return_value=response), \
                mock.patch.object(self.runner, "run") as invoke:
            with self.assertRaisesRegex(ProtocolError, "Ambiguous"):
                self.check(profile_fixture(), "ambiguous-match")
            invoke.assert_not_called()

    def test_malformed_registry_response_is_rejected_before_operation(self):
        fixture = capability_fixture()
        wrong_id = copy.deepcopy(fixture["response"])
        wrong_id["request_id"] = "wrong-request-id"
        invalid_shape = copy.deepcopy(fixture["response"])
        invalid_shape["capabilities"][0]["state"] = ["present", "reachable"]
        for raw in ("not JSON", json.dumps(wrong_id), json.dumps(invalid_shape)):
            process = subprocess.CompletedProcess([], 0, stdout=raw, stderr="")
            with self.subTest(raw=raw), mock.patch("postsca.go_runner.subprocess.run", return_value=process) as invoke:
                with self.assertRaises(ProtocolError):
                    self.check(profile_fixture(), "reject-malformed-registry")
                invoke.assert_called_once()
                self.assertIn("--capabilities", invoke.call_args.args[0])


if __name__ == "__main__":
    unittest.main()
