"""Profile 0.2.0 package selection and unsupported binding forms on real Go."""
import copy
import hashlib
import json
from pathlib import Path
import unittest
from unittest import mock

from postsca.analysis_protocol import ProtocolError, operation_request, validate_request, validate_response
from postsca.go_runner import GoRunner
from postsca.profile_validation import validate_profile
from tests.test_operation_contract import GO, ROOT


PROJECT = ROOT / "tests/fixtures/bindings-operation"
MODULE = "example.org/bindings-control"


def profile_fixture():
    return json.loads((PROJECT / "profile.json").read_bytes())


def selector(profile):
    return profile["scenarios"][0]["bindings"][0]["selector"]


def request(profile, identifier="bindings-operation"):
    return operation_request(profile, "operation_presence", "called", request_id=identifier,
        project_ref={"directory": str(PROJECT), "package": ".", "tags": []})


class BindingOperationContractTests(unittest.TestCase):
    def test_new_profile_has_separate_module_and_package_without_mutation(self):
        profile = profile_fixture()
        original = copy.deepcopy(profile)
        self.assertEqual(validate_profile(profile), [])
        built = request(profile)
        self.assertEqual(built["condition"]["binding"]["module"], MODULE)
        self.assertEqual(built["condition"]["binding"]["package"], MODULE + "/lib")
        self.assertEqual(profile, original)

    def test_receiver_type_and_pointer_form_remain_distinct(self):
        profile = profile_fixture()
        symbols = ["(Reader).Read", "(*Reader).Read", "(Writer).Read", "(*Writer).Read"]
        actual = []
        for symbol in symbols:
            selector(profile)["names"] = [symbol]
            self.assertEqual(validate_profile(profile), [], symbol)
            actual.append(request(profile)["condition"]["binding"]["symbol"])
        self.assertEqual(actual, symbols)
        self.assertEqual(len(set(actual)), 4)

    def test_new_profile_requires_package_and_canonical_symbol(self):
        profile = profile_fixture()
        selector(profile).pop("package")
        with self.assertRaises(ProtocolError):
            request(profile)
        for symbol in ("Reader.Read", "lib.Called", "(*Reader).", "(*pkg.Reader).Read"):
            profile = profile_fixture()
            selector(profile)["names"] = [symbol]
            with self.subTest(symbol=symbol), self.assertRaises(ProtocolError):
                request(profile)

    def test_valid_unimplemented_selectors_return_unknown_without_fabricated_request(self):
        # No helper is built: neither form is expressible by the single-symbol
        # wire request, so the controller must not start an operation process.
        runner = object.__new__(GoRunner)
        runner.project, runner.package, runner.tags = PROJECT, ".", []
        for name in ("role", "multiple", "event"):
            profile = profile_fixture()
            if name == "role":
                profile["scenarios"][0]["bindings"][0]["selector"] = {"kind": "role", "role": "html.render"}
            elif name == "multiple":
                selector(profile)["names"] = ["Called", "NotCalled"]
            else:
                scenario = profile["scenarios"][0]
                scenario["bindings"].append({"id": "observed", "kind": "event",
                    "selector": {"kind": "event", "of": "target"},
                    "description": "An event associated with the selected operation"})
                scenario["conditions"][0]["parameters"]["subject"] = "observed"
            self.assertEqual(validate_profile(profile), [])
            with self.subTest(name=name), mock.patch.object(runner, "run") as process:
                response = runner.check_operation(profile, "operation_presence", "called", request_id=name)
                process.assert_not_called()
            self.assertEqual((response["status"], response["basis"]["code"]), ("UNKNOWN", "unsupported"))
            self.assertEqual(response["request_id"], name)
            validate_response(response, {"protocol_version": "1.0.0", "request_id": name})

    def test_invalid_profile_is_not_treated_as_unsupported(self):
        runner = object.__new__(GoRunner)
        runner.project, runner.package, runner.tags = PROJECT, ".", []
        profile = profile_fixture()
        selector(profile)["names"] = ["Called", "NotCalled"]
        profile["scenarios"][0]["bindings"].append({
            "id": "bad", "kind": "value", "description": "An unresolved binding must still fail validation",
            "selector": {"kind": "argument", "of": "missing", "index": 0}})
        with self.assertRaisesRegex(ProtocolError, "Invalid profile"):
            runner.check_operation(profile, "operation_presence", "called", request_id="invalid-profile")


@unittest.skipUnless(GO, "Go >=1.26 is required for typed package binding checks")
class BindingOperationExchangeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.runner = GoRunner(PROJECT, go=GO, cache=ROOT / ".postsca-cache")
        cls.runner.build_helper()

    def check(self, profile, identifier):
        return self.runner.check_operation(profile, "operation_presence", "called", request_id=identifier)

    def test_profile_selects_subpackage_function_and_does_not_confuse_same_root_name(self):
        profile = profile_fixture()
        response = self.check(profile, "subpackage-called")
        self.assertEqual(response["status"], "TRUE", response)
        source = (PROJECT / "main.go").read_bytes()
        for proof in response["basis"]["evidence"]:
            self.assertEqual(Path(proof["file"]).resolve(), (PROJECT / "main.go").resolve())
            self.assertEqual(proof["sha256"], hashlib.sha256(source).hexdigest())
            self.assertEqual(source.splitlines()[proof["line"] - 1].strip(), b"target.Called()")
            self.assertIn(MODULE + "/lib.Called", proof["detail"])
        selector(profile)["names"] = ["NotCalled"]
        self.assertEqual(self.check(profile, "subpackage-notcalled")["status"], "FALSE")
        selector(profile).update(package=MODULE, names=["Called"])
        self.assertEqual(self.check(profile, "root-same-name")["status"], "FALSE")

    def test_legacy_operation_protocol_keeps_function_only_capabilities(self):
        profile = profile_fixture()
        for symbol in ("(Reader).Read", "(*Reader).Read", "(Writer).Read"):
            selector(profile)["names"] = [symbol]
            offset = len(self.runner.commands)
            response = self.check(profile, "method-" + symbol)
            self.assertEqual((response["status"], response["basis"]["code"]), ("UNKNOWN", "unsupported"))
            self.assertEqual(response["request_id"], "method-" + symbol)
            self.assertFalse(any("--operation" in command["command"] for command in self.runner.commands[offset:]))

    def test_shared_wire_cases_match_the_go_registry(self):
        fixture = json.loads((PROJECT / "exchange.json").read_bytes())
        for case in fixture["cases"]:
            selected_request = copy.deepcopy(case["request"])
            selected_request["project_ref"]["directory"] = str(ROOT / selected_request["project_ref"]["directory"])
            validate_request(selected_request)
            raw = self.runner.run([str(self.runner.binary), "--operation"], PROJECT,
                                  env=self.runner.target_env, input_text=json.dumps(selected_request))
            response = json.loads(raw)
            validate_response(response, selected_request)
            with self.subTest(name=case["name"]):
                self.assertEqual(response["status"], case["expected"]["status"])
                self.assertEqual(response["basis"]["code"], case["expected"]["code"])


if __name__ == "__main__":
    unittest.main()
