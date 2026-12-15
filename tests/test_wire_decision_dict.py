"""Compare Python dictionary decisions with the exact JSON supplied on the wire."""
import argparse
from copy import deepcopy
import json
from pathlib import Path
import unittest

from postsca.analysis_protocol import ProtocolError
from postsca.decision_json import dump_request
from postsca.profile_validation import validate_profile
from postsca.wire_protocol import validate_request
from tests.test_decision_numbers import PROFILE
from tests.test_wire_parameter_validation import helper
from tests.test_wire_v2 import GO, fixture


OUTPUT = None


def mapping(condition):
    return condition["parameters"]["decision_source"]


@unittest.skipUnless(GO, "Go is required to observe a real helper call when reproducing the defect")
class RunnerDecisionDictTests(unittest.TestCase):
    def test_dict_and_bytes_report_the_same_overlap_before_go(self):
        runner = helper()
        request = fixture("authorization", local=True)
        mapping(request["condition"]).update(allowed=[10**23], denied=[1e23])
        original = deepcopy(request)
        raw = dump_request(request).encode("utf-8")
        results = {}
        for form, supplied in (("dict", request), ("bytes", raw)):
            before = len(runner.commands)
            try:
                response = runner.check_request(supplied)
                error = None
            except ProtocolError as exc:
                response = None
                error = str(exc)
            calls = runner.commands[before:]
            results[form] = {"protocol_error": error, "response": response,
                             "helper_calls": len(calls), "commands": calls}

        if OUTPUT is not None:
            OUTPUT.mkdir(parents=True, exist_ok=True)
            (OUTPUT / "request.json").write_bytes(raw)
            (OUTPUT / "results.json").write_text(json.dumps(results, ensure_ascii=False, indent=2) + "\n",
                                                 encoding="utf-8")
        self.assertEqual(request, original)
        self.assertIsInstance(mapping(request["condition"])["denied"][0], float)
        for form, result in results.items():
            with self.subTest(form=form):
                self.assertEqual(result["helper_calls"], 0, result)
                self.assertIsNone(result["response"])
                self.assertIn("DECISION_OVERLAP at /condition/parameters/decision_source/denied/0",
                              result["protocol_error"])
        self.assertEqual(results["dict"]["protocol_error"], results["bytes"]["protocol_error"])


class DictionaryValidationTests(unittest.TestCase):
    def test_decision_arrays_use_wire_equality_for_schema_and_semantics(self):
        profile = json.loads(PROFILE.read_bytes())
        condition = next(c for c in profile["scenarios"][0]["conditions"] if c["kind"] == "authorization")
        request = fixture("authorization")
        for same_list in (False, True):
            allowed, denied = ([10**23, 1e23], ["deny"]) if same_list else ([10**23], [1e23])
            mapping(condition).update(allowed=allowed, denied=denied)
            mapping(request["condition"]).update(allowed=allowed, denied=denied)
            with self.subTest(same_list=same_list):
                errors = validate_profile(profile)
                expected_code = "SCHEMA" if same_list else "DECISION_OVERLAP"
                suffix = "/allowed" if same_list else "/denied/0"
                self.assertTrue(any(e["code"] == expected_code and e["pointer"].endswith(suffix)
                                    for e in errors), errors)
                with self.assertRaises(ProtocolError):
                    validate_request(request)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--record", type=Path)
    options, rest = parser.parse_known_args()
    OUTPUT = options.record
    unittest.main(argv=[__file__, *rest])
