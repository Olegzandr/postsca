import json
from pathlib import Path
import unittest

from postsca.profile_bindings import iter_binding_references
from postsca.profile_resources import load_resources
from postsca.profile_validation import validate_profile


FIXTURES = Path(__file__).resolve().parent / "fixtures/conditions-v030"


def cases():
    """Materialize the static before/after controls used in the review log."""
    specifications = json.loads((FIXTURES / "validation-cases.json").read_bytes())
    for case in specifications:
        profile = json.loads((FIXTURES / case["profile"]).read_bytes())
        edit = case.get("edit")
        if edit:
            obj = profile
            parts = edit["path"].split("/")[1:]
            for part in parts[:-1]:
                obj = obj[int(part)] if isinstance(obj, list) else obj[part]
            obj[int(parts[-1]) if isinstance(obj, list) else parts[-1]] = edit["value"]
        yield case, profile


class ComplexConditionTests(unittest.TestCase):
    def setUp(self):
        self.profile = json.loads((FIXTURES / "complex-profile.json").read_bytes())
        self.scenario = self.profile["scenarios"][0]
        self.conditions = {row["kind"]: row for row in self.scenario["conditions"]}

    def test_nine_forms_and_saved_negative_controls(self):
        self.assertEqual(len(self.conditions), 9)
        for case, profile in cases():
            with self.subTest(id=case["id"]):
                actual = validate_profile(profile)
                if case["valid"]:
                    self.assertEqual([], actual)
                else:
                    self.assertIn((case["code"], case["pointer"]),
                                  {(e["code"], e["pointer"]) for e in actual}, actual)

    def test_result_must_be_from_its_own_check(self):
        self.conditions["authorization"]["parameters"]["decision_source"]["result"] = "guard_result"
        self.conditions["protection"]["parameters"]["predicate"]["binding"] = "access_result"
        errors = validate_profile(self.profile)
        self.assertEqual(sum(e["code"] == "CHECK_RESULT" for e in errors), 2)

    def test_json_decision_values_distinguish_boolean_from_number(self):
        source = self.conditions["authorization"]["parameters"]["decision_source"]
        source.update(allowed=[True, None], denied=[1, "unknown"])
        self.assertEqual([], validate_profile(self.profile))
        source.update(allowed=[1], denied=[1.0])
        self.assertIn("DECISION_OVERLAP", {e["code"] for e in validate_profile(self.profile)})

    def test_immediate_requires_explicit_stream_precedes_does_not(self):
        sequence = self.conditions["sequence"]["parameters"]
        del sequence["stream"]
        self.assertIn("SCHEMA", {e["code"] for e in validate_profile(self.profile)})
        sequence["relation"] = "precedes"
        self.assertEqual([], validate_profile(self.profile))

    def test_protection_consumes_the_input_property_as_a_descriptor(self):
        self.scenario["logic"]["all"].remove({"condition": "property"})
        self.assertEqual([], validate_profile(self.profile))
        self.conditions["protection"]["parameters"]["input_property"] = "authorized"
        self.assertIn("INPUT_PROPERTY", {e["code"] for e in validate_profile(self.profile)})

    def test_predicate_operand_uses_the_catalog_and_common_reference_walker(self):
        predicate = self.conditions["protection"]["parameters"]["predicate"]
        predicate["expected"] = {"binding": "option", "feature": "value.boolean"}
        self.assertEqual([], validate_profile(self.profile))
        schema, catalog = load_resources("0.3.0", "0.3.0")
        refs = list(iter_binding_references(self.conditions["protection"], schema, catalog, "condition"))
        self.assertIn(("option", ("parameters", "predicate", "expected", "binding")),
                      {(r.identifier, r.path) for r in refs})
        predicate["expected"]["binding"] = "guard"
        errors = validate_profile(self.profile)
        self.assertTrue(any(e["code"] == "BINDING_KIND" and e["pointer"].endswith(
                        "/predicate/expected/binding") for e in errors), errors)

    def test_nested_stream_event_and_result_checks_are_typed(self):
        seq = self.conditions["sequence"]["parameters"]["stream"]
        seq["intermediate"]["events"] = ["payload"]
        errors = validate_profile(self.profile)
        self.assertIn("BINDING_KIND", {e["code"] for e in errors})
        seq["intermediate"] = {"mode": "all_in_stream"}
        self.assertEqual([], validate_profile(self.profile))
