import copy
import json
from pathlib import Path
import unittest

from postsca.profile_resources import load_resources
from postsca.profile_validation import validate_profile


FIXTURES = Path(__file__).resolve().parent / "fixtures/conditions-v030"


class GeneralFeatureTests(unittest.TestCase):
    def setUp(self):
        self.profile = json.loads((FIXTURES / "features-profile.json").read_bytes())
        self.conditions = self.profile["scenarios"][0]["conditions"]

    def test_declared_features_and_structural_class(self):
        self.assertEqual([], validate_profile(self.profile))
        _, catalog = load_resources("0.3.0", "0.3.0")
        for condition in self.conditions:
            feature = catalog["features"][condition["parameters"]["feature"]]
            self.assertEqual(set(feature["operators"]), set(feature["operands"]))
        self.assertIn("byte", catalog["features"]["value.length"]["meaning"])
        self.assertIn("element", catalog["features"]["value.length"]["meaning"])
        self.assertEqual("array", catalog["classes"]["json.array_of_strings"]["definition"]["root_type"])

    def test_feature_operator_subject_and_operand_locations(self):
        for index, delta, field in [
                (0, {"subject": "options"}, "subject"),
                (1, {"operator": "contains_all"}, "operator"),
                (0, {"expected": {"literal": 1}}, "expected/literal"),
                (2, {"expected": {"literal": "an_undefined_class"}}, "expected/literal"),
                (3, {"operator": "not_an_operator"}, "operator"),
                (4, {"expected": {"literal": ["a", "a"]}}, "expected/literal"),
                (1, {"expected": {"binding": "field_string", "feature": "value.string"}}, "expected/feature")]:
            with self.subTest(index=index, change=delta):
                profile = copy.deepcopy(self.profile)
                profile["scenarios"][0]["conditions"][index]["parameters"].update(delta)
                errors = validate_profile(profile)
                self.assertIn(f"/scenarios/0/conditions/{index}/parameters/{field}",
                              {e["pointer"] for e in errors}, errors)

    def test_compatible_feature_operand_works(self):
        self.conditions[1]["parameters"]["expected"] = {"binding": "field_string", "feature": "value.length"}
        self.assertEqual([], validate_profile(self.profile))
