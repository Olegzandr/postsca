"""Projection preserves a registered parser class and unsupported assertions."""
from copy import deepcopy
import json
from pathlib import Path
import unittest

from postsca.registry_projection import project_legacy_profile

ROOT = Path(__file__).resolve().parents[1]


class ClassProjectionTests(unittest.TestCase):
    def test_historical_class_is_not_replaced_with_registered_structural_class(self):
        raw = (ROOT / "tests/fixtures/registry/CVE-2019-11254/2.json").read_bytes()
        profile = json.loads(raw)
        before = deepcopy(profile)
        view, gaps = project_legacy_profile(profile)
        condition = profile["scenarios"][0]["conditions"][2]
        self.assertEqual(view["scenarios"][0]["conditions"][2], condition)
        self.assertNotIn(("scanner_cpu", "shape"), gaps)
        self.assertEqual(condition["parameters"]["interpretation"], "feasible")
        self.assertEqual(profile, before)
        self.assertEqual((ROOT / "tests/fixtures/registry/CVE-2019-11254/2.json").read_bytes(), raw)

    def test_class_registration_does_not_depend_on_cve_or_profile_id(self):
        profile = json.loads((ROOT / "tests/fixtures/registry/CVE-2019-11254/2.json").read_bytes())
        profile["vulnerability"]["id"] = "CVE-2099-0711"
        profile["profile_id"] = "independent-profile-name"
        profile["scenarios"][0]["id"] = "different-scenario"
        view, gaps = project_legacy_profile(profile)
        self.assertNotIn(("different-scenario", "shape"), gaps)
        self.assertEqual(view["scenarios"][0]["conditions"][2], profile["scenarios"][0]["conditions"][2])

    def test_diagnostic_is_selected_by_class_definition_not_cve_or_symbol(self):
        profile = json.loads((ROOT / "tests/fixtures/registry/CVE-2019-11254/2.json").read_bytes())
        profile["vulnerability"]["id"] = "CVE-2099-0711"
        scenario = profile["scenarios"][0]
        scenario["id"] = "different-scenario"
        condition = scenario["conditions"][2]
        condition["id"] = "format"
        condition["parameters"]["feature"] = "other.feature"
        condition["parameters"]["expected"]["literal"] = "other.undocumented_class"
        condition["parameters"]["interpretation"] = "actual"
        view, gaps = project_legacy_profile(profile)
        self.assertEqual(gaps["different-scenario", "format"]["parameters"], condition["parameters"])
        self.assertEqual(view["scenarios"][0]["conditions"][2], condition)
        self.assertIn("actual", gaps["different-scenario", "format"]["reason"])


if __name__ == "__main__":
    unittest.main()
