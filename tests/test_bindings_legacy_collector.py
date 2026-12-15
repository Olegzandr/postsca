"""An extended selector cannot be narrowed silently by the legacy collector."""
import copy
import json
from pathlib import Path
import unittest

from postsca.analyze import scenario_plan

ROOT = Path(__file__).resolve().parents[1]


class LegacyCollectorBindingTests(unittest.TestCase):
    def test_explicit_subpackage_is_not_discarded(self):
        profile = json.loads((ROOT / "tests/fixtures/registry/CVE-2019-11254/2.json").read_bytes())
        component = profile["components"][0]
        scenario = profile["scenarios"][0]
        original = scenario_plan(scenario, component)
        self.assertIsNotNone(original)
        extended = copy.deepcopy(scenario)
        symbol = next(b["selector"] for b in extended["bindings"]
                      if b["selector"]["kind"] == "symbol")
        symbol["package"] = component["name"]
        self.assertEqual(scenario_plan(extended, component), original)
        symbol["package"] = component["name"] + "/sub"
        self.assertIsNone(scenario_plan(extended, component))


if __name__ == "__main__":
    unittest.main()
