import copy
import unittest

from postsca.versions import affected_version, compare_versions


class GoVersionTests(unittest.TestCase):
    def test_hypothetical_ranges_cannot_confirm_or_exclude_versions(self):
        affected = {"scheme": "go", "mode": "ranges", "support": {"basis": "hypothesis"},
                    "fixed_releases": ["v2.2.8"],
                    "intervals": [{"upper": {"value": "v2.2.7", "inclusive": False}}]}
        for version in ("v2.2.6", "v2.2.7", "v2.2.8"):
            result = affected_version(version, affected)
            self.assertEqual(result["value"], "UNKNOWN")
            self.assertEqual(result["diagnostics"][0]["pointer"], "/support/basis")
        affected["mode"] = "all"
        affected.pop("intervals")
        affected["fixed_releases"] = []
        self.assertEqual(affected_version("v2.2.7", affected)["value"], "UNKNOWN")

    def test_fixed_release_conflicts_use_the_entire_union_and_keep_every_location(self):
        affected = {"scheme": "go", "mode": "ranges", "fixed_releases": ["v2.2.8"], "intervals": [
            {"upper": {"value": "v1.0.0", "inclusive": False}},
            {"lower": {"value": "v2.0.0", "inclusive": True}, "upper": {"value": "v2.2.8", "inclusive": True}},
            {"lower": {"value": "v2.2.8", "inclusive": True}, "upper": {"value": "v3.0.0", "inclusive": False}}]}
        before = copy.deepcopy(affected)
        for version in ("v2.2.7", "v2.2.8", "v9.0.0"):
            result = affected_version(version, affected)
            self.assertEqual(result["value"], "UNKNOWN")
            conflicts = result["diagnostics"]
            self.assertEqual([c["interval_index"] for c in conflicts], [1, 2])
            for index, conflict in zip((1, 2), conflicts):
                self.assertEqual(conflict["code"], "fixed_release_affected")
                self.assertEqual(conflict["release"], "v2.2.8")
                self.assertEqual(conflict["pointer"], "/fixed_releases/0")
                self.assertEqual(conflict["interval_pointer"], f"/intervals/{index}")
        self.assertEqual(affected, before)

    def test_fixed_release_boundary_uses_go_precedence_including_build_metadata(self):
        affected = {"scheme": "go", "mode": "ranges", "fixed_releases": ["v2.2.8+incompatible"],
                    "intervals": [{"upper": {"value": "v2.2.8", "inclusive": False}}]}
        self.assertEqual(affected_version("v2.2.7", affected)["value"], "TRUE")
        self.assertEqual(affected_version("v2.2.8", affected)["value"], "FALSE")
        affected["intervals"][0]["upper"]["inclusive"] = True
        self.assertEqual(affected_version("v2.2.7", affected)["value"], "UNKNOWN")
        affected["fixed_releases"] = ["v2.2.8-rc.2"]
        affected["intervals"][0]["upper"] = {"value": "v2.2.8-rc.10", "inclusive": False}
        self.assertEqual(affected_version("v2.2.7", affected)["value"], "UNKNOWN")

    def test_profile_upper_boundary_and_prerelease(self):
        affected = {"scheme": "go", "mode": "ranges", "intervals": [
            {"upper": {"value": "v2.2.8", "inclusive": False}}]}
        for version, expected in (("v2.2.7", "TRUE"), ("v2.2.8-rc.1", "TRUE"),
                                  ("v2.2.8", "FALSE"), ("v2.3.0", "FALSE"),
                                  ("v2.2.8+incompatible", "FALSE"), (None, "UNKNOWN"),
                                  ("2.2.7", "UNKNOWN")):
            with self.subTest(version=version):
                self.assertEqual(affected_version(version, affected)["value"], expected)

    def test_go_prerelease_order_and_build_metadata(self):
        self.assertLess(compare_versions("v2.2.8-rc.2", "v2.2.8-rc.10"), 0)
        self.assertLess(compare_versions("v0.0.0-20200101000000-abcdefabcdef", "v0.0.0-20200201000000-abcdefabcdef"), 0)
        self.assertEqual(compare_versions("v2.2.8+incompatible", "v2.2.8"), 0)
        with self.assertRaises(ValueError):
            compare_versions("v2.2.8-01", "v2.2.8")

    def test_unknown_or_invalid_ranges_cannot_exclude(self):
        for affected in ({"scheme": "opaque", "mode": "all"},
                         {"scheme": "go", "mode": "ranges", "intervals": []},
                         {"scheme": "go", "mode": "ranges", "intervals": [
                             {"lower": {"value": "v3.0.0", "inclusive": True},
                              "upper": {"value": "v2.0.0", "inclusive": False}}]}):
            self.assertEqual(affected_version("v2.2.7", affected)["value"], "UNKNOWN")

    def test_disjoint_union_and_inclusive_boundaries(self):
        affected = {"scheme": "go", "mode": "ranges", "intervals": [
            {"lower": {"value": "v1.0.0", "inclusive": True}, "upper": {"value": "v2.0.0", "inclusive": False}},
            {"lower": {"value": "v3.0.0", "inclusive": False}, "upper": {"value": "v3.1.0", "inclusive": True}}]}
        for version, expected in (("v1.0.0", "TRUE"), ("v2.2.7", "FALSE"),
                                  ("v3.0.0", "FALSE"), ("v3.1.0", "TRUE")):
            self.assertEqual(affected_version(version, affected)["value"], expected)


if __name__ == "__main__":
    unittest.main()
