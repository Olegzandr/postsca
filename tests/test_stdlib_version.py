"""Bind standard-library applicability to the toolchain of the selected Go build."""
from types import SimpleNamespace
import unittest

from postsca.analyze import module_applicability
from postsca.go_runner import GoRunner
from tests.test_operation_contract import GO, PROJECT, ROOT


# Both affected intervals in the admitted CVE-2026-97054 profile, revision 1.
COMPONENT = {"id": "stdlib", "ecosystem": "Go", "name": "stdlib", "affected": {
    "scheme": "go",
    "mode": "ranges",
    "intervals": [
        {"upper": {"value": "v1.26.11", "inclusive": False}},
        {"lower": {"value": "v1.27.0-0", "inclusive": True},
         "upper": {"value": "v1.27.4", "inclusive": False}},
    ],
    "fixed_releases": ["v1.26.11", "v1.27.4"],
    "support": {"basis": "stated"},
}}
SNAPSHOT = "selected-build-snapshot"


def assess(build, *, component=COMPONENT, modules=(), sca="v1.26.11", status="OK", snapshot=SNAPSHOT):
    runner = SimpleNamespace(config=build, host={"GOVERSION": "go1.26.11"}, modules=modules)
    return module_applicability({"version": sca}, component, runner,
                                {"run_status": status, "modules": modules}, snapshot_id=snapshot)


class StdlibVersionTests(unittest.TestCase):
    def assert_version_evidence(self, result, raw, normalized):
        proof, = result["evidence"]
        self.assertEqual(proof["source"], "build.GOVERSION")
        self.assertEqual(proof["raw_version"], raw)
        self.assertEqual(proof["normalized_version"], normalized)
        self.assertEqual(proof["snapshot_id"], SNAPSHOT)
        self.assertIsNone(result["selected_module"])

    def test_release_boundaries_and_prerelease_use_the_affected_union(self):
        for raw, normalized, value in [
                ("go1.26.10", "v1.26.10", "TRUE"), ("go1.26.11", "v1.26.11", "FALSE"),
                ("go1.27rc1", "v1.27.0-rc.1", "TRUE"), ("go1.27.4", "v1.27.4", "FALSE")]:
            with self.subTest(goversion=raw):
                result = assess({"GOVERSION": raw}, sca="v1.26.11" if value == "TRUE" else "v1.26.10")
                self.assertEqual(result["value"], value, result)
                self.assert_version_evidence(result, raw, normalized)

    def test_missing_or_unrecognized_version_cannot_fall_back_to_sca_host_or_module(self):
        coincidental_module = {"Path": "stdlib", "Version": "v1.26.10"}
        for build, code in [({}, "missing_goversion"),
                            ({"GOVERSION": "devel go1.26.10-local"}, "unrecognized_goversion"),
                            ({"GOVERSION": "v1.26.10"}, "unrecognized_goversion")]:
            with self.subTest(build=build):
                result = assess(build, modules=[coincidental_module], sca="v1.26.10")
                self.assertEqual(result["value"], "UNKNOWN")
                self.assert_version_evidence(result, build.get("GOVERSION"), None)
                self.assertIn("GOVERSION", result["reason"])
                self.assertIn(code, [d["code"] for d in result["diagnostics"]])

    def test_toolchain_is_not_a_module_version_or_a_cross_ecosystem_fallback(self):
        module = {"Path": "example.org/stdlib", "Version": "v1.26.11"}
        build = {"GOVERSION": "go1.26.10"}
        ordinary = assess(build, component={**COMPONENT, "name": module["Path"]}, modules=[module])
        self.assertEqual(ordinary["value"], "FALSE")
        self.assertEqual(ordinary["selected_module"], module)
        foreign = assess(build, component={**COMPONENT, "ecosystem": "other"})
        self.assertEqual(foreign["value"], "UNKNOWN")

    def test_a_fixed_toolchain_cannot_exclude_without_a_confirmed_snapshot(self):
        for status, snapshot in [("OK", None), ("ERROR", SNAPSHOT)]:
            with self.subTest(status=status, snapshot=snapshot):
                result = assess({"GOVERSION": "go1.26.11"}, status=status, snapshot=snapshot)
                self.assertEqual(result["value"], "UNKNOWN")
                self.assertIn("unconfirmed_snapshot", [d["code"] for d in result["diagnostics"]])

    @unittest.skipUnless(GO, "Go is required to open a typed build snapshot")
    def test_malformed_build_metadata_preserves_the_open_snapshot(self):
        runner = GoRunner(PROJECT, go=GO, cache=ROOT / ".postsca-cache")
        runner.build_helper()
        runner.config["GOVERSION"] = 126
        with runner.open_session() as session:
            result = module_applicability({"version": "v1.26.10"}, COMPONENT, runner, session.inventory,
                                          snapshot_id=session.snapshot_id)
            self.assertEqual(result["value"], "UNKNOWN")
            self.assertEqual(result["evidence"], [{"source": "build.GOVERSION", "raw_version": 126,
                                                   "normalized_version": None, "snapshot_id": session.snapshot_id}])
            self.assertIn("unrecognized_goversion", [d["code"] for d in result["diagnostics"]])
