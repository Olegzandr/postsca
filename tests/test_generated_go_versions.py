"""Generation writes Go-comparable bounds before committing the draft to independent review."""
import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from postsca.go_profile_sources import source_target
from postsca.go_profile_review import CURRENT_GO_PAIR
from postsca.go_profile_versions import canonicalize_generated_go_profile
from postsca.profile_pipeline import generate_go_profile
from postsca.versions import affected_version


MODULE = "example.org/library"
PSEUDO = "0.58.1-0.20261009181718-2f1f834330b2"
CITATION = {"source": "record", "locator": "fragment:range"}


def bound(value, inclusive):
    return {"value": value, "inclusive": inclusive}


def profile_for(intervals, *, scheme="semver", fixed=()):
    return {"components": [{"ecosystem": "Go", "name": MODULE, "affected": {
        "scheme": scheme, "mode": "ranges", "intervals": intervals, "fixed_releases": list(fixed),
        "support": {"basis": "stated", "evidence": [CITATION]}}}]}


def sources_for(events=(), *, module=MODULE):
    return {"target": source_target("GO-2026-5932", MODULE), "component_confirmed": True,
            "fragments": [{"id": "package", "source_id": "record", "locator": "/affected/0/package",
                           "text": json.dumps({"ecosystem": "Go", "name": module})},
                          {"id": "range", "source_id": "record", "locator": "/affected/0/ranges",
                           "text": json.dumps([{"type": "SEMVER", "events": list(events)}])}]}


class GeneratedGoVersionTests(unittest.TestCase):
    def test_all_identifiers_share_go_ordering_and_the_reviewed_draft_bytes(self):
        raw = profile_for([{"upper": bound(PSEUDO, False)},
                           {"lower": bound("1.0.0-rc.2", False), "upper": bound("v1.0.0+incompatible", True)}],
                          fixed=[PSEUDO])
        expected = profile_for([{"upper": bound("v" + PSEUDO, False)},
                                {"lower": bound("v1.0.0-rc.2", False), "upper": bound("v1.0.0+incompatible", True)}],
                               scheme="go", fixed=["v" + PSEUDO])
        for identifier in ("CVE-2099-0001", "GO-2026-5932", "GHSA-2345-6789-cfgh"):
            with self.subTest(identifier=identifier), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                sources, work = root / "sources", root / "review"
                sources.mkdir()
                (sources / "package-manifest.json").write_bytes(b"{}")
                bundle = sources_for()
                bundle["target"] = source_target(identifier, MODULE)
                stages = []

                def model(stage, instructions, context):
                    stages.append(stage)
                    self.assertEqual(context["profile_schema"]["properties"]["schema_version"]["const"],
                                     CURRENT_GO_PAIR[0])
                    self.assertEqual(context["catalog"]["version"], CURRENT_GO_PAIR[1])
                    self.assertTrue({"proxy_bypass", "authorization_bypass"} <= set(context["catalog"]["effects"]))
                    if stage == "generate":
                        return {"profile": raw, "unresolved": [], "conflicts": []}
                    self.assertEqual(context["profile"], expected)
                    return {"checks": [], "subject_sha256": context["subject_sha256"],
                            "source_package_sha256": context["source_package_sha256"]}

                # Stop at the independent review. These documents isolate the range under test.
                with patch("postsca.go_profile_sources.load_sources", return_value=bundle), \
                        patch("postsca.profile_pipeline.required_review", return_value=(["/coverage"], [])) as check:
                    result = generate_go_profile(cve=identifier, component=MODULE, source_dir=sources, work=work,
                                                 profiles=root / "registry", model=model)
                self.assertEqual(check.call_args.args[0], expected)
                self.assertEqual(json.loads((work / "drafts/profile.json").read_bytes()), expected)
                self.assertEqual(stages, ["generate", "verify"])
                self.assertIn("Missing mandatory checks", result["reason"])
        self.assertEqual(raw["components"][0]["affected"]["scheme"], "semver")

    def test_real_zero_version_and_osv_sentinel_differ_below_the_first_release(self):
        for end_event, upper in (({"fixed": "1.0.0"}, bound("1.0.0", False)),
                                 ({"last_affected": "1.0.0"}, bound("1.0.0", True)),
                                 ({"limit": "1.0.0"}, bound("1.0.0", False))):
            with self.subTest(end=end_event):
                bundle = sources_for([{"introduced": "0"}, end_event])
                raw = profile_for([{"lower": bound("0", True), "upper": upper}])
                affected = canonicalize_generated_go_profile(raw, bundle)["components"][0]["affected"]
                self.assertEqual(affected["intervals"], [{"upper": bound("v1.0.0", upper["inclusive"])}])
                self.assertEqual(affected_version("v0.0.0-pre.1", affected)["value"], "TRUE")
                self.assertEqual(affected["fixed_releases"], [])
        raw = profile_for([{"lower": bound("0", True)}])
        bundle = sources_for([{"introduced": "0"}])
        affected = canonicalize_generated_go_profile(raw, bundle)["components"][0]["affected"]
        self.assertEqual(affected["mode"], "all")
        self.assertNotIn("intervals", affected)
        raw["components"][0]["affected"]["intervals"][0]["lower"]["value"] = "0.0.0"
        affected = canonicalize_generated_go_profile(raw, bundle)["components"][0]["affected"]
        self.assertEqual(affected_version("v0.0.0-pre.1", affected)["value"], "FALSE")

    def test_unproven_sentinels_and_incompatible_notation_are_preserved_for_rejection(self):
        events = [{"introduced": "0"}, {"fixed": "1.0.0"}]
        raw = profile_for([{"lower": bound("0", True), "upper": bound("1.0.0", False)}])
        for bundle in (sources_for(events, module="example.org/other"), sources_for(),
                       sources_for([{"introduced": "0"}, {"last_affected": "1.0.0"}])):
            self.assertEqual(canonicalize_generated_go_profile(raw, bundle), raw)
        bundle = sources_for(events)
        uncited = copy.deepcopy(raw)
        uncited["components"][0]["affected"]["support"]["evidence"] = []
        self.assertEqual(canonicalize_generated_go_profile(uncited, bundle), uncited)
        for lower in (bound("0", 1), bound("0", False), {**bound("0", True), "extra": 1}, bound("v1.2", True)):
            invalid = profile_for([{"lower": lower, "upper": bound("1.0.0", False)}])
            self.assertEqual(canonicalize_generated_go_profile(invalid, bundle), invalid)
        unsupported = profile_for([{"upper": bound("1.0.0", False)}], scheme="opaque")
        self.assertEqual(canonicalize_generated_go_profile(unsupported, bundle), unsupported)
        open_start = {"lower": bound("0", True)}
        for span in (profile_for([open_start], fixed=["1.0.0"]),
                     profile_for([open_start, {"lower": bound("1.0.0", True)}]), profile_for([{}])):
            self.assertEqual(canonicalize_generated_go_profile(span, sources_for([{"introduced": "0"}])), span)
