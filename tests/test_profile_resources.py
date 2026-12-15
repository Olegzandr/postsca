"""Exact schema/catalog pairs, immutable legacy resources and pair-keyed caching."""
import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from postsca import profile_resources as resources
from postsca.profile_validation import validate_profile


ROOT = Path(__file__).resolve().parents[1]
SCHEMAS = ROOT / "postsca" / "schemas"
LEGACY_HASHES = {
    "profile-0.1.1.schema.json": "0ec7722b1ae6b37011423530753a94c887892d87fd0add2c5982fc9c47ed5d46",
    "profile.schema.json": "d6cf3f7183f9ca56ef464e7220341be487da85bc8853a398a71494cadeb70ad1",
    "catalog.json": "a2c976151247ffaf69e965828b768d9e23d5d2122d9de2b3e6d55a6d54a85963",
}


class ProfileResourceTests(unittest.TestCase):
    def setUp(self):
        resources._load_resources.cache_clear()
        self.addCleanup(resources._load_resources.cache_clear)

    def test_current_pairs_select_exact_legacy_files(self):
        for version, schema_name in (("0.1.1", "profile-0.1.1.schema.json"),
                                     ("0.1.2", "profile.schema.json")):
            with self.subTest(schema=version):
                paths = resources.resolve_resources(version, "0.1.1")
                self.assertEqual(paths.schema_path, SCHEMAS / schema_name)
                self.assertEqual(paths.catalog_path, SCHEMAS / "catalog.json")
                schema, catalog = resources.load_resources(version, "0.1.1")
                self.assertEqual(schema, json.loads(paths.schema_path.read_bytes()))
                self.assertEqual(catalog, json.loads(paths.catalog_path.read_bytes()))
                self.assertEqual(schema["properties"]["schema_version"]["const"], version)
                self.assertEqual(catalog["version"], "0.1.1")

    def test_legacy_resource_bytes_remain_pinned(self):
        for filename, expected in LEGACY_HASHES.items():
            with self.subTest(filename=filename):
                self.assertEqual(hashlib.sha256((SCHEMAS / filename).read_bytes()).hexdigest(), expected)

    def test_unknown_pair_never_falls_back_or_reads_a_nearby_resource(self):
        pairs = [("0.1.2", "0.1.2"), ("0.1.1", "0.1.2"), ("0.1.3", "0.1.1"),
                 ("0.2.0", "0.1.1"), ("0.1.2", "0.2.0"), ("v0.1.2", "0.1.1"), ("0.1.2", "0.1.01")]
        with mock.patch.object(resources, "_load_resources") as loader:
            for pair in pairs:
                with self.subTest(pair=pair):
                    with self.assertRaises(resources.UnsupportedResourcePair):
                        resources.load_resources(*pair)
            loader.assert_not_called()

    def test_new_pair_selects_its_own_schema_and_catalog(self):
        paths = resources.resolve_resources("0.2.0", "0.2.0")
        self.assertEqual(paths.schema_path, SCHEMAS / "profiles/0.2.0/profile.schema.json")
        self.assertEqual(paths.catalog_path, SCHEMAS / "catalogs/0.2.0/catalog.json")
        schema, catalog = resources.load_resources("0.2.0", "0.2.0")
        self.assertEqual(schema["properties"]["schema_version"]["const"], "0.2.0")
        self.assertEqual(catalog["version"], "0.2.0")

    def test_invalid_version_values_are_reported_before_cache_lookup(self):
        for invalid in (None, 1, True, [], {}, ""):
            for pair in ((invalid, "0.1.1"), ("0.1.2", invalid)):
                with self.subTest(pair=pair):
                    with self.assertRaises(resources.UnsupportedResourcePair):
                        resources.load_resources(*pair)

    def test_cache_distinguishes_catalog_versions_for_the_same_schema(self):
        # A temporary registration proves the cache key independently of the
        # present production registry, whose two schemas share one catalog.
        with tempfile.TemporaryDirectory(prefix=".profile-resources-", dir=ROOT) as directory:
            root = Path(directory)
            original = json.loads((SCHEMAS / "catalog.json").read_bytes())
            alternate = copy.deepcopy(original)
            alternate["version"] = "0.1.9"
            alternate["note"] = "Distinct test catalog; not a supported production version"
            alternate_path = root / "catalog.json"
            alternate_path.write_text(json.dumps(alternate), encoding="utf-8")
            pairs = {
                ("0.1.2", "0.1.1"): resources.ProfileResources(SCHEMAS / "profile.schema.json", SCHEMAS / "catalog.json"),
                ("0.1.2", "0.1.9"): resources.ProfileResources(SCHEMAS / "profile.schema.json", alternate_path),
            }
            with mock.patch.object(resources, "RESOURCE_PAIRS", pairs):
                first = resources.load_resources("0.1.2", "0.1.1")
                second = resources.load_resources("0.1.2", "0.1.9")
                self.assertEqual(first[1], original)
                self.assertEqual(second[1], alternate)
                resources.load_resources("0.1.2", "0.1.1")
                resources.load_resources("0.1.2", "0.1.9")
                info = resources._load_resources.cache_info()
                self.assertEqual((info.misses, info.hits), (2, 2))

    def test_registered_resources_must_match_declared_versions(self):
        current = resources.resolve_resources("0.1.2", "0.1.1")
        for pair in (("0.1.1", "0.1.1"), ("0.1.2", "0.1.9")):
            with self.subTest(pair=pair), mock.patch.object(resources, "RESOURCE_PAIRS", {pair: current}):
                with self.assertRaises(ValueError):
                    resources.load_resources(*pair)

    def test_missing_registered_file_does_not_fall_back_to_old_catalog(self):
        with tempfile.TemporaryDirectory(prefix=".profile-resources-", dir=ROOT) as directory:
            missing = Path(directory) / "missing-catalog.json"
            pair = ("0.1.2", "0.1.1")
            selected = resources.ProfileResources(SCHEMAS / "profile.schema.json", missing)
            with mock.patch.object(resources, "RESOURCE_PAIRS", {pair: selected}):
                with self.assertRaises((OSError, ValueError)):
                    resources.load_resources(*pair)

    def test_existing_profiles_keep_their_original_contract_and_bytes(self):
        for revision in (1, 2):
            path = ROOT / "tests/fixtures/registry" / "CVE-2019-11254" / f"{revision}.json"
            raw = path.read_bytes()
            document = json.loads(raw)
            original = copy.deepcopy(document)
            self.assertEqual(validate_profile(document), [])
            self.assertEqual(document, original)
            self.assertEqual(path.read_bytes(), raw)
            document["components"][0].pop("purl", None)
            errors = validate_profile(document)
            self.assertEqual(bool(errors), revision == 1)

    def test_routing_and_authorization_effects_require_the_new_catalog(self):
        from tests.test_source_stated_schema import source_profile

        document = source_profile()
        previous_pair = resources.resolve_resources("0.4.2", "0.3.2")
        self.assertEqual(hashlib.sha256(previous_pair.catalog_path.read_bytes()).hexdigest(),
                         "bc2645aef4d2390d9071d97d29b9b614a5c2fd782de5737f1b1c33f68fc5ab0e")
        for effect in ("proxy_bypass", "authorization_bypass"):
            with self.subTest(effect=effect):
                document["scenarios"][0]["effect"] = effect
                self.assertEqual([issue["code"] for issue in validate_profile(document)], ["UNKNOWN_EFFECT"])
                updated = dict(document, schema_version="0.4.3", catalog_version="0.3.3",
                               **{"$schema": "urn:vkr:cve-profile:schema:0.4.3"})
                self.assertEqual(validate_profile(updated), [])

    def test_profile_validation_diagnoses_unknown_pair_at_version_field(self):
        baseline = json.loads((ROOT / "tests/fixtures/registry/CVE-2019-11254/2.json").read_bytes())
        for field, version, code in (("schema_version", "99.0.0", "SCHEMA_VERSION"),
                                     ("catalog_version", "99.0.0", "CATALOG_VERSION"),
                                     ("catalog_version", "0.1.2", "CATALOG_VERSION")):
            with self.subTest(field=field, version=version):
                profile = copy.deepcopy(baseline)
                profile[field] = version
                errors = validate_profile(profile)
                self.assertTrue(any(row["code"] == code and row["pointer"] == "/" + field for row in errors), errors)

    def test_missing_or_malformed_profile_versions_do_not_crash(self):
        baseline = json.loads((ROOT / "tests/fixtures/registry/CVE-2019-11254/2.json").read_bytes())
        for field in ("schema_version", "catalog_version"):
            profile = copy.deepcopy(baseline)
            profile.pop(field)
            self.assertTrue(validate_profile(profile))
            for invalid in (None, 1, True, [], {}):
                with self.subTest(field=field, value=invalid):
                    profile = copy.deepcopy(baseline)
                    profile[field] = invalid
                    self.assertTrue(validate_profile(profile))
        for invalid in (None, [], "profile", 3):
            with self.subTest(document=invalid):
                self.assertTrue(validate_profile(invalid))


if __name__ == "__main__":
    unittest.main()
