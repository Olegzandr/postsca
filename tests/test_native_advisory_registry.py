"""Selection and admission of advisories without a CVE, independent of model calls."""

import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from postsca.admission_store import register_admission
from postsca.cyclonedx import normalize
from postsca.profile_store import ProfileStore
from postsca.profile_validation import validate_profile


ROOT = Path(__file__).resolve().parents[1]
PROFILE = ROOT / "tests/fixtures/http-argument/profiles-label-0/fixture/1.json"
MODULE = "example.org/http-argument"
GO = "GO-2099-0710"
GHSA = "GHSA-c234-f567-m89q"
CVE = "CVE-2099-0710"


def profile(identifier, aliases=()):
    document = json.loads(PROFILE.read_bytes())
    document.update(schema_version="0.4.1", catalog_version="0.3.1", profile_id="test:" + identifier)
    document["$schema"] = "urn:vkr:cve-profile:schema:0.4.1"
    document["vulnerability"] = {"id": identifier, "aliases": list(aliases)}
    return document


def reviewed(document):
    raw = json.dumps(document).encode("utf-8")
    return {"policy_version": 2, "decision_owner": "verifier", "recommendation": "eligible_complete",
            "profile_document": document, "profile_bytes": raw, "profile_sha256": hashlib.sha256(raw).hexdigest(),
            "report_sha256": "a" * 64, "manifest_sha256": "b" * 64}


def finding(identifier, aliases=(), module=MODULE):
    component = {"bom-ref": "mod", "name": module, "purl": "pkg:golang/" + module + "@v1.0.0"}
    vulnerability = {"id": identifier, "references": [{"id": alias} for alias in aliases], "affects": [{"ref": "mod"}]}
    report = normalize({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [component],
                        "vulnerabilities": [vulnerability]}, {})
    return report["findings"][0]


class NativeAdvisoryRegistryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=ROOT)
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)

    def test_supported_primary_ids_and_immutable_old_schema(self):
        for identifier in (GO, GHSA, CVE):
            with self.subTest(identifier=identifier):
                self.assertEqual(validate_profile(profile(identifier)), [])
        for identifier in (GO, GHSA):
            old = json.loads(PROFILE.read_bytes())
            old["vulnerability"]["id"] = identifier
            self.assertTrue(any(issue["pointer"] == "/vulnerability/id" for issue in validate_profile(old)))

    def test_native_index_and_aliases_select_the_admitted_bytes(self):
        for primary, alias in ((GO, GHSA), (GHSA, GO)):
            with self.subTest(primary=primary):
                registry = self.directory / primary
                validated = reviewed(profile(primary, [alias]))
                register_admission(registry, validated)
                store = ProfileStore(registry)
                row, = store.index["active"]
                self.assertEqual(row["advisory_id"], primary)
                self.assertNotIn("cve", row)
                for value in (primary.lower(), alias.upper()):
                    normalized = finding(value)
                    self.assertEqual(normalized["diagnostics"], [])
                    self.assertIsNone(normalized["cve"])
                    self.assertIn(normalized["advisory_id"], (primary, alias))
                    selected = store.match(normalized)
                    self.assertEqual(selected["status"], "selected")
                    self.assertEqual(selected["sha256"], validated["profile_sha256"])
                self.assertEqual(store.match(finding(alias, module=MODULE + "/v2"))["status"], "not_found")
                self.assertEqual(register_admission(registry, validated)["registration"]["status"], "existing")
                alternate = reviewed(profile(alias, [primary]))
                winner = register_admission(registry, alternate, only_if_missing=True)
                self.assertEqual(winner["registration"]["status"], "already_active")
                self.assertEqual(winner["profile_id"], validated["profile_document"]["profile_id"])

    def test_conflicting_profiles_and_damaged_receipts_never_supply_alias_matches(self):
        admitted = register_admission(self.directory, reviewed(profile(GO, [GHSA])))
        same_alias = profile("GO-2099-9999", [GHSA])
        register_admission(self.directory, reviewed(same_alias))
        store = ProfileStore(self.directory)
        self.assertEqual(store.match(finding(GHSA))["status"], "conflicting_identity")
        self.assertEqual(store.match(finding(GO, ["GO-2099-9999"]))["status"], "conflicting_identity")
        path = self.directory / admitted["profile_path"]
        path.write_bytes(path.read_bytes() + b" ")
        store = ProfileStore(self.directory)
        self.assertEqual(store.match(finding(GO))["status"], "invalid_revision")
        self.assertEqual(store.match(finding(GO, [GHSA]))["status"], "conflicting_identity")

    def test_disagreeing_known_id_does_not_select_a_foreign_profile_via_alias(self):
        register_admission(self.directory, reviewed(profile(CVE, [GHSA])))
        store = ProfileStore(self.directory)
        self.assertEqual(store.match(finding("CVE-2099-9999", [GHSA]))["status"], "conflicting_identity")
        normalized = finding(GHSA)
        self.assertIsNone(normalized["cve"])
        self.assertEqual(store.match(normalized)["status"], "selected")
