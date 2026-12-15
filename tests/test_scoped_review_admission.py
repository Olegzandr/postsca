"""Admission and snapshot selection of scenario-level positive sufficiency."""
import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from postsca.admission_store import register_admission
from postsca.admission_validation import validate_admission
from postsca.profile_store import ProfileStore
from postsca.scenario_review_policy import REVIEW_PROTOCOL, profile_review_subjects
from tests.test_native_advisory_registry import CVE, MODULE, profile


def raw(document):
    return json.dumps(document, ensure_ascii=False).encode()


def digest(data):
    return hashlib.sha256(data).hexdigest()


class ScopedReviewAdmissionTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.store = self.root / "profiles"
        self.package = self.root / "package"
        (self.package / "drafts").mkdir(parents=True)
        (self.package / "reports").mkdir()
        self.report_path = self.package / "reports/verification.json"
        self.manifest = b'{"sources":[]}'
        (self.package / "package-manifest.json").write_bytes(self.manifest)
        self.document = profile(CVE)
        self.document.update(schema_version="0.4.2", catalog_version="0.3.2",
                             **{"$schema": "urn:vkr:cve-profile:schema:0.4.2"})
        first = self.document["scenarios"][0]
        first["id"] = "requires_more"
        self.document["scenarios"].append({**copy.deepcopy(first), "id": "complete"})
        self.subject = self.write_profile(self.document)
        evidence = [{"source": "fixture", "locator": "fragment:scope"}]
        self.policy = {
            "requires_more": {"status": "unverified", "reason": "Applicability depends on an unspecified caller.",
                              "evidence": evidence},
            "complete": {"status": "passed", "reason": "The source explicitly states the sufficient conditions.",
                         "evidence": evidence},
        }
        independent = [{"pointer": f"/scenarios/{i}/sufficiency", **copy.deepcopy(self.policy[scenario["id"]])}
                       for i, scenario in enumerate(self.document["scenarios"])]
        independent.extend({"pointer": pointer, "status": "passed", "reason": "Required fact confirmed.",
                            "evidence": evidence} for pointer in profile_review_subjects(self.document)
                           if not pointer.endswith("/sufficiency"))
        self.report = {"subject": self.subject, "review_protocol": REVIEW_PROTOCOL,
                       "source_package_sha256": digest(self.manifest),
                       "checks": independent,
                       "gates": {"recommendation": "eligible_partial",
                                 "scenarios": [{"scenario_id": key, "gate": {"status": "passed"},
                                                "positive_sufficiency": copy.deepcopy(self.policy[key])}
                                               for key in reversed(self.policy)]}}
        self.report_path.write_bytes(raw(self.report))
        self.finding = {"cve": CVE, "component_name": MODULE, "ecosystem": "Go"}

    def write_profile(self, document):
        contents = raw(document)
        (self.package / "drafts/profile.json").write_bytes(contents)
        subject = {key: document[key] for key in ("profile_id", "revision", "schema_version", "catalog_version")}
        return {"path": "drafts/profile.json", "sha256": digest(contents), **subject}

    def register_review(self):
        return register_admission(self.store, validate_admission(self.package))

    def test_scope_survives_admission_restart_and_exact_replay(self):
        result = self.register_review()
        self.assertEqual(result["positive_sufficiency"], self.policy)
        self.assertEqual(result["policy_version"], 3)
        receipt = self.store / result["decision_path"]
        self.assertEqual(json.loads(receipt.read_bytes())["positive_sufficiency"], self.policy)
        store = ProfileStore(self.store)
        selected = store.match(self.finding)
        self.assertEqual(selected["status"], "selected")
        self.assertEqual(selected["positive_sufficiency"], self.policy)
        self.assertEqual(selected["decision_sha256"], digest(receipt.read_bytes()))
        selected["positive_sufficiency"]["requires_more"]["status"] = "passed"
        self.assertEqual(store.match(self.finding)["positive_sufficiency"], self.policy)
        self.assertEqual(self.register_review()["registration"]["status"], "existing")

    def test_incomplete_conflicting_or_unbound_report_cannot_admit(self):
        mutations = [
            lambda r: r.pop("review_protocol"),
            lambda r: r.update(review_protocol="unknown"),
            lambda r: r.update(source_package_sha256="0" * 64),
            lambda r: r["gates"]["scenarios"].pop(),
            lambda r: r["gates"]["scenarios"].append(r["gates"]["scenarios"][0]),
            lambda r: r["gates"]["scenarios"][0].update(scenario_id="outside"),
            lambda r: r["gates"]["scenarios"][0].pop("positive_sufficiency"),
            lambda r: r["gates"]["scenarios"][0]["gate"].update(status="unverified"),
            lambda r: r["gates"]["scenarios"][0]["positive_sufficiency"].update(reason=" "),
            lambda r: r["gates"]["scenarios"][1]["positive_sufficiency"].update(evidence=[]),
            lambda r: r["checks"].pop(),
            lambda r: r["checks"].append(r["checks"][0]),
            lambda r: r["checks"][0].update(pointer="/scenarios/99/sufficiency"),
            lambda r: r["checks"][0].update(status="passed"),
            lambda r: r["checks"][0].update(evidence=[{"source": "other", "locator": "fragment:other"}]),
            lambda r: r["checks"].append({"pointer": "/generation/unresolved/0", "status": "passed",
                                          "disposition": "positive_sufficiency_only",
                                          "sufficiency_refs": ["/scenarios/1/sufficiency"],
                                          "reason": "Scope remains unclear.",
                                          "evidence": [{"source": "fixture", "locator": "fragment:scope"}]}),
        ]
        for i, mutate in enumerate(mutations):
            with self.subTest(case=i):
                report = copy.deepcopy(self.report)
                mutate(report)
                self.report_path.write_bytes(raw(report))
                with self.assertRaises(ValueError):
                    self.register_review()
                self.assertFalse(self.store.exists())

    def test_receipt_edit_downgrade_and_missing_index_binding_are_rejected(self):
        result = self.register_review()
        path = self.store / result["decision_path"]
        original = path.read_bytes()
        for variant in ("change", "omit", "downgrade", "strip_index_hash"):
            with self.subTest(variant=variant):
                receipt = json.loads(original)
                if variant == "change":
                    receipt["positive_sufficiency"]["requires_more"]["status"] = "passed"
                elif variant == "omit":
                    del receipt["positive_sufficiency"]["requires_more"]
                elif variant == "downgrade":
                    receipt["policy_version"] = 2
                    del receipt["positive_sufficiency"], receipt["review_protocol"]
                if variant == "strip_index_hash":
                    index_path = self.store / "index.json"
                    index = json.loads(index_path.read_bytes())
                    del index["active"][0]["decision_sha256"]
                    index_path.write_bytes(raw(index))
                    path.write_bytes(original)
                else:
                    path.write_bytes(raw(receipt))
                self.assertEqual(ProfileStore(self.store).match(self.finding)["status"], "invalid_revision")

    def test_necessary_conditions_are_checked_even_when_the_final_gate_claims_passed(self):
        for pointer in ("/scenarios/0/logic", "/scenarios/0/conditions/0",
                        "/scenarios/0/bindings/0", "/coverage"):
            for variant in ("failed", "unverified", "missing", "duplicate"):
                with self.subTest(pointer=pointer, variant=variant):
                    report = copy.deepcopy(self.report)
                    checks = report["checks"]
                    row = next(row for row in checks if row["pointer"] == pointer)
                    if variant == "missing":
                        checks.remove(row)
                    elif variant == "duplicate":
                        checks.append(row)
                    else:
                        row["status"] = variant
                    self.report_path.write_bytes(raw(report))
                    with self.assertRaises(ValueError) as exc:
                        self.register_review()
                    self.assertIn(pointer, str(exc.exception))
                    self.assertFalse(self.store.exists())

    def test_new_catalog_requires_a_review_even_in_historical_replay_mode(self):
        self.document.update(schema_version="0.4.3", catalog_version="0.3.3",
                             **{"$schema": "urn:vkr:cve-profile:schema:0.4.3"})
        self.document["scenarios"][0]["effect"] = "authorization_bypass"
        subject = self.write_profile(self.document)
        self.report_path.write_bytes(raw({"subject": subject, "source_package_sha256": digest(self.manifest),
                                          "gates": {"recommendation": "eligible_partial"}}))
        with self.assertRaisesRegex(ValueError, "missing scenario sufficiency"):
            validate_admission(self.package, allow_historical_replay=True)
        self.assertFalse(self.store.exists())

    def test_unmarked_report_for_older_profile_can_only_replay_its_exact_historical_receipt(self):
        legacy = {"subject": self.subject, "source_package_sha256": digest(self.manifest),
                  "gates": {"recommendation": "eligible_partial"}}
        self.report_path.write_bytes(raw(legacy))
        with self.assertRaisesRegex(ValueError, "missing scenario sufficiency"):
            validate_admission(self.package)
        replay = validate_admission(self.package, allow_historical_replay=True)
        with self.assertRaises(ValueError):
            register_admission(self.store, replay)
        self.assertFalse(self.store.exists())
        # Recreate the independently approved, pre-protocol receipt once for this fixture.
        old = replay.copy()
        old.pop("existing_receipt_only")
        register_admission(self.store, old)
        self.assertEqual(register_admission(self.store, replay)["registration"]["status"], "existing")
        selected = ProfileStore(self.store).match(self.finding)
        self.assertEqual(selected["status"], "selected")
        self.assertNotIn("positive_sufficiency", selected)
        changed = raw(legacy) + b"\n"
        self.report_path.write_bytes(changed)
        with self.assertRaises(ValueError):
            register_admission(self.store, validate_admission(self.package, allow_historical_replay=True))

    def test_legacy_review_with_source_package_sha_remains_idempotent(self):
        subject = self.write_profile(profile(CVE))
        self.report_path.write_bytes(raw({"subject": subject, "source_package_sha256": digest(self.manifest),
                                          "gates": {"recommendation": "eligible_complete"}}))
        result = self.register_review()
        self.assertEqual(result["policy_version"], 2)
        self.assertEqual(self.register_review()["registration"]["status"], "existing")
        selected = ProfileStore(self.store).match(self.finding)
        self.assertEqual(selected["status"], "selected")
        self.assertNotIn("positive_sufficiency", selected)
