"""Profile representation and registry compatibility for source-stated conditions."""
from pathlib import Path
import shutil
import tempfile
import unittest

from postsca.admission_store import register_admission
from postsca.profile_bindings import iter_binding_references
from postsca.profile_resources import load_resources
from postsca.profile_store import ProfileStore
from postsca.profile_validation import validate_profile
from postsca.wire_protocol import PLANNER_PROFILE_PAIRS
from tests.test_native_advisory_registry import CVE, GHSA, GO, MODULE, profile, reviewed


PAIR = ("0.4.2", "0.3.2")


def source_profile(identifier=CVE):
    document = profile(identifier)
    document["schema_version"], document["catalog_version"] = PAIR
    document["$schema"] = "urn:vkr:cve-profile:schema:0.4.2"
    scenario = document["scenarios"][0]
    condition = {"id": "shared_input", "kind": "source_stated",
                 "parameters": {"statement": "The affected input is shared between concurrent requests."},
                 "support": {"basis": "stated", "rationale": "The advisory specifies shared input.",
                             "evidence": [{"source": document["sources"][0]["id"], "locator": "fragment:scope"}]}}
    scenario.update(bindings=[], conditions=[condition], logic={"condition": condition["id"]})
    return document


class SourceStatedSchemaTests(unittest.TestCase):
    def test_stated_condition_needs_no_bindings_and_supports_existing_ids(self):
        schema, catalog = load_resources(*PAIR)
        self.assertIn("source_stated", catalog["kinds"])
        self.assertIn(PAIR, PLANNER_PROFILE_PAIRS)
        for identifier in (CVE, GO, GHSA):
            with self.subTest(identifier=identifier), tempfile.TemporaryDirectory() as tmp:
                document = source_profile(identifier)
                self.assertEqual(validate_profile(document), [])
                condition, = document["scenarios"][0]["conditions"]
                self.assertEqual(list(iter_binding_references(condition, schema, catalog, "condition")), [])
                with self.assertRaisesRegex(ValueError, "source_stated"):
                    register_admission(Path(tmp), reviewed(document))

    def test_historical_receipt_can_still_be_selected_and_exactly_replayed(self):
        fixture = Path(__file__).parent / "fixtures/go-typed-migration/legacy-store"
        with tempfile.TemporaryDirectory() as tmp:
            shutil.copytree(fixture, tmp, dirs_exist_ok=True)
            selection = ProfileStore(tmp).match({"advisory_id": CVE, "ecosystem": "Go", "component_name": MODULE})
            self.assertEqual(selection["status"], "selected")
            self.assertEqual((selection["schema_version"], selection["catalog_version"]), PAIR)
            replay = register_admission(Path(tmp), reviewed(source_profile()))
            self.assertEqual(replay["registration"]["status"], "existing")

    def test_requires_nonblank_statement_and_source_evidence_from_a_declared_source(self):
        cases = [
            (lambda c: c["parameters"].update(statement="  \t\n"), "/parameters/statement"),
            (lambda c: c["parameters"].update(subject="fake"), "/parameters"),
            (lambda c: c["parameters"].update(feature="invented.feature"), "/parameters"),
            (lambda c: c["support"].update(basis="derived"), "/support/basis"),
            (lambda c: c["support"].update(basis="hypothesis"), "/support/basis"),
            (lambda c: c["support"].update(rationale="   "), "/support/rationale"),
            (lambda c: c["support"].update(evidence=[]), "/support/evidence"),
            (lambda c: c["support"]["evidence"][0].update(locator="  "), "/support/evidence/0/locator"),
            (lambda c: c["support"]["evidence"][0].update(source="unlisted_record"), "/support/evidence/0/source"),
        ]
        for edit, field in cases:
            with self.subTest(field=field):
                document = source_profile()
                edit(document["scenarios"][0]["conditions"][0])
                errors = validate_profile(document)
                self.assertIn("/scenarios/0/conditions/0" + field, [issue["pointer"] for issue in errors])

    def test_older_resource_pair_and_typed_conditions_keep_their_contract(self):
        old = profile(CVE)
        self.assertEqual(validate_profile(old), [])
        old["scenarios"] = source_profile()["scenarios"]
        self.assertTrue(validate_profile(old))
        self.assertNotIn("source_stated", load_resources("0.4.1", "0.3.1")[1]["kinds"])
        current = source_profile()
        typed = profile(CVE)["scenarios"][0]
        stated = current["scenarios"][0]["conditions"][0]
        logic = typed["logic"]
        typed["conditions"].append(stated)
        typed["logic"] = {"all": [logic, {"condition": stated["id"]}]}
        current["scenarios"] = [typed]
        self.assertEqual(validate_profile(current), [])
        typed["bindings"] = []
        self.assertIn("UNKNOWN_BINDING", [issue["code"] for issue in validate_profile(current)])
