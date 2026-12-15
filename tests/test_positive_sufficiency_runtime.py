"""Necessary conditions may exclude a scenario without establishing its positive effect."""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from postsca.admission_store import register_admission
from postsca.engine import evaluate_cve, evaluate_scenario, scenario_sufficiency
from tests.go_fixtures import load_local_module
from tests.test_operation_contract import GO, ROOT


REVIEW = {"status": "unverified", "reason": "The cited notice establishes only a necessary condition.",
          "evidence": [{"source": "fixture", "locator": "fragment:fixture_1"}]}
SCENARIO = {"id": "required_input", "logic": {"condition": "used"}}


class PositiveSufficiencyTests(unittest.TestCase):
    def test_source_described_requires_passed_review_and_joint_confirmation(self):
        effect = {"statement": "The parser discards the field.", "support": {"evidence": REVIEW["evidence"]}}
        scenario = {**SCENARIO, "effect": "source_described", "effect_detail": effect}
        used = {"used": {"value": "TRUE", "proof_ref": "/observations/0"}}
        c = {"candidate_id": "c", "facts": used, "joint_feasibility": "TRUE"}
        passed = {**REVIEW, "status": "passed"}
        record = evaluate_scenario(scenario, [c], applicability="TRUE", positive_sufficiency=passed)
        self.assertEqual((record["verdict"], record["reason_code"]), ("EXPLOITATION_POSSIBLE", "confirmed_candidate"))
        self.assertEqual(record["effect_detail"], effect)
        self.assertEqual(record["candidates"][0]["verdict"], "EXPLOITATION_POSSIBLE")
        self.assertTrue(record["witnesses"])
        self.assertEqual(evaluate_cve([record], version_applicability="TRUE")["verdict"], "EXPLOITATION_POSSIBLE")
        for review in (None, REVIEW):
            with self.subTest(review=review):
                limited = evaluate_scenario(scenario, [c], applicability="TRUE", positive_sufficiency=review)
                self.assertEqual(limited["reason_code"], "positive_sufficiency_unverified")
                self.assertEqual(limited["candidates"][0]["verdict"], "UNKNOWN")
                self.assertEqual(evaluate_cve([limited], version_applicability="TRUE")["verdict"], "UNKNOWN")
        for variant in ({**c, "joint_feasibility": "UNKNOWN"}, {**c, "facts": {}}):
            with self.subTest(variant=variant):
                incomplete = evaluate_scenario(scenario, [variant], applicability="TRUE", positive_sufficiency=passed)
                self.assertEqual(incomplete["verdict"], "UNKNOWN")
        not_used = {"used": {"value": "FALSE", "proof_ref": "/absent"}}
        excluded = evaluate_scenario(scenario, [], applicability="TRUE", invariant_facts=not_used)
        self.assertEqual(excluded["verdict"], "EXCLUDED")
        typed = evaluate_scenario({**SCENARIO, "effect": "panic_or_crash"}, [c], applicability="TRUE",
                                  positive_sufficiency=passed)
        self.assertEqual(typed["verdict"], "EXPLOITATION_POSSIBLE")

    def test_true_candidate_is_reported_as_unknown_with_review_and_facts(self):
        facts = {"used": {"value": "TRUE", "proof_ref": "/observations/0"}}
        candidate = {"candidate_id": "c", "facts": facts, "joint_feasibility": "TRUE"}
        scenario = evaluate_scenario(SCENARIO, [candidate], observed_candidates=[candidate],
                                     applicability="TRUE", invariant_facts=facts, positive_sufficiency=REVIEW)
        self.assertEqual(scenario["positive_sufficiency"], REVIEW)
        self.assertIn(REVIEW["reason"], scenario["reason"])
        self.assertNotIn("witnesses", scenario)
        for record in [scenario, scenario["candidates"][0]]:
            self.assertEqual((record["verdict"], record["reason_code"]), ("UNKNOWN", "positive_sufficiency_unverified"))
        for record in scenario["candidates"] + scenario["observed_candidates"]:
            self.assertEqual(record["logic"], "TRUE")
            self.assertEqual(record["facts"], facts)
            self.assertEqual(record["verdict"], "UNKNOWN")
        self.assertEqual(evaluate_cve([scenario], version_applicability="TRUE")["reason_code"],
                         "positive_sufficiency_unverified")

    def test_necessary_false_unknown_and_unaffected_version(self):
        for value, expected in (("FALSE", "EXCLUDED"), ("UNKNOWN", "UNKNOWN")):
            with self.subTest(value=value):
                facts = {"used": {"value": value, "proof_ref": "/graph"}}
                scenario = evaluate_scenario(SCENARIO, [], applicability="TRUE", invariant_facts=facts,
                                             positive_sufficiency=REVIEW)
                self.assertEqual(scenario["verdict"], expected)
                self.assertEqual(evaluate_cve([scenario], version_applicability="TRUE")["verdict"], expected)
        scenario = evaluate_scenario(SCENARIO, [], applicability="FALSE", positive_sufficiency=REVIEW)
        self.assertEqual(scenario["reason_code"], "scenario_not_applicable")
        self.assertEqual(evaluate_cve([scenario], version_applicability="FALSE")["reason_code"], "version_not_affected")

    def test_other_reviewed_scenario_or_legacy_revision_retains_witness(self):
        accepted = {**REVIEW, "status": "passed", "reason": "The second scenario is sufficient."}
        selection = {"positive_sufficiency": {"required_input": REVIEW, "sufficient": accepted}}
        candidate = {"candidate_id": "c", "facts": {"used": {"value": "TRUE"}}, "joint_feasibility": "TRUE"}
        results = []
        for ident in ("required_input", "sufficient"):
            results.append(evaluate_scenario({**SCENARIO, "id": ident}, [candidate], applicability="TRUE",
                                             positive_sufficiency=scenario_sufficiency(selection, ident)))
        self.assertEqual([r["verdict"] for r in results], ["UNKNOWN", "EXPLOITATION_POSSIBLE"])
        self.assertEqual(evaluate_cve(results, version_applicability="TRUE")["verdict"], "EXPLOITATION_POSSIBLE")
        self.assertIsNone(scenario_sufficiency({}, "required_input"))
        self.assertEqual(scenario_sufficiency(selection, "unreviewed")["status"], "unverified")
        historical = evaluate_scenario(SCENARIO, [candidate], applicability="TRUE")
        self.assertEqual(historical["verdict"], "EXPLOITATION_POSSIBLE")
        self.assertNotIn("positive_sufficiency", historical)

    def test_finding_aggregation_rechecks_unverified_positive_reports(self):
        supplied = {"scenario_id": "s", "positive_sufficiency": REVIEW, "verdict": "EXPLOITATION_POSSIBLE",
                    "witnesses": [0], "candidates": [{"verdict": "EXPLOITATION_POSSIBLE"}],
                    "observed_candidates": [{"verdict": "EXPLOITATION_POSSIBLE"}]}
        original = deepcopy(supplied)
        finding = evaluate_cve([supplied], version_applicability="TRUE")
        self.assertEqual(finding["verdict"], "UNKNOWN")
        scenario, = finding["scenarios"]
        self.assertNotIn("witnesses", scenario)
        for record in [scenario, *scenario["candidates"], *scenario["observed_candidates"]]:
            self.assertEqual(record["reason_code"], "positive_sufficiency_unverified")
        self.assertEqual(supplied, original)


@unittest.skipUnless(GO, "Go is required to check admission sufficiency through analyze")
class PositiveSufficiencyCLITests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        load_local_module(GO, ROOT / "tests/fixtures/http-joint/app", ROOT / ".postsca-cache")

    def analyze(self, *, include_reviewed):
        fixture = ROOT / "tests/fixtures/http-joint"
        profile = json.loads((fixture / "profiles/label-ordinary/fixture/1.json").read_bytes())
        profile.update(schema_version="0.4.2", catalog_version="0.3.2",
                       **{"$schema": "urn:vkr:cve-profile:schema:0.4.2"})
        original, = profile["scenarios"]
        reviews = {original["id"]: REVIEW}
        if include_reviewed:
            reviewed = {**deepcopy(original), "id": "reviewed_scenario"}
            profile["scenarios"].append(reviewed)
            reviews[reviewed["id"]] = {**REVIEW, "status": "passed", "reason": "This scenario was confirmed sufficient."}
        raw = json.dumps(profile).encode()
        checked = {"policy_version": 3, "decision_owner": "verifier", "review_protocol": "postsca-go-scenario-review/2",
                   "profile_document": profile, "profile_bytes": raw, "profile_sha256": hashlib.sha256(raw).hexdigest(),
                   "manifest_sha256": "a" * 64, "report_sha256": "b" * 64,
                   "recommendation": "eligible_partial", "positive_sufficiency": reviews}
        with tempfile.TemporaryDirectory() as temporary:
            store = Path(temporary) / "profiles"
            register_admission(store, checked)
            output = Path(temporary) / "analysis.json"
            argv = [sys.executable, "-B", "-m", "postsca", "analyze", "--project", str(fixture / "app"),
                    "--profiles", str(store), "--sca", str(fixture / "input.cdx.json"),
                    "--sca-format", "cyclonedx-json", "--go", str(GO), "--out", str(output)]
            result = subprocess.run(argv, cwd=ROOT, capture_output=True, timeout=240)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
            report = json.loads(output.read_bytes())["analysis"]
            self.assertEqual(report["technical_result"]["status"], "COMPLETE")
            row, = report["findings"]
            self.assertEqual(row["profile"]["status"], "selected", row["profile"])
            self.assertEqual(row["profile"]["positive_sufficiency"], reviews)
            self.assertEqual(row["applicability"]["value"], "TRUE")
            return row

    def test_verified_joint_and_true_predicates_remain_insufficient(self):
        row = self.analyze(include_reviewed=False)
        scenario, = row["scenarios"]
        self.assertTrue(all(r["value"] == "TRUE" for r in scenario["condition_results"]))
        self.assertTrue(any(c["joint_feasibility"] == "TRUE" for c in scenario["candidates"]))
        self.assertFalse(any(c["verdict"] == "EXPLOITATION_POSSIBLE" for c in scenario["candidates"]))
        self.assertEqual(scenario["positive_sufficiency"], REVIEW)
        self.assertEqual((row["cve_result"]["verdict"], row["cve_result"]["reason_code"]),
                         ("UNKNOWN", "positive_sufficiency_unverified"))

    def test_independent_reviewed_scenario_can_confirm_the_same_finding(self):
        row = self.analyze(include_reviewed=True)
        first, second = row["scenarios"]
        self.assertEqual(first["verdict"], "UNKNOWN")
        self.assertEqual(second["verdict"], "EXPLOITATION_POSSIBLE")
        self.assertEqual(row["cve_result"]["reason_code"], "confirmed_scenario")
