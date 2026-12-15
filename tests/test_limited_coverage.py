"""Open coverage constrains exclusion and never supplies positive evidence."""
from copy import deepcopy
import unittest

from postsca.analyze import _assess_open_areas, _finding_verdict
from postsca.coverage_scope import check_open_areas
from postsca.engine import evaluate_cve, evaluate_scenario


COMPONENT = {"id": "module"}
GUARD = {"root": "runtime", "path": ["synthetic_mitigation"], "value": True}
VERSION = {"id": "alternative_configuration", "kind": "version", "component": "module",
           "versions": {"lower": {"value": "v1.1.0", "inclusive": True}}, "protection": GUARD,
           "missing_fact": "Whether protection applies in this deployment."}
SCENARIO = {"id": "alternate_route", "kind": "scenario", "component": "module",
            "missing_fact": "Whether another route exists."}
PROFILE = {"coverage": {"open_areas": [VERSION, SCENARIO]}}
REJECTED_BRANCH = {"scenario_id": "route", "verdict": "EXCLUDED"}


def supplied(*rows):
    context = dict.fromkeys(("path", "sha256", "target_id", "build_id", "configuration_id", "snapshot_id"), "fixture")
    context["values"] = [{"root": GUARD["root"], "path": GUARD["path"], "eligible": eligible,
                          "value_json": value} for value, eligible in rows]
    return context


class LimitedCoverageTests(unittest.TestCase):
    def test_only_consistent_target_boolean_can_close_version_gap(self):
        for context, code, applicability, verdict in (
            (None, "protection_unconfirmed", "UNKNOWN", "UNKNOWN"),
            (supplied(("false", True)), "protection_absent", "UNKNOWN", "UNKNOWN"),
            (supplied(("true", False)), "protection_unconfirmed", "UNKNOWN", "UNKNOWN"),
            (supplied(("true", True), ("false", True)), "protection_unconfirmed", "UNKNOWN", "UNKNOWN"),
            (supplied(('"true"', True)), "protection_unconfirmed", "UNKNOWN", "UNKNOWN"),
            (supplied(("true", True)), "protection_confirmed", "FALSE", "EXCLUDED"),
        ):
            with self.subTest(code=code, context=context):
                raw = {"value": "FALSE", "reason": "Outside published range."}
                _assess_open_areas(PROFILE, COMPONENT, raw, context, "v1.1.0")
                row = {"applicability": raw, "scenarios": [REJECTED_BRANCH]}
                result = _finding_verdict(row, ["route"])
                self.assertEqual(raw["value"], applicability)
                self.assertEqual(result["verdict"], verdict)
                self.assertEqual(result["open_coverage"][0]["reason_code"], code)
                self.assertEqual(result["open_coverage"][1]["relevance"], "FALSE")

    def test_scope_is_component_specific_and_fails_closed_without_known_version(self):
        for known in ("v1.1.0-beta.1", "v1.0.9"):
            with self.subTest(known=known):
                raw = {"value": "TRUE", "confirmed_version": known}
                areas = check_open_areas(PROFILE, COMPONENT, raw, None)
                self.assertEqual([a["relevance"] for a in areas], ["FALSE", "UNKNOWN"])
        raw = {"value": "UNKNOWN"}
        areas = check_open_areas(PROFILE, COMPONENT, raw, supplied(("true", True)))
        self.assertEqual([a["relevance"] for a in areas], ["UNKNOWN", "UNKNOWN"])
        self.assertFalse(check_open_areas(PROFILE, {"id": "other"}, raw, None))

    def test_reviewed_positive_witness_is_decisive_but_false_branch_is_not(self):
        raw = {"value": "TRUE", "reason": "Affected interval."}
        _assess_open_areas(PROFILE, COMPONENT, raw, None, "v1.0.2")
        areas = raw["open_areas"]
        result = evaluate_cve([REJECTED_BRANCH], version_applicability="TRUE", open_areas=areas)
        self.assertEqual((result["verdict"], result["reason_code"]), ("UNKNOWN", "open_scenario_coverage"))
        self.assertEqual(evaluate_cve([], version_applicability="FALSE", open_areas=areas)["verdict"], "UNKNOWN")
        scenario = {"id": "route", "logic": {"condition": "observed"}, "effect": "panic_or_crash"}
        assessment = {"status": "passed", "reason": "The synthetic rule has been reviewed."}
        candidate = {"candidate_id": "c", "facts": {"observed": {"value": "TRUE"}}, "joint_feasibility": "TRUE"}
        positive = evaluate_scenario(scenario, [candidate], applicability="TRUE", positive_sufficiency=assessment)
        result = evaluate_cve([positive], version_applicability="TRUE", open_areas=areas,
                              expected_scenario_ids=["route"])
        self.assertEqual((result["verdict"], result["reason_code"]), ("EXPLOITATION_POSSIBLE", "confirmed_scenario"))
        unapproved = deepcopy(positive)
        unapproved["positive_sufficiency"]["status"] = "unverified"
        self.assertEqual(evaluate_cve([unapproved], version_applicability="TRUE",
                                      open_areas=areas)["verdict"], "UNKNOWN")
        self.assertEqual(evaluate_cve([REJECTED_BRANCH], version_applicability="TRUE")["verdict"], "EXCLUDED")
